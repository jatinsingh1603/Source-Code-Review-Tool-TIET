"""Audit every regular expression compiled inside a package for super-linear matching (E40-01).

Usage::

    python tools/dev/audit_regexes.py [--package codekavach] [--format table|json]
        [--budget-ms 250] [--length 5000] [--allowlist tools/dev/regex_allowlist.toml]

A detector whose pattern a crafted file can drive into super-linear time stops redacting, so for
this project a slow regular expression is a privacy failure before it is a performance one
(CWE-1333, ``docs/research/INSIGHTS.md`` section 7). The audit finds the patterns, judges each
statically and then times it on adversarial input derived from the pattern itself.

**Finding the patterns.** Three sources, merged and de-duplicated by text and flags:

* a syntax-tree scan of every module for ``re.compile``, ``re.search`` and the other ``re``
  functions, and ``safe_compile``, called with a literal pattern;
* every compiled pattern reachable from a module's globals or class attributes after import,
  through tuples, lists, sets, dictionaries and dataclass instances (two levels deep);
* every dataclass instance in the same places with a ``regex`` string field (the pattern packs of
  the detectors, which compile on first use).

A pattern built at call time from variables is found only if the second or third source reaches
it; the report says where each pattern was found.

**Static verdict** (``static_risk``). Three shapes, judged on the parsed pattern:

* ``nested_quantifier``: an unbounded repeat inside an unbounded repeat that can start the next
  outer repetition with the same character, ``(a+)+`` (``(?:\\.\\d+)+`` is not one);
* ``overlapping_alternation``: an unbounded repeat over an alternation whose branches can start
  with the same character, ``(a|ab)*``;
* ``optional_overlap``: an unbounded repeat followed by an optional or repeated element that can
  match the same character, ``\\d+\\d*`` or ``\\w+_?\\w+``.

These are heuristics with false positives, and possessive repeats (``\\s++``) are judged as
ordinary ones, so a flagged pattern is reviewed rather than rewritten when its use is bounded.

**Measured worst case** (``timed_worst_case``). Probes are built from the characters the pattern
accepts: one run per representative character and one per pair of them, each followed by a
character the run cannot continue with, ``length`` characters long; each is tried alone and
after the literal text the pattern starts with (``codekavach:ignore``), because a keyword-anchored
pattern only reaches its repeats after the keyword. Each probe is matched with
``finditer`` (every start position, as the detectors run). Where the platform has an interval
timer the match is interrupted at the budget, so a catastrophic pattern costs the budget and not a
hang; without one (Windows) the probes are shortened to a fifth.

**Verdict.** A pattern is a failure when its measured worst case exceeds the budget or it is
statically risky, unless the allowlist (``tools/dev/regex_allowlist.toml``) names it with a
rationale saying why its use is bounded. The command exits 1 if any
pattern fails, 2 on a malformed allowlist. Diagnostics name the module and the pattern, never
input text: every probe is synthetic.
"""

import argparse
import ast
import contextlib
import dataclasses
import importlib
import json
import pkgutil
import re
import signal
import sys
import threading
import time
import tomllib
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

REPO_ROOT: Final = Path(__file__).resolve().parents[2]
DEFAULT_ALLOWLIST: Final = REPO_ROOT / "tools/dev/regex_allowlist.toml"
DEFAULT_BUDGET_MS: Final = 250.0
DEFAULT_LENGTH: Final = 5_000

_PARSER: Any = importlib.import_module("re._parser")
_UNBOUNDED: Final[int] = _PARSER.MAXREPEAT
_REPEATS: Final = frozenset({_PARSER.MAX_REPEAT, _PARSER.MIN_REPEAT, _PARSER.POSSESSIVE_REPEAT})
_RE_FUNCTIONS: Final = frozenset(
    {"compile", "search", "match", "fullmatch", "sub", "subn", "split", "findall", "finditer"}
)
_FLAG_NAMES: Final = {
    name: int(getattr(re, name))
    for name in ("A", "ASCII", "I", "IGNORECASE", "M", "MULTILINE", "S", "DOTALL", "X", "VERBOSE")
}
# The universe the character-set analysis works in: Latin-1 is enough to see overlaps.
_UNIVERSE: Final = frozenset(range(256))
_CATEGORY_SETS: Final = {
    "CATEGORY_DIGIT": frozenset(range(ord("0"), ord("9") + 1)),
    "CATEGORY_SPACE": frozenset(ord(c) for c in " \t\n\r\f\v"),
    "CATEGORY_WORD": frozenset(
        ord(c) for c in "_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    ),
    "CATEGORY_LINEBREAK": frozenset({ord("\n")}),
}
_FALLBACK_CHARACTERS: Final = ("a", "0", " ", "_", "-", ".", "/", "=")


@dataclass(frozen=True)
class PatternRef:
    """One pattern, its flags and where the audit found it."""

    pattern: str
    flags: int
    source: str


@dataclass(frozen=True)
class RiskReport:
    """The static verdict: the shapes found, empty when none."""

    reasons: tuple[str, ...]

    @property
    def risky(self) -> bool:
        return bool(self.reasons)


@dataclass(frozen=True)
class Timing:
    """The slowest probe: its time in milliseconds, its length, and whether it hit the budget."""

    worst_ms: float
    probe_length: int
    interrupted: bool


@dataclass(frozen=True)
class AuditRow:
    """One pattern's full verdict."""

    ref: PatternRef
    risk: RiskReport
    timing: Timing
    reviewed: str | None
    budget_ms: float

    @property
    def failed(self) -> bool:
        """Slow or risky in shape and not reviewed; a reviewed entry says why its use is bounded."""
        over = self.timing.interrupted or self.timing.worst_ms > self.budget_ms
        return (over or self.risk.risky) and self.reviewed is None


class AllowlistError(ValueError):
    """The allowlist file is missing a rationale or is not valid TOML."""


# --- finding the patterns ---------------------------------------------------------------------


def _flags_of(node: ast.expr | None) -> int | None:
    """The value of a flags argument written as ``re.X | re.Y``; ``None`` when not literal."""
    if node is None:
        return 0
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        left, right = _flags_of(node.left), _flags_of(node.right)
        return None if left is None or right is None else left | right
    if (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "re"
        and node.attr in _FLAG_NAMES
    ):
        return _FLAG_NAMES[node.attr]
    if isinstance(node, ast.Constant) and node.value == 0:
        return 0
    return None


def _literal_calls(tree: ast.AST) -> Iterator[tuple[str, int, int]]:
    """``(pattern, flags, line)`` of each ``re`` or ``safe_compile`` call on a literal pattern."""
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        func = node.func
        attribute = func.attr if isinstance(func, ast.Attribute) else None
        is_re = (
            isinstance(func, ast.Attribute)
            and isinstance(func.value, ast.Name)
            and func.value.id == "re"
            and attribute in _RE_FUNCTIONS
        )
        is_safe = isinstance(func, ast.Name) and func.id == "safe_compile"
        first = node.args[0]
        if not (is_re or is_safe) or not isinstance(first, ast.Constant):
            continue
        if not isinstance(first.value, str):
            continue
        keyword = next((k.value for k in node.keywords if k.arg == "flags"), None)
        positional = 1 if is_safe or (is_re and attribute == "compile") else None
        if keyword is None and positional is not None and len(node.args) > positional:
            keyword = node.args[positional]
        flags = _flags_of(keyword)
        if flags is not None:
            yield first.value, flags, node.lineno


def _reachable(value: object, depth: int = 0) -> Iterator[tuple[str, int]]:
    """Patterns and pattern specs reachable from ``value``."""
    if isinstance(value, re.Pattern):
        if isinstance(value.pattern, str):
            yield value.pattern, value.flags & ~re.UNICODE
        return
    if depth > 2 or isinstance(value, (str, bytes, type)):
        return
    if isinstance(value, (tuple, list, set, frozenset)):
        for item in value:
            yield from _reachable(item, depth + 1)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _reachable(item, depth + 1)
    elif dataclasses.is_dataclass(value):
        regex = getattr(value, "regex", None)
        if isinstance(regex, str):
            yield regex, int(getattr(value, "flags", 0) or 0)
        for field in dataclasses.fields(value):
            yield from _reachable(getattr(value, field.name, None), depth + 1)


def collect_patterns(package: str) -> list[PatternRef]:
    """Every pattern of ``package`` the three sources find, de-duplicated, in source order."""
    root = importlib.import_module(package)
    found: dict[tuple[str, int], PatternRef] = {}

    def add(pattern: str, flags: int, source: str) -> None:
        found.setdefault((pattern, flags & ~re.UNICODE), PatternRef(pattern, flags, source))

    for info in pkgutil.walk_packages(root.__path__, f"{package}."):
        module = importlib.import_module(info.name)
        file = getattr(module, "__file__", None)
        if file and file.endswith(".py"):
            tree = ast.parse(Path(file).read_text(encoding="utf-8"))
            for pattern, flags, line in _literal_calls(tree):
                add(pattern, flags, f"{info.name}:{line}")
        for name, value in sorted(vars(module).items()):
            if isinstance(value, type) and value.__module__ == info.name:
                for attribute, member in vars(value).items():
                    for pattern, flags in _reachable(member):
                        add(pattern, flags, f"{info.name}.{name}.{attribute}")
            elif not isinstance(value, type):
                for pattern, flags in _reachable(value):
                    add(pattern, flags, f"{info.name}.{name}")
    return list(found.values())


# --- the static verdict -----------------------------------------------------------------------


def _parse(pattern: str, flags: int) -> Any:
    return _PARSER.parse(pattern, flags & ~re.UNICODE)


def _class_set(items: Iterable[tuple[Any, Any]]) -> frozenset[int]:
    chars: set[int] = set()
    negate = False
    for op, argument in items:
        name = str(op)
        if name == "NEGATE":
            negate = True
        elif name == "LITERAL":
            chars.add(argument)
        elif name == "RANGE":
            chars.update(range(argument[0], min(argument[1], 255) + 1))
        elif name == "CATEGORY":
            category = str(argument)
            base = category.replace("CATEGORY_NOT_", "CATEGORY_").replace("UNI_", "")
            members = _CATEGORY_SETS.get(base, _UNIVERSE)
            chars.update(_UNIVERSE - members if "NOT_" in category else members)
        else:
            chars.update(_UNIVERSE)
    return _UNIVERSE - chars if negate else frozenset(chars)


def _children(op: Any, argument: Any) -> list[Any]:  # noqa: PLR0911 - one branch per opcode
    name = str(op)
    if op in _REPEATS:
        return [argument[2]]
    if name == "SUBPATTERN":
        return [argument[3]]
    if name == "BRANCH":
        return list(argument[1])
    if name in {"ASSERT", "ASSERT_NOT"}:
        return [argument[1]]
    if name == "ATOMIC_GROUP":
        return [argument]
    if name == "GROUPREF_EXISTS":
        return [part for part in argument[1:] if part is not None]
    return []


def _nullable_item(op: Any, argument: Any) -> bool:
    name = str(op)
    if op in _REPEATS:
        return bool(argument[0] == 0 or _nullable(argument[2]))
    if name in {"AT", "ASSERT", "ASSERT_NOT"}:
        return True
    if name in {"SUBPATTERN", "ATOMIC_GROUP"}:
        return _nullable(argument[3] if name == "SUBPATTERN" else argument)
    if name == "BRANCH":
        return any(_nullable(branch) for branch in argument[1])
    return False


def _nullable(sequence: Any) -> bool:
    return all(_nullable_item(op, argument) for op, argument in sequence)


def _first_item(op: Any, argument: Any) -> frozenset[int]:  # noqa: PLR0911 - one per opcode
    name = str(op)
    if name == "LITERAL":
        return frozenset({argument}) if argument < 256 else frozenset()
    if name == "NOT_LITERAL":
        return _UNIVERSE - {argument}
    if name == "IN":
        return _class_set(argument)
    if name in {"ANY", "GROUPREF", "GROUPREF_EXISTS", "CATEGORY"}:
        return _UNIVERSE
    if op in _REPEATS:
        return _first(argument[2])
    if name == "SUBPATTERN":
        return _first(argument[3])
    if name == "ATOMIC_GROUP":
        return _first(argument)
    if name == "BRANCH":
        return frozenset().union(*(_first(branch) for branch in argument[1]))
    return frozenset()


def _first(sequence: Any) -> frozenset[int]:
    """The characters a match of ``sequence`` can start with (within Latin-1)."""
    chars: set[int] = set()
    for op, argument in sequence:
        chars.update(_first_item(op, argument))
        if not _nullable_item(op, argument):
            break
    return frozenset(chars)


def _unbounded_chars(sequence: Any) -> frozenset[int]:
    """The characters the unbounded repeats inside ``sequence`` can start a repetition with."""
    chars: set[int] = set()
    for op, argument in sequence:
        if op in _REPEATS and argument[1] == _UNBOUNDED:
            chars.update(_first(argument[2]))
        for child in _children(op, argument):
            chars.update(_unbounded_chars(child))
    return frozenset(chars)


def _ambiguous_nesting(body: Any) -> bool:
    """True when an unbounded repeat inside ``body`` can also start the next repetition of it.

    ``(a+)+`` and ``(\\w+\\s?)+`` are ambiguous: a run of ``a`` splits between the inner and the
    outer repeat in exponentially many ways. ``(?:\\.\\d+)+`` is not: every repetition starts
    with a dot the inner repeat cannot consume.
    """
    inner = _unbounded_chars(body)
    return bool(inner and inner & _first(body))


def _overlapping_branches(sequence: Any) -> bool:
    """True when an alternation directly inside ``sequence`` has two branches that start alike."""
    for op, argument in sequence:
        name = str(op)
        if name == "BRANCH":
            starts = [_first(branch) for branch in argument[1]]
            if any(a & b for i, a in enumerate(starts) for b in starts[i + 1 :]):
                return True
        if name == "SUBPATTERN" and _overlapping_branches(argument[3]):
            return True
    return False


def _walk(sequence: Any, reasons: set[str]) -> None:
    items = list(sequence)
    for index, (op, argument) in enumerate(items):
        if op in _REPEATS and op != _PARSER.POSSESSIVE_REPEAT and argument[1] == _UNBOUNDED:
            body = argument[2]
            if _ambiguous_nesting(body):
                reasons.add("nested_quantifier")
            if _overlapping_branches(body):
                reasons.add("overlapping_alternation")
            accepted = _first(body)
            for next_op, next_argument in items[index + 1 :]:
                optional = next_op in _REPEATS or _nullable_item(next_op, next_argument)
                if not optional:
                    break
                if next_op in _REPEATS and accepted & _first(next_argument[2]):
                    reasons.add("optional_overlap")
                    break
        for child in _children(op, argument):
            _walk(child, reasons)


def static_risk(pattern: str, flags: int = 0) -> RiskReport:
    """The super-linear shapes found in ``pattern`` (see the module docstring)."""
    reasons: set[str] = set()
    _walk(_parse(pattern, flags), reasons)
    return RiskReport(tuple(sorted(reasons)))


# --- the measured worst case ------------------------------------------------------------------


def _representatives(pattern: str, flags: int) -> list[str]:
    """A few characters the pattern accepts at its repeats, then a fixed fallback set."""
    chosen: list[str] = []

    def visit(sequence: Any) -> None:
        for op, argument in sequence:
            if op in _REPEATS:
                accepted = sorted(_first(argument[2]))
                printable = [c for c in accepted if 32 <= c < 127] or accepted
                for code in (printable[0], printable[len(printable) // 2]) if printable else ():
                    if chr(code) not in chosen:
                        chosen.append(chr(code))
            for child in _children(op, argument):
                visit(child)

    visit(_parse(pattern, flags))
    for char in _FALLBACK_CHARACTERS:
        if char not in chosen:
            chosen.append(char)
    return chosen[:8]


def _literal_prefix(sequence: Any) -> str:
    """The literal text every match starts with (the first branch of a leading alternation)."""
    prefix: list[str] = []
    for op, argument in sequence:
        if op is _PARSER.AT:
            continue
        if op is _PARSER.LITERAL:
            prefix.append(chr(argument))
            continue
        if op is _PARSER.SUBPATTERN:
            prefix.append(_literal_prefix(argument[3]))
        elif op is _PARSER.BRANCH:
            prefix.append(_literal_prefix(argument[1][0]))
        break
    return "".join(prefix)


def _probes(pattern: str, flags: int, length: int) -> Iterator[str]:
    """Long runs of the characters the pattern repeats, alone and after its literal start.

    The start matters for a pattern that is anchored on a keyword: ``ignore:`` followed by a long
    run of blanks reaches the repeats that a run of blanks alone never does.
    """
    chars = _representatives(pattern, flags)
    prefixes = dict.fromkeys(["", _literal_prefix(_parse(pattern, flags))])
    for prefix in prefixes:
        for char in chars:
            yield prefix + char * length + "\x00"
        for index, first in enumerate(chars[:5]):
            for second in chars[index + 1 : 5]:
                yield prefix + (first + second) * (length // 2) + "\x00"


class _Interrupted(Exception):  # noqa: N818 - a control-flow signal, not an error
    pass


@contextlib.contextmanager
def _deadline(seconds: float) -> Iterator[bool]:
    """Interrupt the block after ``seconds`` of processor time; yields whether that is possible.

    Processor time, because a busy machine must not turn a fast pattern into a slow one.
    """
    usable = hasattr(signal, "setitimer") and threading.current_thread() is threading.main_thread()
    if not usable:
        yield False
        return

    def expire(_signum: int, _frame: object) -> None:
        raise _Interrupted

    previous_handler = signal.signal(signal.SIGVTALRM, expire)
    previous_timer = signal.setitimer(signal.ITIMER_VIRTUAL, seconds)
    try:
        yield True
    finally:
        signal.setitimer(signal.ITIMER_VIRTUAL, 0)
        signal.signal(signal.SIGVTALRM, previous_handler)
        if previous_timer[0]:
            signal.setitimer(signal.ITIMER_VIRTUAL, *previous_timer)


def timed_worst_case(
    pattern: str,
    *,
    flags: int = 0,
    budget_ms: float = DEFAULT_BUDGET_MS,
    length: int = DEFAULT_LENGTH,
) -> Timing:
    """The slowest adversarial probe for ``pattern``; stops at the budget where it can."""
    compiled = re.compile(pattern, flags)
    worst = Timing(0.0, 0, interrupted=False)
    for probe in _probes(pattern, flags, length):
        started = time.process_time()
        try:
            with _deadline(budget_ms / 1000) as timed:
                if not timed:
                    probe = probe[: max(len(probe) // 5, 1)]  # noqa: PLW2901 - no interrupt here
                for _match in compiled.finditer(probe):
                    pass
        except _Interrupted:
            return Timing(budget_ms, len(probe), interrupted=True)
        elapsed = (time.process_time() - started) * 1000
        if elapsed > worst.worst_ms:
            worst = Timing(elapsed, len(probe), interrupted=False)
    return worst


# --- the allowlist and the report -------------------------------------------------------------


def load_allowlist(path: Path) -> dict[str, str]:
    """``pattern -> rationale`` from the allowlist; every entry needs a non-empty rationale."""
    if not path.exists():
        return {}
    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as error:
        raise AllowlistError(f"{path.name}: {error}") from error
    reviewed: dict[str, str] = {}
    for index, entry in enumerate(document.get("pattern", [])):
        pattern, rationale = entry.get("pattern"), entry.get("rationale")
        if not isinstance(pattern, str) or not isinstance(rationale, str) or not rationale.strip():
            raise AllowlistError(f"{path.name}: entry {index + 1} needs a pattern and a rationale")
        reviewed[pattern] = rationale.strip()
    return reviewed


def audit(
    refs: Sequence[PatternRef],
    allowlist: dict[str, str],
    *,
    budget_ms: float = DEFAULT_BUDGET_MS,
    length: int = DEFAULT_LENGTH,
) -> list[AuditRow]:
    """The verdict for every pattern in ``refs``."""
    return [
        AuditRow(
            ref=ref,
            risk=static_risk(ref.pattern, ref.flags),
            timing=timed_worst_case(
                ref.pattern, flags=ref.flags, budget_ms=budget_ms, length=length
            ),
            reviewed=allowlist.get(ref.pattern),
            budget_ms=budget_ms,
        )
        for ref in refs
    ]


def _as_json(rows: Sequence[AuditRow]) -> str:
    return json.dumps(
        [
            {
                "source": row.ref.source,
                "pattern": row.ref.pattern,
                "flags": row.ref.flags,
                "static": list(row.risk.reasons),
                "worst_ms": round(row.timing.worst_ms, 3),
                "probe_length": row.timing.probe_length,
                "interrupted": row.timing.interrupted,
                "reviewed": row.reviewed,
                "failed": row.failed,
            }
            for row in rows
        ],
        indent=2,
    )


def _as_table(rows: Sequence[AuditRow]) -> str:
    lines = [f"{'verdict':8} {'worst ms':>9} {'static':28} source"]
    for row in sorted(rows, key=lambda r: (not r.failed, -r.timing.worst_ms)):
        verdict = "FAIL" if row.failed else ("reviewed" if row.reviewed else "ok")
        static = ",".join(row.risk.reasons) or "-"
        lines.append(f"{verdict:8} {row.timing.worst_ms:9.2f} {static:28} {row.ref.source}")
    failed = sum(row.failed for row in rows)
    lines.append(f"{len(rows)} patterns, {failed} failed")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--package", default="codekavach")
    parser.add_argument("--format", choices=("table", "json"), default="table")
    parser.add_argument("--budget-ms", type=float, default=DEFAULT_BUDGET_MS)
    parser.add_argument("--length", type=int, default=DEFAULT_LENGTH)
    parser.add_argument("--allowlist", type=Path, default=DEFAULT_ALLOWLIST)
    args = parser.parse_args(argv)
    try:
        allowlist = load_allowlist(args.allowlist)
    except AllowlistError as error:
        print(f"audit_regexes: {error}", file=sys.stderr)
        return 2
    rows = audit(
        collect_patterns(args.package), allowlist, budget_ms=args.budget_ms, length=args.length
    )
    print(_as_json(rows) if args.format == "json" else _as_table(rows))
    return 1 if any(row.failed for row in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
