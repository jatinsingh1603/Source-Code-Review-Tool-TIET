"""Asks the rule that reported a finding about the corrected code (issue 247).

Owning epic: E23. The corrected code a model writes is a suggestion that nobody has tried. This
module parses it in the language of the finding, under the imports of the file it is meant for, and
runs the same rule on it; for a data flow it runs the taint engine on it with every value that the
example does not explain taken to come from outside. The answer is one of three:

* ``no_longer_fires``: the same rule finds nothing in it. That is not a proof that it is right;
* ``still_present``: the same rule fires, or an outside value reaches the same kind of call;
* ``not_checked``, with the reason.

**Baseline.** Out of its place in the project a flaw can become invisible to a rule. The same check
is therefore first run on the original function, cut out in the same way: when it does not fire
there, its silence about the example would mean nothing, and the result is ``not_checked``.

The example is untrusted text. It is kept in memory, never written to disk or to a cache, and never
run; its size, the parse, the rule and the taint pass are all bounded.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass, replace
from textwrap import dedent
from typing import Final, NamedTuple

from codekavach.analysis.rules.builtin import default_registry
from codekavach.analysis.rules.matcher import Matcher
from codekavach.analysis.taint.catalogue import (
    LANGUAGE_FAMILY,
    SINK_CLASSES,
    Binding,
    sink_kind,
)
from codekavach.analysis.taint.defuse import Site, reads_of
from codekavach.analysis.taint.interproc import compute_summaries, make_lookup
from codekavach.analysis.taint.ir import Call, IRFunction, IRModule, Op
from codekavach.analysis.taint.lowering import get_lowering
from codekavach.analysis.taint.origins import Origins
from codekavach.analysis.taint.project import ProjectIndex, calls_of
from codekavach.analysis.taint.propagate import (
    Budget,
    BudgetExceededError,
    FlowWitness,
    Seed,
    propagate_bound,
)
from codekavach.analysis.taint.stage import LANGUAGES, TAINT_ENGINE
from codekavach.analysis.taint.state import TaintState
from codekavach.analysis.taint.strings import last_segment
from codekavach.analysis.verify.code import CodeFile, ScanCode
from codekavach.analysis.verify.evidence import contexts_of, kinds_of
from codekavach.analysis.verify.flow import FunctionFlow
from codekavach.analysis.verify.guards import Reader
from codekavach.config.models.root import Settings
from codekavach.core.models import Candidate, Language, Location
from codekavach.core.models.check import ExampleReason, ExampleStatus
from codekavach.core.models.text import split_lines
from codekavach.core.models.verdict import MAX_EXAMPLE_CHARS
from codekavach.parsing.models import ParsedFile
from codekavach.parsing.parser import parse
from codekavach.privacy.restore.models import RestoredExample

RULES_ENGINE: Final = "codekavach-rules"
BUILTIN_ENGINE: Final = "codekavach.rules"
MAX_RESTORED_CHARS: Final = 4 * MAX_EXAMPLE_CHARS  # real names can be longer than their stand-ins
MAX_BASELINE_CHARS: Final = 60_000
MAX_IMPORT_LINES: Final = 200
STEP_SECONDS: Final = 2.0  # each of parse, rule and taint, for one text

_NAMES: Final[dict[str, Language]] = {
    "py": Language.PYTHON,
    "python3": Language.PYTHON,
    "js": Language.JAVASCRIPT,
    "jsx": Language.JAVASCRIPT,
    "node": Language.JAVASCRIPT,
    "nodejs": Language.JAVASCRIPT,
    "ts": Language.TYPESCRIPT,
    "tsx": Language.TYPESCRIPT,
    "c#": Language.CSHARP,
    "cs": Language.CSHARP,
    "c++": Language.CPP,
    "golang": Language.GO,
    "rb": Language.RUBY,
    "kt": Language.KOTLIN,
}
_SAME_FAMILY: Final = frozenset({Language.JAVASCRIPT, Language.TYPESCRIPT})
_WRAPPERS: Final[dict[Language, tuple[tuple[str, str], ...]]] = {
    Language.JAVA: (("class Example {", "}"), ("class Example { void example() {", "}}")),
    Language.CSHARP: (("class Example {", "}"), ("class Example { void Example1() {", "}}")),
    Language.KOTLIN: (("fun example() {", "}"),),
    Language.GO: (("func example() {", "}"),),
    Language.C: (("void example(void) {", "}"),),
    Language.CPP: (("void example() {", "}"),),
    Language.PHP: (("<?php", ""),),
    Language.JAVASCRIPT: (("class Example {", "}"),),
    Language.TYPESCRIPT: (("class Example {", "}"),),
}
"""What a fragment needs around it before the grammar of its language accepts it."""
_CONSTANT: Final = re.compile(r"\A[A-Z][A-Z0-9_]*\Z")
_SHELL: Final = re.compile(
    r"""\bshell\s*[=:]\s*(?!False\b|false\b)|["'](?:[\w/]*/)?(?:ba|da|k|z)?sh["']|"""
    r"""["'](?:cmd|powershell|pwsh)(?:\.exe)?["']"""
)
"""A call that asks for a shell, or starts one itself."""
_SEED: Final = "example."
_OWN: Final = frozenset({"self", "cls", "this", "super"})


class ExampleResult(NamedTuple):
    """The result for one example."""

    status: ExampleStatus
    reason: ExampleReason | None = None


class _UncheckedError(Exception):
    """The text cannot be checked; ``reason`` says why."""

    def __init__(self, reason: ExampleReason) -> None:
        super().__init__(reason)
        self.reason: ExampleReason = reason


@dataclass(frozen=True, slots=True)
class _Text:
    """A parsed text and the lines of it that are the code under test."""

    parsed: ParsedFile
    first: int
    last: int
    is_function: bool = False  # a whole function of the project, cut out

    def holds(self, line: int) -> bool:
        return self.first <= line <= self.last


def language_of(name: str, default: Language) -> Language | None:
    """The language a model named; an empty name means the finding's, an unknown one ``None``."""
    said = name.strip().lower()
    if not said:
        return default
    if said in _NAMES:
        return _NAMES[said]
    try:
        return Language(said)
    except ValueError:
        return None


class ExampleChecker:
    """Checks examples against the rules and catalogues of one scan."""

    def __init__(self, code: ScanCode, settings: Settings) -> None:
        self._code = code
        self._parsing = settings.parsing.model_copy(
            update={"timeout_seconds": min(settings.parsing.timeout_seconds, STEP_SECONDS)}
        )
        self._taint = settings.taint.model_copy(
            update={"timeout_seconds": min(settings.taint.timeout_seconds, STEP_SECONDS)}
        )
        self._matcher: Matcher | None = None
        self._builtin = default_registry()

    def check(self, example: RestoredExample, candidate: Candidate) -> ExampleResult:
        """What the rule of ``candidate`` says about ``example``."""
        try:
            return ExampleResult(self._check(example, candidate))
        except _UncheckedError as unchecked:
            return ExampleResult("not_checked", unchecked.reason)
        except (RecursionError, BudgetExceededError):  # hostile or absurd text, not a fault of ours
            return ExampleResult("not_checked", "too_large")

    def _check(self, example: RestoredExample, candidate: Candidate) -> ExampleStatus:
        place = candidate.primary_location
        file = self._code.file(place.path)
        if file is None or candidate.engine not in {TAINT_ENGINE, RULES_ENGINE, BUILTIN_ENGINE}:
            raise _UncheckedError("engine_not_available")
        language = language_of(example.language, file.language)
        if language is not file.language and not {language, file.language} <= _SAME_FAMILY:
            raise _UncheckedError("other_language")
        if len(example.code) > MAX_RESTORED_CHARS:
            raise _UncheckedError("too_large")
        text = self._read(file, example.code)
        original = self._original(file, place)
        flows = file.language in LANGUAGES and bool(kinds_of(candidate))
        if candidate.engine != TAINT_ENGINE:
            if not self._fires(original, candidate):
                raise _UncheckedError("no_baseline")
            if self._fires(text, candidate):
                if self._sanitised(text, original, candidate):
                    raise _UncheckedError("own_check")
                return "still_present"
            if not flows:
                return "no_longer_fires"
        return self._flows_in(text, original, candidate)

    # --- the texts ---------------------------------------------------------------------------

    def _read(self, file: CodeFile, body: str) -> _Text:
        """``body`` under the imports of ``file``, with what its grammar needs around it."""
        body = dedent(body.expandtabs(4)).strip("\n")
        imports = _imports(file)
        if file.language is Language.GO:
            imports = f"package example\n{imports}"
        for before, after in (("", ""), *_WRAPPERS.get(file.language, ())):
            head = (
                f"{before}\n{imports}" if file.language is Language.PHP else f"{imports}\n{before}"
            ).strip("\n")
            head = f"{head}\n" if head else ""
            parsed = parse(
                file.file.path, file.language, f"{head}{body}\n{after}\n", settings=self._parsing
            )
            if parsed.timed_out:
                raise _UncheckedError("too_large")
            if parsed.error_count == 0 and parsed.tree is not None:
                first = head.count("\n") + 1
                text = _Text(parsed, first, first + body.count("\n"))
                if _has_code(text):  # PHP without its opening tag parses as plain text
                    return text
        raise _UncheckedError("not_parseable")

    def _original(self, file: CodeFile, place: Location) -> _Text:
        """The function the finding is in, or its statement, cut out like an example."""
        lines = split_lines(file.parsed.source.expose())
        around = file.function_at(place) or place
        try:
            for cut in (around, place):
                body = "\n".join(lines[cut.start_line - 1 : cut.end_line])
                if len(body) <= MAX_BASELINE_CHARS:
                    found = self._read(file, body)
                    return replace(found, is_function=cut is not place)
        except _UncheckedError:
            pass
        raise _UncheckedError("no_baseline")

    # --- the same rule -----------------------------------------------------------------------

    def _fires(self, text: _Text, candidate: Candidate) -> bool:
        """Whether the rule that reported ``candidate`` reports the code of ``text``."""
        if candidate.engine == BUILTIN_ENGINE:
            table = self._code.table_of(text.parsed)
            return any(
                found.rule_id == candidate.rule_id and text.holds(found.primary_location.start_line)
                for generator in self._builtin.for_language(text.parsed.language)
                for found in generator.generate(text.parsed, table)
            )
        if self._matcher is None:
            self._matcher = Matcher.for_packs(self._code.packs, rule_seconds=STEP_SECONDS)[0]
        rules = [
            rule for pack in self._code.packs for rule in pack.rules if rule.id == candidate.rule_id
        ]
        if not rules:
            raise _UncheckedError("engine_not_available")
        result = self._matcher.match_detailed(text.parsed, rules)
        if result.failures:
            raise _UncheckedError("check_failed")
        index = text.parsed.line_index
        return index is not None and any(
            text.holds(
                index.location(text.parsed.path, match.start_byte, match.end_byte).start_line
            )
            for match in result.matches
        )

    def _sanitised(self, text: _Text, original: _Text, candidate: Candidate) -> bool:
        """Whether the example adds a sanitiser of the catalogues that is right for this flaw.

        A rule that only looks at the shape of a call also fires on
        ``system('ls ' . escapeshellarg($x))``, and that does not say that the flaw is still there.
        """
        contexts = contexts_of(kinds_of(candidate))
        family = LANGUAGE_FAMILY.get(text.parsed.language.value, text.parsed.language.value)
        listed = {
            last_segment(entry.symbol or (entry.pattern or "").split("(", 1)[0])
            for catalogue in self._code.catalogues
            if catalogue.language == family
            for entry in catalogue.items()
            if entry.kind is not None
            and entry.kind.value == "sanitiser"
            and contexts.intersection(entry.covers)
        }
        used, before = (
            {name for place, name in item.parsed.identifiers() if item.holds(place.start_line)}
            for item in (text, original)
        )
        return bool(listed & (used - before))

    # --- the same data flow ------------------------------------------------------------------

    def _flows_in(self, text: _Text, original: _Text, candidate: Candidate) -> ExampleStatus:
        """What the taint engine says about outside values in ``text``."""
        by_taint = candidate.engine == TAINT_ENGINE
        kinds = _same_weakness(kinds_of(candidate))
        before = self._lowered(original)
        flows, tainted = self._propagate(before, original, kinds, known=None)
        if by_taint and not flows:
            raise _UncheckedError("no_baseline")
        ours = {name for function in before.functions for name in _names(function)}
        after = self._lowered(text)
        binding = self._binding(after)
        found, _ = self._propagate(after, text, kinds, known=ours - tainted)
        if any(
            not (
                flow.uncertain or _guarded(after, flow, binding) or _as_arguments(after, text, flow)
            )
            for flow in found
        ):
            return "still_present"
        if by_taint and (  # through a check of its own, without a shell, or by another name
            found or self._unbound(after, text, kinds, ours) or self._fires_for(text, kinds)
        ):
            raise _UncheckedError("own_check")
        return "no_longer_fires"

    def _unbound(
        self, module: IRModule, text: _Text, kinds: frozenset[str], ours: set[str]
    ) -> bool:
        """Whether a call has the name of a dangerous one and nothing says what it is.

        ``execSync(command)`` without its import is no sink to the taint engine. That is a gap in
        the example, and not a reason to say that the flaw is gone.
        """
        known = ours | {name for name, _ in module.aliases}
        known |= {item.bound for item in module.imports if item.bound}
        known |= {item.name for item in module.functions}
        known |= {item.name for item in module.classes}
        family = LANGUAGE_FAMILY.get(module.language, module.language)
        listed = {
            entry.symbol
            for catalogue in self._code.catalogues
            if catalogue.language == family
            for entry in catalogue.items()
            if entry.symbol is not None and sink_kind(entry) in kinds
        }
        members = {last_segment(symbol) for symbol in listed}
        for function in module.functions:
            for call in calls_of(function):
                name = call.callee.text
                head = name.partition(".")[0]
                if head in known or call.callee.symbol or not text.holds(call.location.start_line):
                    continue
                if (name in members if call.receiver is None else name in listed) and any(
                    not _CONSTANT.match(place.base) for place in reads_of(call)
                ):
                    return True
        return False

    def _fires_for(self, text: _Text, kinds: frozenset[str]) -> bool:
        """Whether a built-in rule for the same weakness reports the code of ``text``."""
        wanted = {cwe for kind in kinds for cwe in SINK_CLASSES[kind].cwe}
        table = self._code.table_of(text.parsed)
        return any(
            wanted.intersection(found.cwe) and text.holds(found.primary_location.start_line)
            for generator in self._builtin.for_language(text.parsed.language)
            for found in generator.generate(text.parsed, table)
        )

    def _binding(self, module: IRModule) -> Binding:
        index = ProjectIndex()
        index.add(module)
        return Binding(
            self._code.catalogues,
            module.aliases,
            module.language,
            packages=self._code.packages | index.packages(),
            origins=Origins(index),
        )

    def _lowered(self, text: _Text) -> IRModule:
        table = self._code.table_of(text.parsed)
        module = get_lowering(text.parsed.language, self._taint).lower(text.parsed, table)
        if module.degraded_reason or not all(item.is_analysed for item in module.functions):
            raise _UncheckedError("too_large")
        return module

    def _propagate(
        self, module: IRModule, text: _Text, kinds: frozenset[str], *, known: set[str] | None
    ) -> tuple[list[FlowWitness], set[str]]:
        """The flows of ``module`` into calls of ``kinds``, and the names that hold taint.

        Every name that ``module`` uses is taken to hold an outside value, except what it imports
        or defines, constants, and the names in ``known``: names of the original function that hold
        no outside value there.
        """
        index = ProjectIndex()
        index.add(module)
        binding = self._binding(module)
        lookup = make_lookup(
            index, compute_summaries(index, lambda _: binding, self._taint), module.path
        )
        budget = Budget.of(self._taint.timeout_seconds)
        given = {item.bound for item in module.imports if item.bound} | {
            name for name, _ in module.aliases
        }
        given |= {item.name for item in module.functions}
        given |= {item.name for item in module.classes} | (known or set())
        flows: list[FlowWitness] = []
        tainted: set[str] = set()

        def observe(states: dict[int, TaintState]) -> None:
            for state in states.values():
                tainted.update(place.base for place, facts in state.entries.values() if facts)

        for function in module.functions:
            names = {
                name
                for name in _names(function)
                if name not in given and name not in _OWN and not _CONSTANT.match(name)
            }
            if text.is_function:  # it says itself what comes from outside
                names &= {*function.params, *function.captured}
            seeds = {
                name: Seed(f"{_SEED}{name}", "example", "outside value") for name in sorted(names)
            }
            flows += propagate_bound(
                function,
                binding,
                budget=budget,
                settings=self._taint,
                observe=observe,
                seeds=seeds,
                lookup=lookup,
            )
        return (
            [f for f in flows if f.sink.kind in kinds and text.holds(f.sink_location.start_line)],
            tainted,
        )


def _imports(file: CodeFile) -> str:
    """The import statements of the file, without the code between them."""
    lines = split_lines(file.parsed.source.expose())
    found: dict[tuple[int, int], str] = {}
    for ref in file.table.imports:
        place = ref.location
        if len(found) >= MAX_IMPORT_LINES:
            break
        found[place.start_line, place.end_line] = dedent(
            "\n".join(lines[place.start_line - 1 : place.end_line])
        )
    return "\n".join(text for _, text in sorted(found.items()))


def _has_code(text: _Text) -> bool:
    """Whether the text has a name or a literal of its own: a comment alone proves nothing."""
    return any(text.holds(place.start_line) for place, _ in text.parsed.identifiers())


def _names(function: IRFunction) -> Iterable[str]:
    """Every name the function reads, its parameters included."""
    return {
        *function.params,
        *(
            place.base
            for block in function.blocks
            for stmt in block.stmts
            for place in reads_of(stmt)
        ),
    }


def _guarded(module: IRModule, flow: FlowWitness, binding: Binding) -> bool:
    """Whether a test in front of the call says what the value is (``guards.py``).

    ``if not name: return`` lets every hostile text through, so the flaw is still there.
    """
    if not flow.guards:
        return False
    place = flow.sink_location
    for function in module.functions:
        sites = [
            Site(block.id, index)
            for block in function.blocks
            for index, stmt in enumerate(block.stmts)
            if isinstance(stmt, Call)
            and (stmt.location.start_line, stmt.location.start_col)
            == (place.start_line, place.start_col)
        ]
        if sites:
            view = _about(FunctionFlow(function, sites), flow)
            return any(
                Reader(binding.words, view, gate.site, contexts_of([flow.sink.kind])).tells(
                    gate.branch.condition, holds=gate.holds
                )
                for gate, _ in view.gates
            )
    return True  # the call is not in the text itself: nobody can say


def _about(view: FunctionFlow, flow: FlowWitness) -> FunctionFlow:
    """``view`` for the name that ``flow`` starts from: a test of another name does not guard it."""
    name = flow.source_id.removeprefix(_SEED)
    ours = next((origin for origin in view.read if origin.name == name), None)
    return view if ours is None else view.only(ours._replace(steps=()))


def _as_arguments(module: IRModule, text: _Text, flow: FlowWitness) -> bool:
    """Whether the value is one argument of a program that is started without a shell.

    The catalogues list the call, not how it is made, so ``run(["ls", name])`` is a flow into a
    shell sink like ``run("ls " + name, shell=True)``. It is also the usual correction.
    """
    if flow.sink.kind != "shell" or flow.arg_index is None or flow.arg_index < 0:
        return False
    place = flow.sink_location
    calls = [
        stmt
        for function in module.functions
        for block in function.blocks
        for stmt in block.stmts
        if isinstance(stmt, Call)
        and (stmt.location.start_line, stmt.location.start_col)
        == (place.start_line, place.start_col)
        and flow.arg_index < len(stmt.args)
    ]
    lines = split_lines(text.parsed.source.expose())
    code = "\n".join(lines[place.start_line - 1 : place.end_line])
    return (
        bool(calls)
        and not _SHELL.search(code)
        and all(
            isinstance(value := call.args[flow.arg_index], Op) and value.style == "collection"
            for call in calls
        )
    )


def _same_weakness(kinds: frozenset[str]) -> frozenset[str]:
    """``kinds`` and the kinds that stand for the same weakness under another name."""
    cwes = {cwe for kind in kinds for cwe in SINK_CLASSES[kind].cwe}
    return frozenset(kind for kind, item in SINK_CLASSES.items() if cwes & set(item.cwe))


__all__ = ["ExampleChecker", "ExampleResult", "language_of"]
