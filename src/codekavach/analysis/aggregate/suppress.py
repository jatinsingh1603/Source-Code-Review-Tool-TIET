"""Suppressions with a mandatory justification (#240, ADR-0029).

Inline: a comment ``codekavach:ignore[<rule-or-CWE>,...] -- <justification>`` on the finding's line
or the line above (``#``, ``//``, ``--`` and ``/* */`` styles all work, only the marker is matched).
``codekavach:ignore[<rule>] until 2027-03-01 -- <justification>`` ends on its own. A marker without
a justification is ignored and reported as such, so a bare ``ignore`` never silences anything.

File: ``.codekavach/suppressions.yaml``::

    suppressions:
      - rule: iac.docker.root-user        # rule id, CWE-<n>, or a pattern such as "iac.*" or "*"
        path: deploy/**                    # glob, from the project root or the scanned directory
        justification: "Sidecar runs in a locked-down namespace."
        approved_by: "Platform security"   # optional, shown in every report
        expires: 2027-03-01                # optional ISO date

A suppressed candidate stays in the scan. :func:`decide` says, for each candidate an entry names,
whether the entry is in effect, and every report shows the finding with who, why and until when.
Three things keep an entry from taking effect: the change under review added it, a rule of the
organisation forbids it, or it has expired. An entry that cannot be read silences nothing.
"""

import fnmatch
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any, Final

import yaml

from codekavach.config.models.aggregate import AggregateSettings
from codekavach.core.models import Candidate, FindingDecision
from codekavach.core.models.canonical import canonical_json, sha256_hex
from codekavach.core.models.change import MAX_JUSTIFICATION
from codekavach.ingest.encoding import read_source_text

_INLINE: Final = re.compile(
    r"codekavach:ignore(?:\[(?P<ids>[^\]]*)\])?"
    r"(?:\s++until\s++(?P<until>[0-9]{4}-[0-9]{2}-[0-9]{2})(?=\s|$|[-:*]))?"
    # The end of a comment is tried first: the "--" of "-->" introduces no reason.
    r"\s*+(?:(?:\*/|-->)?\s*+$|(?:--|:|-)(?P<why>.*))",
    re.I,
)
_COMMENT_ENDS: Final = ("*/", "-->")
_COMMENT_STARTS: Final = ("#", "//", "--", "/*", "<!--", ";")
_WILD: Final = re.compile(r"[*?\[]")
DEFAULT_RELATIVE: Final = Path(".codekavach") / "suppressions.yaml"
MAX_FILE_BYTES: Final = 1024 * 1024
MARKER: Final = "codekavach:ignore"

PROPOSED: Final = "added or altered by the change under review"
UNKNOWN_BASE: Final = "the base of the change does not show that it was there before"
FORBIDDEN_WILDCARD: Final = "the organisation forbids suppressions that name no single rule"
FORBIDDEN_INLINE: Final = "the organisation forbids suppressions inside the code"
FORBIDDEN_BASELINE: Final = "the organisation forbids a baseline kept in the project"
NO_EXPIRY: Final = "the organisation asks for an expiry date, and it has none"


@dataclass(frozen=True)
class FileRule:
    """One entry of the suppressions file."""

    rule: str
    path: str
    justification: str
    expires: date | None = None
    approved_by: str | None = None
    line: int | None = None

    @property
    def key(self) -> str:
        """What the entry says, without where it stands: moving an entry does not alter it."""
        return sha256_hex(
            canonical_json(
                [
                    self.rule,
                    self.path,
                    self.justification,
                    self.expires.isoformat() if self.expires else None,
                    self.approved_by,
                ]
            )
        )


@dataclass(frozen=True)
class Entry:
    """One item of the file with its state: ``active``, ``expired`` or ``invalid``."""

    rule: FileRule
    state: str
    problem: str | None = None


@dataclass(frozen=True)
class RuleFile:
    """What the suppressions file holds; ``problem`` when it could not be read as a whole."""

    entries: tuple[Entry, ...] = ()
    problem: str | None = None

    @property
    def rules(self) -> list[FileRule]:
        """The entries that silence something."""
        return [entry.rule for entry in self.entries if entry.state == "active"]

    def problems(self, name: str) -> list[str]:
        """A sentence for the file, or for each entry, that could not be used."""
        if self.problem is not None:
            return [f"The suppressions file {name} {self.problem}, so it suppresses nothing."]
        return [
            f"An entry of {name}"
            + (f" (line {entry.rule.line})" if entry.rule.line else "")
            + f" suppresses nothing: {entry.problem}."
            for entry in self.entries
            if entry.problem is not None
        ]


def today_here() -> date:
    """The calendar date where the scanner runs; an expiry date is a date, not a moment."""
    return date.today()  # noqa: DTZ011


def _text_of(item: dict[Any, Any], name: str, default: str = "") -> str:
    """The value of ``name`` as text; a list or a mapping there is no text."""
    value = item.get(name, default)
    return str(value).strip() if isinstance(value, str | int | float) else ""


def _expiry(value: Any) -> tuple[date | None, bool]:
    """The expiry date and whether ``value`` is one (absent counts as valid)."""
    if value is None:
        return None, True
    if isinstance(value, datetime):
        return value.date(), True
    if isinstance(value, date):
        return value, True
    try:
        return date.fromisoformat(value.strip()), True
    except (AttributeError, ValueError):
        return None, False


def _lines_of(text: str) -> list[int]:
    """The line of each item of ``suppressions``."""
    root = yaml.compose(text, Loader=yaml.SafeLoader)
    if not isinstance(root, yaml.MappingNode):
        return []
    for key, value in root.value:
        if getattr(key, "value", None) == "suppressions" and isinstance(value, yaml.SequenceNode):
            return [node.start_mark.line + 1 for node in value.value]
    return []


def _entry(item: Any, line: int | None, now: date) -> Entry:
    if not isinstance(item, dict):
        return Entry(FileRule("", "**", "", line=line), "invalid", "it is not a mapping")
    expires, valid = _expiry(item.get("expires"))
    rule = FileRule(
        rule=_text_of(item, "rule")[:512],
        path=_text_of(item, "path", "**") or "**",
        justification=_text_of(item, "justification")[:MAX_JUSTIFICATION],
        expires=expires,
        approved_by=_text_of(item, "approved_by")[:200] or None,
        line=line,
    )
    if not rule.rule:
        return Entry(rule, "invalid", "it names no rule")
    if not rule.justification:
        return Entry(rule, "invalid", "it has no justification")
    if not valid:
        # Without this a misspelt date would make a temporary exception a permanent one.
        return Entry(rule, "invalid", "its expiry date is not written as YYYY-MM-DD")
    if expires is not None and expires < now:
        return Entry(rule, "expired", f"it expired on {expires.isoformat()}")
    return Entry(rule, "active")


def parse_rules(text: str | None, *, today: date | None = None) -> RuleFile:
    """The entries of a suppressions file, from its text; ``None`` is an absent file."""
    if not text:
        return RuleFile()
    if len(text) > MAX_FILE_BYTES:
        return RuleFile(problem="is larger than 1 MiB")
    try:
        document: Any = yaml.safe_load(text)
        lines = _lines_of(text)
    except (yaml.YAMLError, ValueError, RecursionError):
        return RuleFile(problem="is not valid YAML")
    if not document:  # nothing but comments
        document = {"suppressions": []}
    items = document.get("suppressions") if isinstance(document, dict) else None
    if not isinstance(items, list):
        return RuleFile(problem="has no list named suppressions")
    now = today or today_here()
    places: list[int | None] = [*lines] if len(lines) == len(items) else [None] * len(items)
    return RuleFile(
        tuple(_entry(item, line, now) for item, line in zip(items, places, strict=True))
    )


def read_rule_text(path: Path) -> tuple[str | None, str | None]:
    """``(text, problem)`` of a file that may be absent; both ``None`` when it is."""
    try:
        if path.stat().st_size > MAX_FILE_BYTES * 64:
            return None, "is too large to read"
        return path.read_text(encoding="utf-8"), None
    except FileNotFoundError:
        return None, None
    except (OSError, UnicodeDecodeError):
        return None, "could not be read as UTF-8 text"


def load_rules(path: Path, *, today: date | None = None) -> RuleFile:
    """The entries of the suppressions file at ``path``."""
    text, problem = read_rule_text(path)
    return RuleFile(problem=problem) if problem else parse_rules(text, today=today)


def _matches(rule: str, candidate: Candidate) -> bool:
    rule = rule.strip()
    if rule in {"*", candidate.rule_id}:
        return True
    if rule.upper().startswith("CWE-") and rule[4:].isdigit():
        return int(rule[4:]) in candidate.cwe
    return fnmatch.fnmatch(candidate.rule_id, rule)


@dataclass(frozen=True)
class Marker:
    """An inline marker that covers a candidate."""

    ids: str
    justification: str
    line: int
    expires: date | None = None


def _reason(match: re.Match[str]) -> str:
    """The reason a marker gives, without the end of the comment it stands in."""
    why = (match.group("why") or "").strip()
    for end in _COMMENT_ENDS:
        why = why.removesuffix(end).rstrip()
    return why


def inline_marker(
    lines: list[str], candidate: Candidate, *, today: date | None = None
) -> Marker | None:
    """The justified, unexpired inline marker that covers ``candidate``, else ``None``."""
    line = candidate.primary_location.start_line
    now = today or today_here()
    for number in (line, line - 1):
        if not 1 <= number <= len(lines):
            continue
        match = _INLINE.search(lines[number - 1].rstrip())
        if match is None:
            continue
        if number == line - 1 and not lines[number - 1].lstrip().startswith(_COMMENT_STARTS):
            continue  # the line above counts only when it is a comment of its own
        ids = (match.group("ids") or "").strip()
        if ids and not any(_matches(i, candidate) for i in ids.split(",") if i.strip()):
            continue
        why = _reason(match)
        expires, valid = _expiry(match.group("until"))
        if not why or not valid or (expires is not None and expires < now):
            return None
        return Marker(ids or "*", why[:MAX_JUSTIFICATION], number, expires)
    return None


@dataclass
class SourceLines:
    """The lines of source files that hold a marker, read once each."""

    root: Path
    _cache: dict[str, list[str]] = field(default_factory=dict)

    def __call__(self, path: str) -> list[str]:
        """The lines of ``path``; empty when it holds no marker or cannot be read."""
        if path not in self._cache:
            try:
                text = read_source_text(self.root / path)
            except OSError:
                text = ""
            self._cache[path] = text.splitlines() if MARKER in text else []
        return self._cache[path]


def _forbidden(settings: AggregateSettings, rule: str, expires: date | None) -> str | None:
    """The rule of the organisation that a suppression breaks, in words; ``None`` for none."""
    if settings.forbid_wildcard_suppression and any(_WILD.search(part) for part in rule.split(",")):
        return FORBIDDEN_WILDCARD
    days = settings.max_suppression_days
    if days is not None:
        if expires is None:
            return NO_EXPIRY
        if expires > today_here() + timedelta(days=days):
            return f"it expires later than the {days} days the organisation allows"
    return None


def decide(
    candidates: Iterable[Candidate],
    root: Path,
    rules: list[FileRule],
    *,
    rules_name: str = DEFAULT_RELATIVE.as_posix(),
    settings: AggregateSettings | None = None,
    rule_withheld: Callable[[FileRule], str | None] = lambda _rule: None,
    marker_withheld: Callable[[Candidate, Marker], str | None] = lambda _candidate, _marker: None,
) -> tuple[dict[str, FindingDecision], list[tuple[str, int]]]:
    """The decision about each candidate a suppression names, by candidate id.

    ``rule_withheld`` and ``marker_withheld`` say why an entry is only proposed by the change under
    review, or ``None``. An entry in effect wins over one that is not. The second value lists the
    file and line of inline markers that have no justification.
    """
    settings = settings or AggregateSettings()
    read = SourceLines(root)
    decided: dict[str, FindingDecision] = {}
    unjustified: list[tuple[str, int]] = []
    for candidate in candidates:
        place = candidate.primary_location
        basis = candidate.fingerprint_basis
        names = {place.path} if basis is None else {place.path, basis.path}
        found: list[FindingDecision] = []
        for rule in rules:
            if not _matches(rule.rule, candidate) or not any(
                fnmatch.fnmatch(name, rule.path) for name in names
            ):
                continue
            withheld = rule_withheld(rule)
            refused = _forbidden(settings, rule.rule, rule.expires)
            found.append(
                FindingDecision(
                    state="proposed" if withheld else "refused" if refused else "suppressed",
                    source="file",
                    rule=rule.rule,
                    justification=rule.justification,
                    approved_by=rule.approved_by,
                    expires=rule.expires,
                    file=rules_name,
                    line=rule.line,
                    reason=withheld or refused,
                )
            )
        lines = read(place.path)
        marker = inline_marker(lines, candidate) if lines else None
        if marker is not None:
            withheld = marker_withheld(candidate, marker)
            refused = (
                FORBIDDEN_INLINE
                if settings.forbid_inline_suppression
                else _forbidden(settings, marker.ids, marker.expires)
            )
            found.append(
                FindingDecision(
                    state="proposed" if withheld else "refused" if refused else "suppressed",
                    source="inline",
                    rule=marker.ids[:512],
                    justification=marker.justification,
                    expires=marker.expires,
                    file=place.path,
                    line=marker.line,
                    reason=withheld or refused,
                )
            )
        elif lines and _has_marker(lines, place.start_line):
            unjustified.append((place.path, place.start_line))
        if found:
            decided[str(candidate.id)] = next((d for d in found if d.in_effect), found[0])
    return decided, unjustified


def _has_marker(lines: list[str], line: int) -> bool:
    return any(1 <= n <= len(lines) and MARKER in lines[n - 1] for n in (line, line - 1))


def describe_file_rules(path: Path, *, today: date | None = None) -> list[dict[str, str]]:
    """Every entry of the suppressions file with its state: active, expired or invalid.

    ``invalid`` means the entry silences nothing: it has no rule or no justification, or its date
    cannot be read.
    """
    return [
        {
            "source": "file",
            "rule": entry.rule.rule,
            "path": entry.rule.path,
            "justification": entry.rule.justification,
            "approved_by": entry.rule.approved_by or "",
            "expires": entry.rule.expires.isoformat() if entry.rule.expires else "",
            "state": entry.state,
        }
        for entry in load_rules(path, today=today).entries
    ]


def inline_markers(text: str, path: str, *, today: date | None = None) -> list[dict[str, str]]:
    """Every ``codekavach:ignore`` marker in ``text``; ``state`` is invalid without a reason."""
    if MARKER not in text:
        return []
    now = today or today_here()
    rows: list[dict[str, str]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if MARKER not in line:
            continue
        match = _INLINE.search(line.rstrip())
        if match is None:
            continue
        why = _reason(match)
        expires, valid = _expiry(match.group("until"))
        expired = expires is not None and expires < now
        rows.append(
            {
                "source": "inline",
                "rule": (match.group("ids") or "*").strip(),
                "path": f"{path}:{number}",
                "justification": why,
                "approved_by": "",
                "expires": expires.isoformat() if expires else "",
                "state": "invalid" if not why or not valid else "expired" if expired else "active",
            }
        )
    return rows
