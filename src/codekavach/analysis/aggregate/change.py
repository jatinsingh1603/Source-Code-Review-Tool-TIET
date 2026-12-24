"""Tell what a change introduced from what was there before, by comparing with the base (ADR-0028).

Owning epic: E13 (extended by E21).

A finding is judged by the base and not by its line numbers. The analysers ran over both trees; a
result that the base has too is ``existing``, however far it moved. A result the base does not have
is ``introduced`` when the change added or rewrote a line of it (its location or its data flow), and
``exposed`` when it did not: a sanitiser or a guard was removed somewhere else. Where the base could
not be asked the state is ``unknown``. Everything but ``existing`` counts in ``--gate new``, so a
gap in the comparison makes the gate stricter and never lets something through.

**Identity.** Two results are the same when engine, rule, file, enclosing symbol and the text of the
flagged statement agree. The occurrence number of the fingerprint is not compared: a second copy
of a statement above the first one would take the first one's number. The copies are counted
instead, and when the change added some, those on changed lines are the new ones. A file git
calls renamed is looked up under its old name.

**Code that moved to another file** is not new either. That is only accepted one for one, when the
result is gone from where the base has it, the symbol kept its name, and every statement of the data
flow reads the same.

Limit: when a statement is reported in the base already, a second way to reach it that the change
adds is not a new finding, because the finding is about the statement.
"""

import hashlib
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Final

from codekavach.core.models import (
    BaseAnalysis,
    Candidate,
    ChangeSet,
    ChangeState,
    FileChange,
    Location,
)
from codekavach.core.models.change import BaseCandidate
from codekavach.core.models.fingerprint import normalise_snippet
from codekavach.core.models.text import split_lines
from codekavach.ingest.encoding import read_source_text

IMPORTED_ENGINE: Final = "external-sarif"
"""Its results come from a log made of the scanned tree, so they say nothing about the base."""

_Key = tuple[str, ...]


class SourceText:
    """The lines of source files below one root, read once each."""

    def __init__(self, root: Path) -> None:
        self._root = root
        self._lines: dict[str, Sequence[str]] = {}

    def statement(self, place: Location) -> str:
        """The normalised text of ``place``; empty when the file cannot be read."""
        if place.path not in self._lines:
            try:
                self._lines[place.path] = split_lines(read_source_text(self._root / place.path))
            except (OSError, ValueError):
                self._lines[place.path] = ()
        return normalise_snippet(self._lines[place.path][place.start_line - 1 : place.end_line])


def _places(candidate: Candidate) -> list[Location]:
    """Where a finding stands and what its data flow passes through."""
    steps = candidate.taint_path.steps if candidate.taint_path is not None else ()
    return [*candidate.locations, *(step.location for step in steps)]


def flow_signature(candidate: Candidate, source: SourceText) -> str | None:
    """A hash of the statements of the finding, or ``None`` when one of them cannot be read."""
    texts = [source.statement(place) for place in _places(candidate)]
    if not all(texts):
        return None
    return hashlib.sha256("\x1f".join(texts).encode("utf-8", "surrogatepass")).hexdigest()


def is_unknown(engine: str, unknown_engines: Iterable[str]) -> bool:
    """Whether ``engine`` is one the base gave no result for; an import is always one."""
    name = engine.split(".", 1)[0]
    return name == IMPORTED_ENGINE or engine in unknown_engines or name in unknown_engines


def _key(engine: str, rule: str, path: str, symbol: str | None, snippet: str) -> _Key:
    return (engine, rule, path, symbol or "", snippet)


def _base_key(item: BaseCandidate) -> _Key:
    if item.path is None or item.snippet_hash is None:
        return ("", item.fingerprint)
    return _key(item.engine, item.rule_id, item.path, item.symbol, item.snippet_hash)


def _head_key(candidate: Candidate, files: Mapping[str, FileChange]) -> _Key:
    """The key of ``candidate`` with the path under which the base would hold it."""
    basis = candidate.fingerprint_basis
    if basis is None:
        return ("", candidate.fingerprint)
    change = files.get(basis.path)
    path = basis.path if change is None else change.previous_path or basis.path
    return _key(candidate.engine, candidate.rule_id, path, basis.symbol, basis.snippet_hash)


def touched(candidate: Candidate, files: Mapping[str, FileChange]) -> bool:
    """Whether the change added or rewrote a line of the finding."""
    return any(
        (change := files.get(place.path)) is not None
        and change.touches(place.start_line, place.end_line)
        for place in _places(candidate)
    )


def _in_history(candidate: Candidate) -> str | None:
    """The commit of a secret that is in the history only."""
    facts = dict(candidate.properties)
    return facts.get("secret.commit") if facts.get("secret.in_history") == "true" else None


def classify(
    parts: Mapping[str, Sequence[Candidate]],
    change: ChangeSet,
    base: BaseAnalysis,
    source: SourceText,
) -> dict[str, ChangeState]:
    """The state of every candidate of ``parts`` (stage name to candidates), by candidate id."""
    if not change.asked or change.files_only:
        return {}
    everything = [candidate for name in sorted(parts) for candidate in parts[name]]
    if not base.compared:
        return {str(candidate.id): ChangeState.UNKNOWN for candidate in everything}
    files = change.by_path()
    states: dict[str, ChangeState] = {}
    groups: defaultdict[_Key, list[Candidate]] = defaultdict(list)
    for name in sorted(parts):
        for candidate in parts[name]:
            commit = _in_history(candidate)
            if commit is not None:
                known = commit in base.commits
                states[str(candidate.id)] = (
                    ChangeState.EXISTING if known else ChangeState.INTRODUCED
                )
            elif name in base.unknown_stages or is_unknown(candidate.engine, base.unknown_engines):
                states[str(candidate.id)] = ChangeState.UNKNOWN
            else:
                groups[_head_key(candidate, files)].append(candidate)
    left = Counter(_base_key(item) for item in base.candidates)
    new: list[Candidate] = []
    for key, members in groups.items():
        # The copies the change did not touch are the ones that were there.
        ordered = sorted(members, key=lambda c: (touched(c, files), c.primary_location.start_line))
        kept = min(left[key], len(ordered))
        left[key] -= kept
        states |= {str(candidate.id): ChangeState.EXISTING for candidate in ordered[:kept]}
        new.extend(ordered[kept:])
    moved = _gone(base.candidates, left)
    for candidate in new:
        origin = _moved_key(candidate, source) if moved else None
        if origin is not None and moved[origin] > 0:
            moved[origin] -= 1
            states[str(candidate.id)] = ChangeState.EXISTING
            continue
        if not base.same_tool:
            states[str(candidate.id)] = ChangeState.UNKNOWN
            continue
        states[str(candidate.id)] = (
            ChangeState.INTRODUCED if touched(candidate, files) else ChangeState.EXPOSED
        )
    return states


def _moved_key(candidate: Candidate, source: SourceText) -> _Key | None:
    basis, flow = candidate.fingerprint_basis, flow_signature(candidate, source)
    if basis is None or flow is None:
        return None
    return _key(candidate.engine, candidate.rule_id, flow, basis.symbol, basis.snippet_hash)


def _gone(candidates: Iterable[BaseCandidate], left: Counter[_Key]) -> Counter[_Key]:
    """How often each result of the base has no counterpart in its file any more."""
    remaining = Counter(left)
    gone: Counter[_Key] = Counter()
    for item in candidates:
        key = _base_key(item)
        if remaining[key] <= 0:
            continue
        remaining[key] -= 1
        if item.flow is not None and item.snippet_hash is not None:
            gone[_key(item.engine, item.rule_id, item.flow, item.symbol, item.snippet_hash)] += 1
    return gone


def base_candidates(
    candidates: Iterable[Candidate],
    source: SourceText | None,
    silenced: Callable[[Candidate], bool],
) -> tuple[BaseCandidate, ...]:
    """What is kept of the results of the base: identity only, no message and no code."""
    found: list[BaseCandidate] = []
    for candidate in candidates:
        basis = candidate.fingerprint_basis
        found.append(
            BaseCandidate(
                engine=candidate.engine,
                rule_id=candidate.rule_id,
                fingerprint=candidate.fingerprint,
                path=basis.path if basis else None,
                symbol=basis.symbol if basis else None,
                snippet_hash=basis.snippet_hash if basis else None,
                flow=flow_signature(candidate, source) if source is not None else None,
                silenced_inline=silenced(candidate),
            )
        )
    return tuple(found)


def silenced_keys(base: BaseAnalysis) -> set[_Key]:
    """The results of the base that a justified inline marker of the base covers."""
    return {_base_key(item) for item in base.candidates if item.silenced_inline}


def was_silenced(
    candidate: Candidate, change: ChangeSet, base: BaseAnalysis, silenced: set[_Key]
) -> bool:
    """Whether the base already had the inline marker that covers ``candidate``.

    The base says so when it was analysed. Without its results the marker and the statement are
    old when the change touched neither the line of the marker nor the finding.
    """
    files = change.by_path()
    if base.compared and not is_unknown(candidate.engine, base.unknown_engines):
        return _head_key(candidate, files) in silenced
    if not change.resolved:
        return False
    file = files.get(candidate.primary_location.path)
    line = candidate.primary_location.start_line
    return file is None or not file.touches(max(1, line - 1), candidate.primary_location.end_line)


__all__ = [
    "SourceText",
    "base_candidates",
    "classify",
    "flow_signature",
    "is_unknown",
    "silenced_keys",
    "touched",
    "was_silenced",
]
