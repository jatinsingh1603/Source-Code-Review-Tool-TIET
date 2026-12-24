"""Which code the model is asked to look at where no rule fired (issue 247).

Owning epic: E11, for the discover task of E23.

``plan_discovery`` chooses functions, never files, and turns each into a candidate of the kind
``hotspot`` that goes through the same policy, slicing, redaction, pseudonymisation and exposure
account as any other. The candidate is internal to the privacy and review stages: it is not a
finding, and it never enters ``candidates``.

A function is planned when all of this holds:

* an entry point of the project reaches it (``taint.reachable``); code that nothing calls from
  outside is never sent;
* no deterministic candidate about code touches it: those functions are reviewed as findings;
* its file may be sliced: not never-send, vendored, generated or minified, and ``allowed`` by the
  policy of the scan;
* it holds a call that ``SyntacticHotspots`` marks, or it is an entry point itself.

The plan is ranked by exposure (an HTTP handler before a queue consumer, a scheduled task and a
command), then by what the marked call does, then by how many calls lie between the entry point
and the function. A fingerprint ends every tie, so the repository's own file and function names do
not decide which function is looked at.
"""

from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from typing import Final, get_args

from codekavach.core.models import Candidate, CandidateKind, Location
from codekavach.core.models.discovery import EntryKind, ReachableFunction
from codekavach.core.models.fingerprint import FingerprintParts, compute_fingerprint, snippet_hash
from codekavach.core.models.text import split_lines
from codekavach.privacy.slicing.index import ParseIndex
from codekavach.privacy.slicing.strategies.hotspot import (
    Hotspot,
    HotspotFamily,
    HotspotSource,
    SyntacticHotspots,
)

DISCOVERY_ENGINE: Final = "codekavach-discovery"
_ENTRY_ORDER: Final[tuple[EntryKind, ...]] = get_args(EntryKind)
# What a wrong value does in each family, the worst first.
_FAMILY_ORDER: Final = (
    HotspotFamily.PROCESS,
    HotspotFamily.DESERIALISATION,
    HotspotFamily.DATABASE,
    HotspotFamily.TEMPLATE,
    HotspotFamily.FILESYSTEM,
    HotspotFamily.AUTHORISATION,
    HotspotFamily.CRYPTOGRAPHY,
)
# The other kinds are about something else than a piece of code, and no code is sent for them.
_CODE_KINDS: Final = frozenset({CandidateKind.VULNERABILITY, CandidateKind.HOTSPOT})


def _covered(candidates: Iterable[Candidate]) -> dict[str, list[tuple[int, int]]]:
    """The lines of every file that a candidate about code points at or passes through."""
    lines: defaultdict[str, list[tuple[int, int]]] = defaultdict(list)
    for candidate in candidates:
        if candidate.kind not in _CODE_KINDS:
            continue
        places = list(candidate.locations)
        if candidate.taint_path is not None:
            places.extend(step.location for step in candidate.taint_path.steps)
        for place in places:
            lines[place.path].append((place.start_line, place.end_line))
    return lines


def _within(outer: Location, start: int, end: int) -> bool:
    return outer.start_line <= start and end <= outer.end_line


def _owner(functions: Sequence[ReachableFunction], spot: Hotspot) -> ReachableFunction | None:
    """The innermost of ``functions`` around ``spot``."""
    around = [
        function
        for function in functions
        if _within(function.location, spot.location.start_line, spot.location.end_line)
    ]
    return min(
        around, key=lambda f: (f.location.end_line - f.location.start_line, f.calls), default=None
    )


def _candidate(
    index: ParseIndex, function: ReachableFunction, spot: Hotspot | None
) -> tuple[Candidate, int]:
    """The internal candidate for ``function``, and the rank of what it does."""
    path = function.location.path
    line = function.location.start_line
    where = spot.location if spot else Location(path=path, start_line=line, end_line=line)
    rule = f"discovery.{spot.family.value if spot else 'entry-point'}"
    text = split_lines(index.source_of(path).expose())[line - 1 : function.location.end_line]
    fingerprint = compute_fingerprint(
        FingerprintParts(
            engine=DISCOVERY_ENGINE,
            rule_id=rule,
            path=path,
            symbol=function.function,
            snippet_hash=snippet_hash(text),
            start_line=line,
        )
    )
    candidate = Candidate.create(
        rule_id=rule,
        engine=DISCOVERY_ENGINE,
        locations=(where,),
        fingerprint=fingerprint,
        kind=CandidateKind.HOTSPOT,
        language=index.language_of(path),
    )
    return candidate, _FAMILY_ORDER.index(spot.family) if spot else len(_FAMILY_ORDER)


def plan_discovery(
    index: ParseIndex,
    reachable: Iterable[ReachableFunction],
    candidates: Iterable[Candidate],
    *,
    limit: int,
    allowed: Callable[[str], bool] = lambda _path: True,
    source: HotspotSource | None = None,
) -> tuple[Candidate, ...]:
    """At most ``limit`` functions for the discover task, one candidate each, best first."""
    if limit <= 0:
        return ()
    source = source or SyntacticHotspots()
    covered = _covered(candidates)
    by_file: defaultdict[str, list[ReachableFunction]] = defaultdict(list)
    for function in reachable:
        by_file[function.location.path].append(function)
    planned: list[tuple[tuple[int, int, int, str], Candidate]] = []
    for path, functions in sorted(by_file.items()):
        if index.is_excluded(path)[0] or not index.has_parsed(path) or not allowed(path):
            continue
        spots: defaultdict[str, list[Hotspot]] = defaultdict(list)
        for spot in source.hotspots(index.parsed_of(path), index.symbols_of(path)):
            owner = _owner(functions, spot)
            if owner is not None:
                spots[owner.function].append(spot)
        for function in functions:
            place = function.location
            if any(
                start <= place.end_line and place.start_line <= end
                for start, end in covered.get(path, ())
            ):
                continue
            marked = min(
                spots[function.function],
                key=lambda s: (_FAMILY_ORDER.index(s.family), s.location.start_line),
                default=None,
            )
            if marked is None and function.calls > 0:
                continue
            candidate, family = _candidate(index, function, marked)
            rank = (_ENTRY_ORDER.index(function.entry), family, function.calls)
            planned.append(((*rank, candidate.fingerprint), candidate))
    planned.sort(key=lambda item: item[0])
    return tuple(candidate for _, candidate in planned[:limit])


__all__ = ["DISCOVERY_ENGINE", "plan_discovery"]
