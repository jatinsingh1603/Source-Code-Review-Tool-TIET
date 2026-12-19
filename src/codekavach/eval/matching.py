"""The finding matcher of E36-01: a one-to-one assignment under a recorded tolerance policy.

Owning epic: E36.

``Matcher.match(findings, truth, policy)`` decides for every finding whether it corresponds to a
ground-truth item. Location: a finding matches when it overlaps the item's region (with
``allow_region_overlap``), lies within ``line_tolerance`` lines of a point item, or the item has no
region (file level). CWE: ``exact`` needs the same id, ``any`` ignores it, and ``family`` (the
default) accepts a CWE within ``max_family_distance`` edges of the item's CWE in the CWE Research
View, read from ``data/cwe/research-view.yaml``. A pillar or class answer (CWE-20, CWE-664) never
satisfies a base or variant item unless it is the very same id (``reject_pillar_cwe``).

Assignment is greedy over the deterministic key ``(path, |line distance|, cwe distance, finding
id)``, so the result does not depend on input order. One item consumes at most one finding; a
further finding that would have matched an already-matched item is a ``duplicate``, not a false
positive, because duplicate suppression is a separate concern. The policy is stored in the
report, so a re-analysis can tell a tolerance change from a pipeline change.

Buckets on ``path`` first, so 10,000 findings against 10,000 items stays well under five seconds.
"""

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from enum import StrEnum
from functools import cache
from pathlib import Path
from typing import Any, ClassVar, Final, Literal, Protocol

import yaml
from pydantic import Field

from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.eval.groundtruth import GroundTruthItem, GroundTruthSet

GENERAL: Final = frozenset({"pillar", "class"})
SPECIFIC: Final = frozenset({"base", "variant", "compound"})
VIEW_FILE: Final = Path("cwe") / "research-view.yaml"


class MatchPolicy(KavachModel):
    """How tolerant the matcher is; stored in every report."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    line_tolerance: int = Field(default=3, ge=0, le=1000)
    allow_region_overlap: bool = True
    cwe_mode: Literal["exact", "family", "any"] = "family"
    max_family_distance: int = Field(default=2, ge=0, le=10)
    reject_pillar_cwe: bool = True


class MatchKind(StrEnum):
    """How a finding matched (or did not)."""

    EXACT_LINE = "exact_line"
    WITHIN_REGION = "within_region"
    FILE_ONLY = "file_only"
    CWE_FAMILY = "cwe_family"
    UNMATCHED = "unmatched"


class MatchResult(KavachModel):
    """The outcome for one finding."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    finding_id: str
    truth_id: str | None = None
    kind: MatchKind = MatchKind.UNMATCHED
    cwe_exact: bool = False
    cwe_distance: int | None = None
    line_distance: int | None = None
    duplicate: bool = False
    rule: str = ""


class MatchReport(KavachModel):
    """Every finding's result plus the unmatched remainder on both sides."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    policy: MatchPolicy
    results: tuple[MatchResult, ...] = ()
    false_negatives: tuple[str, ...] = ()

    @property
    def true_positives(self) -> tuple[MatchResult, ...]:
        """The first finding assigned to each matched item."""
        return tuple(r for r in self.results if r.truth_id and not r.duplicate)

    @property
    def false_positives(self) -> tuple[MatchResult, ...]:
        """Findings that matched nothing."""
        return tuple(r for r in self.results if r.truth_id is None)

    @property
    def duplicates(self) -> tuple[MatchResult, ...]:
        """Further findings on an already-matched item."""
        return tuple(r for r in self.results if r.duplicate)


class FindingLike(Protocol):
    """What the matcher reads of a ``Finding``."""

    @property
    def id(self) -> Any:
        """The finding id."""
        ...

    @property
    def cwe(self) -> tuple[int, ...]:
        """The finding's CWE ids."""
        ...

    @property
    def locations(self) -> Sequence[Any]:
        """The finding's locations; the first one is used."""
        ...


class CweHierarchy:
    """Abstraction and primary parent of each CWE in the Research View."""

    def __init__(self, nodes: Mapping[int, tuple[str, int | None]]) -> None:
        self._nodes = dict(nodes)

    @classmethod
    def from_file(cls, path: Path) -> "CweHierarchy":
        """Read ``research-view.yaml``."""
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if raw.get("schema_version") != 1:
            raise ValueError(f"{path}: schema_version must be 1")
        nodes = {
            int(n["id"]): (str(n["abstraction"]), int(n["parent"]) if n.get("parent") else None)
            for n in raw.get("nodes") or ()
        }
        return cls(nodes)

    def abstraction(self, cwe: int) -> str | None:
        """``pillar``, ``class``, ``base``, ``variant`` or ``compound``; ``None`` when unknown."""
        node = self._nodes.get(cwe)
        return node[0] if node else None

    def ancestors(self, cwe: int) -> list[int]:
        """``cwe`` followed by its parents up to the pillar."""
        chain = [cwe]
        while (node := self._nodes.get(chain[-1])) and node[1] is not None and node[1] not in chain:
            chain.append(node[1])
        return chain

    def distance(self, a: int, b: int) -> int | None:
        """Edges between ``a`` and ``b`` through their lowest common ancestor, or ``None``.

        An unknown CWE is only at distance zero from itself; a common ancestor that is a pillar
        does not count, because every CWE under one pillar would otherwise be related.
        """
        if a == b:
            return 0
        up_a, up_b = self.ancestors(a), self.ancestors(b)
        position = {cwe: depth for depth, cwe in enumerate(up_b)}
        for depth, cwe in enumerate(up_a):
            if cwe in position:
                if self.abstraction(cwe) == "pillar":
                    return None
                return depth + position[cwe]
        return None


@cache
def _default_hierarchy(directory: str) -> CweHierarchy:
    return CweHierarchy.from_file(Path(directory) / VIEW_FILE)


def default_hierarchy() -> CweHierarchy:
    """The hierarchy shipped under ``data/`` (``$CODEKAVACH_DATA_DIR`` when set)."""
    from codekavach.risk.taxonomy.loader import default_data_dir  # noqa: PLC0415

    return _default_hierarchy(str(default_data_dir()))


def _cwe_verdict(
    finding_cwes: Iterable[int], truth: int | None, policy: MatchPolicy, view: CweHierarchy
) -> tuple[bool, int | None, str] | None:
    """``(exact, distance, rule)`` when the CWEs agree under the policy, else ``None``."""
    if policy.cwe_mode == "any" or truth is None:
        return False, None, "cwe_ignored" if truth is not None else "truth_without_cwe"
    best: tuple[bool, int | None, str] | None = None
    for cwe in finding_cwes:
        if cwe == truth:
            return True, 0, "cwe_exact"
        if policy.cwe_mode == "exact":
            continue
        general = view.abstraction(cwe) in GENERAL
        if policy.reject_pillar_cwe and general and view.abstraction(truth) in SPECIFIC:
            continue
        distance = view.distance(cwe, truth)
        closer = best is None or (
            best[1] is not None and distance is not None and distance < best[1]
        )
        if distance is not None and distance <= policy.max_family_distance and closer:
            best = (False, distance, f"cwe_family_distance_{distance}")
    return best


def _line_verdict(
    start: int, end: int, item: GroundTruthItem, policy: MatchPolicy
) -> tuple[MatchKind, int] | None:
    region = item.region
    if region is None:
        return MatchKind.FILE_ONLY, 0
    low, high = region.start_line, region.end_line
    if high > low:  # a region
        if policy.allow_region_overlap and start <= high and end >= low:
            return MatchKind.WITHIN_REGION, 0
        gap = low - end if end < low else start - high
        return (MatchKind.WITHIN_REGION, gap) if gap <= policy.line_tolerance else None
    gap = 0 if start <= low <= end else min(abs(start - low), abs(end - low))
    if gap > policy.line_tolerance:
        return None
    return MatchKind.EXACT_LINE, gap


class Matcher:
    """Matches findings against a ground truth under a ``MatchPolicy``."""

    def __init__(self, hierarchy: CweHierarchy | None = None) -> None:
        self._view = hierarchy

    @property
    def hierarchy(self) -> CweHierarchy:
        """The CWE hierarchy in use."""
        if self._view is None:
            self._view = default_hierarchy()
        return self._view

    def match(
        self,
        findings: Sequence[FindingLike],
        truth: GroundTruthSet,
        policy: MatchPolicy | None = None,
    ) -> MatchReport:
        """Assign findings to vulnerable items one to one; see the module docstring."""
        policy = policy or MatchPolicy()
        view = self.hierarchy
        vulnerable: dict[str, list[GroundTruthItem]] = defaultdict(list)
        for item in truth.items:
            if item.label == "vulnerable":
                vulnerable[str(item.path)].append(item)
        candidates: list[
            tuple[tuple[str, int, int, str, str], str, GroundTruthItem, MatchResult]
        ] = []
        ids: list[str] = []
        for finding in findings:
            fid = str(finding.id)
            ids.append(fid)
            location = finding.locations[0]
            path = str(location.path)
            start, end = int(location.start_line), int(location.end_line)
            for item in vulnerable.get(path, ()):
                line = _line_verdict(start, end, item, policy)
                if line is None:
                    continue
                cwe = _cwe_verdict(finding.cwe, item.cwe, policy, view)
                if cwe is None:
                    continue
                exact, distance, rule = cwe
                kind = (
                    line[0]
                    if exact or policy.cwe_mode != "family" or distance is None
                    else (MatchKind.CWE_FAMILY)
                )
                result = MatchResult(
                    finding_id=fid, truth_id=item.id, kind=kind, cwe_exact=exact,
                    cwe_distance=distance, line_distance=line[1], rule=rule,
                )  # fmt: skip
                key = (path, line[1], distance or 0, fid, item.id)
                candidates.append((key, fid, item, result))
        candidates.sort(key=lambda c: c[0])
        taken: dict[str, MatchResult] = {}
        assigned: dict[str, MatchResult] = {}
        for _, fid, item, result in candidates:
            if fid in assigned:
                continue
            if item.id in taken:
                continue
            taken[item.id] = result
            assigned[fid] = result
        for _, fid, item, result in candidates:  # second pass: duplicates of matched items
            if fid not in assigned and item.id in taken:
                assigned[fid] = result.model_copy(update={"duplicate": True})
        results = tuple(
            assigned.get(fid) or MatchResult(finding_id=fid, rule="no_candidate")
            for fid in sorted(set(ids))
        )
        missed = tuple(
            sorted(i.id for items in vulnerable.values() for i in items if i.id not in taken)
        )
        return MatchReport(policy=policy, results=results, false_negatives=missed)
