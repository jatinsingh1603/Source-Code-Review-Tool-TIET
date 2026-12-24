"""The retest delta: what changed between a previous report and the current one.

Owning epic: E31 (E31-04).

Findings are matched by ``Finding.fingerprint``, which survives line shifts and re-indentation, so
a finding that only moved is ``unchanged``. For each fingerprint in the union of the two
documents the classification runs in this order:

1. present in both: ``unchanged``, or ``regressed`` when the previous document recorded it as
   ``fixed``; a status or severity change is recorded *additionally* in ``status_changed`` or
   ``severity_changed``, never instead;
2. present only in the current document: ``new``;
3. present only in the previous document: ``fixed`` **only when** the file that held it was
   analysed by the current scan, otherwise ``not_reassessed`` with the reason. A file excluded by
   configuration, skipped, unparsable, in a language the scan did not analyse, or simply absent
   from the current coverage record is never reported as fixed: that would be false assurance.

When the current coverage record lists no analysed files at all, nothing can be shown to be
fixed, and every previous-only finding is ``not_reassessed`` with reason ``coverage_unknown``.

Report identifiers follow the continuity rule of E30-02: a finding present in both keeps the
identifier the previous document gave it, and a new finding takes the next free number after the
highest identifier the previous document used.
"""

import fnmatch
import posixpath
import re
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import ClassVar, Final, Literal

from pydantic import Field

from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.fingerprint import FindingIdentity, pair_findings
from codekavach.report.model.document import ReportDocument
from codekavach.report.model.finding_view import FindingView

NotReassessedReason = Literal[
    "path_excluded",
    "skipped",
    "parse_error",
    "language_not_analysed",
    "file_not_analysed",
    "coverage_unknown",
]
NOT_REASSESSED_LABELS: Final[dict[str, str]] = {
    "path_excluded": "the file was excluded by configuration in the current scan",
    "skipped": "the file was skipped by the current scan (for instance by a size limit)",
    "parse_error": "the current scan could not parse the file",
    "language_not_analysed": "the current scan did not analyse the file's language",
    "file_not_analysed": "the file is not among the files the current scan analysed",
    "coverage_unknown": "the current scan recorded no file coverage, so no fix can be shown",
}
SeverityCause = Literal["rating_policy_changed", "rating_inputs_changed"]
SEVERITY_CAUSE_LABELS: Final[dict[str, str]] = {
    "rating_policy_changed": (
        "the rating policy changed between the scans, not the code at this finding"
    ),
    "rating_inputs_changed": (
        "the rating inputs changed (engine, model verdict or context); the fingerprint, and so "
        "the code at this finding, is the same"
    ),
}
DELTA_SETS: Final = (
    "new",
    "fixed",
    "unchanged",
    "regressed",
    "not_reassessed",
)
"""The five sets that partition the union of fingerprints; the two change lists overlap them."""
_TRAILING: Final = re.compile(r"(?<!\d)(\d+)$")


class DeltaCoverage(KavachModel):
    """What the current scan analysed, as far as the delta needs to know.

    ``analysed_paths`` of ``None`` means the scan recorded no coverage, in which case no previous
    finding can be shown to be fixed.
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    analysed_paths: tuple[str, ...] | None = None
    excluded_patterns: tuple[str, ...] = ()
    skipped: tuple[tuple[str, str], ...] = ()
    """``(path, reason)`` for files the scan saw but did not analyse; reason is a
    ``NotReassessedReason`` (``skipped``, ``parse_error`` or ``language_not_analysed``)."""
    languages: tuple[str, ...] | None = None
    """Languages the current scan analysed, lower case; ``None`` when not recorded."""


def coverage_of(document: ReportDocument) -> DeltaCoverage:
    """The coverage record of ``document``: its analysed files and the configured exclusions."""
    files = document.coverage.files_reviewed
    patterns: list[str] = []
    if document.scope is not None:
        for target in document.scope.targets:
            patterns.extend(target.paths_excluded)
    return DeltaCoverage(
        analysed_paths=tuple(files) if files else None,
        excluded_patterns=tuple(dict.fromkeys(patterns)),
    )


def _norm(path: str) -> str:
    return path.replace("\\", "/").removeprefix("./")


def _excluded(path: str, patterns: Sequence[str]) -> bool:
    """Whether ``path`` matches an exclusion glob (``**`` spans folders, a bare name any depth)."""
    for raw in patterns:
        pattern = _norm(raw).removeprefix("/")
        if pattern.endswith("/"):
            pattern += "**"
        if fnmatch.fnmatchcase(path, pattern) or fnmatch.fnmatchcase(path, pattern + "/**"):
            return True
        if "/" not in pattern and any(
            fnmatch.fnmatchcase(part, pattern) for part in path.split("/")
        ):
            return True
        if pattern.startswith("**/") and fnmatch.fnmatchcase(path, pattern[3:]):
            return True
    return False


def not_reassessed_reason(view: FindingView, coverage: DeltaCoverage) -> str | None:
    """Why ``view``'s file was not reassessed by the current scan, or ``None`` when it was."""
    path = _norm(view.primary_path)
    skipped = {_norm(p): reason for p, reason in coverage.skipped}
    if path in skipped:
        reason = skipped[path]
        return reason if reason in NOT_REASSESSED_LABELS else "skipped"
    if _excluded(path, coverage.excluded_patterns):
        return "path_excluded"
    if coverage.languages is not None and view.language.lower() not in {
        lang.lower() for lang in coverage.languages
    }:
        return "language_not_analysed"
    if coverage.analysed_paths is None:
        return "coverage_unknown"
    if path not in {_norm(p) for p in coverage.analysed_paths}:
        return "file_not_analysed"
    return None


class DeltaEntry(KavachModel):
    """One finding in the delta, with its values in each document where it appears."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    fingerprint: str
    report_id: str
    previous_report_id: str | None = None
    title: str
    location: str
    path: str = ""
    severity: str
    previous_severity: str | None = None
    status: str
    previous_status: str | None = None
    reason: str | None = None
    """For ``not_reassessed``, a ``NotReassessedReason``; for ``severity_changed``, a
    ``SeverityCause``."""

    @property
    def reason_label(self) -> str:
        """The reason worded for the reader, or an empty string."""
        if self.reason is None:
            return ""
        return NOT_REASSESSED_LABELS.get(self.reason) or SEVERITY_CAUSE_LABELS.get(
            self.reason, self.reason.replace("_", " ")
        )


class DeltaReport(KavachModel):
    """What changed between the previous document and the current one, keyed by fingerprint."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    baseline_scan: str
    current_scan: str
    baseline_date: datetime
    current_date: datetime
    baseline_report_id: str = ""
    current_report_id: str = ""
    new: tuple[DeltaEntry, ...] = ()
    fixed: tuple[DeltaEntry, ...] = ()
    unchanged: tuple[DeltaEntry, ...] = ()
    regressed: tuple[DeltaEntry, ...] = ()
    not_reassessed: tuple[DeltaEntry, ...] = ()
    status_changed: tuple[DeltaEntry, ...] = ()
    severity_changed: tuple[DeltaEntry, ...] = ()
    coverage_known: bool = Field(default=True)

    @property
    def counts(self) -> dict[str, int]:
        """The size of each set, the five partition sets first."""
        return {
            name: len(getattr(self, name))
            for name in (*DELTA_SETS, "status_changed", "severity_changed")
        }


def _place(view: FindingView, document: ReportDocument) -> str:
    """The file of ``view`` from the project root, whichever directory the scan read."""
    base = document.scan.subdirectory or ""
    return view.fingerprint_path or posixpath.join(base, _norm(view.primary_path))


def _pairs(previous: ReportDocument, current: ReportDocument) -> dict[str, str]:
    """Fingerprint of each finding present in both documents to its fingerprint in ``previous``."""

    def identities(document: ReportDocument) -> list[FindingIdentity]:
        return [
            FindingIdentity(
                view.fingerprint,
                _place(view, document),
                view.fingerprint_path is not None,
                view.earlier_fingerprints,
            )
            for view in _first(document.views).values()
        ]

    return pair_findings(identities(previous), identities(current))


def _as_scanned(
    view: FindingView, previous: ReportDocument, current: ReportDocument
) -> FindingView | None:
    """``view`` with its file named as ``current`` names files; ``None`` outside its directory."""
    path = _place(view, previous)
    directory = current.scan.subdirectory
    if directory is None:
        return view.model_copy(update={"primary_path": path})
    if not path.startswith(f"{directory}/"):
        return None
    return view.model_copy(update={"primary_path": path[len(directory) + 1 :]})


def continued_ids(previous: ReportDocument, current: ReportDocument) -> dict[str, str]:
    """Report identifiers for ``current``'s findings under the continuity rule, by fingerprint.

    A fingerprint the previous document numbered keeps that identifier; every other finding, in
    current report order, takes the next number after the highest the previous document used,
    formatted like the current identifier it replaces.
    """
    kept = {view.fingerprint: view.report_id for view in previous.views}
    pairs = _pairs(previous, current)
    numbers = [int(m.group(1)) for rid in kept.values() if (m := _TRAILING.search(rid))]
    counter = max(numbers, default=0)
    result: dict[str, str] = {}
    for view in current.views:
        if view.fingerprint in result:
            continue
        if view.fingerprint in pairs:
            result[view.fingerprint] = kept[pairs[view.fingerprint]]
            continue
        counter += 1
        match = _TRAILING.search(view.report_id)
        if match is None:
            result[view.fingerprint] = view.report_id
            continue
        width = len(match.group(1))
        result[view.fingerprint] = view.report_id[: match.start()] + str(counter).zfill(width)
    return result


def _entry(
    view: FindingView,
    report_id: str,
    before: FindingView | None = None,
    *,
    reason: str | None = None,
) -> DeltaEntry:
    return DeltaEntry(
        fingerprint=view.fingerprint,
        report_id=report_id,
        previous_report_id=before.report_id if before else None,
        title=view.title,
        location=view.location_label,
        path=_norm(view.primary_path),
        severity=view.severity,
        previous_severity=before.severity if before else None,
        status=view.status,
        previous_status=before.status if before else None,
        reason=reason,
    )


def _first(views: Sequence[FindingView]) -> Mapping[str, FindingView]:
    found: dict[str, FindingView] = {}
    for view in views:
        found.setdefault(view.fingerprint, view)
    return found


def build_delta(
    previous: ReportDocument,
    current: ReportDocument,
    *,
    coverage: DeltaCoverage | None = None,
) -> DeltaReport:
    """Compare ``current`` with ``previous`` by fingerprint (see the module docstring).

    ``coverage`` defaults to ``coverage_of(current)``. Entries keep report order: current order
    for findings present now, previous order for findings only in the previous document.
    """
    cover = coverage if coverage is not None else coverage_of(current)
    before = _first(previous.views)
    now = _first(current.views)
    ids = continued_ids(previous, current)
    pairs = _pairs(previous, current)
    policy_changed = previous.scan.config_hash != current.scan.config_hash
    new: list[DeltaEntry] = []
    unchanged: list[DeltaEntry] = []
    regressed: list[DeltaEntry] = []
    status_changed: list[DeltaEntry] = []
    severity_changed: list[DeltaEntry] = []
    for fp, view in now.items():
        old = before.get(pairs.get(fp, ""))
        if old is None:
            new.append(_entry(view, ids[fp]))
            continue
        entry = _entry(view, ids[fp], old)
        if old.status == "fixed" and view.status != "fixed":
            regressed.append(entry)
        else:
            unchanged.append(entry)
        if old.status != view.status:
            status_changed.append(entry)
        if old.severity != view.severity:
            cause = "rating_policy_changed" if policy_changed else "rating_inputs_changed"
            severity_changed.append(entry.evolve(reason=cause))
    fixed: list[DeltaEntry] = []
    not_reassessed: list[DeltaEntry] = []
    present = set(pairs.values())
    for fp, old in before.items():
        if fp in present:
            continue
        named = _as_scanned(old, previous, current)
        reason = "file_not_analysed" if named is None else not_reassessed_reason(named, cover)
        if reason is None:
            fixed.append(_entry(old, old.report_id).evolve(previous_report_id=old.report_id))
        else:
            not_reassessed.append(
                _entry(old, old.report_id, reason=reason).evolve(previous_report_id=old.report_id)
            )
    return DeltaReport(
        baseline_scan=str(previous.scan.id),
        current_scan=str(current.scan.id),
        baseline_date=previous.scan.started_at,
        current_date=current.scan.started_at,
        baseline_report_id=previous.report_id,
        current_report_id=current.report_id,
        new=tuple(new),
        fixed=tuple(fixed),
        unchanged=tuple(unchanged),
        regressed=tuple(regressed),
        not_reassessed=tuple(not_reassessed),
        status_changed=tuple(status_changed),
        severity_changed=tuple(severity_changed),
        coverage_known=cover.analysed_paths is not None,
    )
