"""Deterministic scan aggregates: ScanSummary and the ledger-derived EgressTotals.

Owning epic: E02.

Every consumer (report, CLI table, dashboard, privacy attestation) reads the same numbers from
here, so they cannot disagree. ``EgressTotals`` is derived from ledger entries only, never from
counters kept elsewhere, because a second bookkeeping path could disagree with the ledger and
make the attestation wrong. Both builders sort explicitly and give identical results for every
permutation of their input. The summary holds counts only: no paths, names or code.
"""

import math
from collections import Counter
from collections.abc import Iterable
from datetime import date
from typing import ClassVar, Literal, Self

from pydantic import Field, model_validator

from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.discovery import DiscoveryResults
from codekavach.core.models.egress import HEX64_PATTERN, EgressRecord
from codekavach.core.models.enums import (
    ChangeState,
    EgressOutcome,
    FindingStatus,
    Language,
    PrivacyLevel,
    Severity,
)
from codekavach.core.models.finding import Finding

TOP_CWE_LIMIT = 10
SEVERITY_ORDER: tuple[Severity, ...] = tuple(sorted(Severity, reverse=True))
STATUS_ORDER: tuple[FindingStatus, ...] = tuple(FindingStatus)
LEVEL_ORDER: tuple[PrivacyLevel, ...] = tuple(sorted(PrivacyLevel))


class EgressTotals(KavachModel):
    """Totals over the egress ledger entries of one scan."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    requests_sent: int = Field(ge=0)
    requests_blocked: int = Field(ge=0)
    requests_failed: int = Field(ge=0)
    prompt_tokens: int = Field(ge=0)
    completion_tokens: int = Field(ge=0)
    tokens_estimated: bool
    levels: tuple[tuple[PrivacyLevel, int], ...]
    last_seq: int | None = Field(
        default=None, ge=1, description="Ledger sequence number of the scan's last entry."
    )
    last_entry_hash: str | None = Field(
        default=None,
        pattern=HEX64_PATTERN,
        description="Hash of that entry, which covers every entry before it; a ledger that was "
        "cut or rewritten later no longer holds it.",
    )

    @model_validator(mode="after")
    def _check_levels(self) -> Self:
        if tuple(level for level, _ in self.levels) != LEVEL_ORDER:
            raise ValueError("levels must list all five privacy levels in strictness order")
        if any(count < 0 for _, count in self.levels):
            raise ValueError("level counts must not be negative")
        if sum(count for _, count in self.levels) != self.requests_sent:
            raise ValueError("level counts must add up to requests_sent")
        return self

    @classmethod
    def empty(cls) -> Self:
        """Totals for a scan that sent nothing."""
        return cls(
            requests_sent=0,
            requests_blocked=0,
            requests_failed=0,
            prompt_tokens=0,
            completion_tokens=0,
            tokens_estimated=False,
            levels=tuple((level, 0) for level in LEVEL_ORDER),
        )

    @classmethod
    def from_records(cls, records: Iterable[EgressRecord]) -> Self:
        """Aggregate ledger entries; the chain must already have been verified (E12)."""
        entries = sorted(records, key=lambda record: record.seq)
        completed = {
            record.ref_seq: record
            for record in entries
            if record.outcome is EgressOutcome.COMPLETED and record.ref_seq is not None
        }
        outcomes = Counter(record.outcome for record in entries)
        prompt_tokens = 0
        completion_tokens = 0
        estimated = False
        levels: Counter[PrivacyLevel] = Counter()
        for record in entries:
            if record.outcome is EgressOutcome.SENT:
                levels[record.level] += 1
                counts = completed.get(record.seq, record).token_counts
                prompt_tokens += counts.prompt
                estimated = estimated or counts.estimated
            elif record.outcome is EgressOutcome.COMPLETED:
                completion_tokens += record.token_counts.completion or 0
                if record.token_counts.completion is not None:
                    estimated = estimated or record.token_counts.estimated
        return cls(
            requests_sent=outcomes[EgressOutcome.SENT],
            requests_blocked=outcomes[EgressOutcome.BLOCKED],
            requests_failed=outcomes[EgressOutcome.FAILED],
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            tokens_estimated=estimated,
            levels=tuple((level, levels[level]) for level in LEVEL_ORDER),
            last_seq=entries[-1].seq if entries else None,
            last_entry_hash=entries[-1].entry_hash if entries else None,
        )


# How the operator's exploit snapshot was used: read, read but past its age limit, or not readable.
SnapshotState = Literal["current", "stale", "unreadable"]


class TaintCoverage(KavachModel):
    """What data-flow analysis did not follow, as counts (artefact ``taint.coverage``)."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    calls_blocked: int | None = Field(default=None, ge=0)
    functions_unsummarised: int = Field(default=0, ge=0)
    functions_skipped: int = Field(default=0, ge=0)


class ScanSummary(KavachModel):
    """The single aggregate of one scan's findings, scope and egress."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    findings_total: int = Field(ge=0)
    by_severity: tuple[tuple[Severity, int], ...]
    by_status: tuple[tuple[FindingStatus, int], ...]
    by_change: tuple[tuple[ChangeState, int], ...] = Field(
        default=(),
        description="Findings of a change scan by what the change did; empty for any other scan.",
    )
    by_language: tuple[tuple[Language, int], ...] = ()
    top_cwes: tuple[tuple[int, int], ...] = Field(default=(), max_length=TOP_CWE_LIMIT)
    risk_matrix: tuple[tuple[int, int, int], ...] = ()
    files_scanned: int = Field(ge=0)
    lines_scanned: int = Field(ge=0)
    candidates_total: int = Field(ge=0)
    candidates_reviewed_by_llm: int = Field(ge=0)
    candidates_abstained: int = Field(
        default=0, ge=0, description="Findings the model reviewed without reaching a verdict."
    )
    abstained_fact_kinds: tuple[tuple[str, int], ...] = Field(
        default=(), description="The fact kinds L4 abstentions asked for, with their counts."
    )
    discovered_by_model: int = Field(
        default=0,
        ge=0,
        description="Issues the model suggested that no rule reported; counted apart (E23-02).",
    )
    discovery_planned: int | None = Field(
        default=None,
        ge=0,
        description="Functions no rule flagged that discovery chose for the model; null when "
        "discovery was off.",
    )
    discovery_reviewed: int = Field(
        default=0, ge=0, description="How many of those functions the model answered about."
    )
    routers_planned: int | None = Field(
        default=None,
        ge=0,
        description="Routers with a route whose guard is unclear that the model was to be asked "
        "about, in stand-ins; null when that was off.",
    )
    routers_reviewed: int = Field(
        default=0, ge=0, description="How many of those routers the model answered about."
    )
    context_rounds: int = Field(
        default=0,
        ge=0,
        description="Times the model was given more code, each a further guarded request (E23-03).",
    )
    context_expansions: int = Field(
        default=0, ge=0, description="Pieces of code those rounds added to a payload."
    )
    taint_calls_blocked: int | None = Field(
        default=None,
        ge=0,
        description="Calls to unknown functions that taint.unknown_callee = block treated as "
        "returning clean data; null when tainted data was followed through them (E17-03).",
    )
    taint_functions_unsummarised: int = Field(
        default=0,
        ge=0,
        description="Functions left out of the data-flow analysis across calls (E17-03).",
    )
    taint_functions_skipped: int = Field(
        default=0,
        ge=0,
        description="Functions too large or too slow for data-flow analysis, not looked into.",
    )
    files_left_out: tuple[tuple[str, int], ...] = Field(
        default=(),
        description="Files and directories that were not analysed, counted by reason (E06-03).",
    )
    changed_files_unread: int = Field(
        default=0,
        ge=0,
        description="Source files of the change under review that nothing was looked for in: they "
        "could not be read or not be parsed (ADR-0030).",
    )
    fail_on: Severity | Literal["none"] | None = Field(
        default=None,
        description="The severity threshold this scan was judged by: --fail-on or scan.fail_on of "
        "the base, which the change under review cannot decide; null in a scan of an older "
        "version.",
    )
    fail_on_unread: bool | None = Field(
        default=None,
        description="scan.fail_on_unread as this scan applied it, which the change under review "
        "cannot decide; null when nobody set it.",
    )
    analyses_failed: tuple[str, ...] = Field(
        default=(),
        description="Stages that failed before the rating and external engines that did not "
        "finish (``analyse-engines:<engine id>``).",
    )
    files_without_rules: tuple[tuple[str, int], ...] = Field(
        default=(),
        description="Scanned files of languages with neither pattern rules nor data-flow analysis.",
    )
    files_without_taint: tuple[tuple[str, int], ...] = Field(
        default=(), description="Scanned files that only pattern rules looked at, by language."
    )
    exploit_snapshot: SnapshotState | None = Field(
        default=None,
        description="State of risk.exploit.snapshot_dir, when a dependency finding needed it.",
    )
    exploit_snapshot_date: date | None = Field(
        default=None, description="Date of the oldest file that snapshot was read from."
    )
    egress: EgressTotals
    duration_seconds: float = Field(ge=0.0, allow_inf_nan=False)

    @model_validator(mode="after")
    def _check_totals(self) -> Self:
        if tuple(severity for severity, _ in self.by_severity) != SEVERITY_ORDER:
            raise ValueError("by_severity must list all five severities, critical first")
        if tuple(status for status, _ in self.by_status) != STATUS_ORDER:
            raise ValueError("by_status must list all six statuses in declaration order")
        cells = [(likelihood, impact) for likelihood, impact, _ in self.risk_matrix]
        if any(not (1 <= a <= 5 and 1 <= b <= 5) for a, b in cells):
            raise ValueError("risk matrix levels must be between 1 and 5")
        if len(set(cells)) != len(cells):
            raise ValueError("a risk matrix cell must not be repeated")
        sums = (
            sum(count for _, count in self.by_severity),
            sum(count for _, count in self.by_status),
            sum(count for _, _, count in self.risk_matrix),
            sum(count for _, count in self.by_change) if self.by_change else self.findings_total,
        )
        if any(total != self.findings_total for total in sums):
            raise ValueError("findings_total must equal the severity, status and matrix sums")
        if self.candidates_reviewed_by_llm > self.candidates_total:
            raise ValueError("more candidates reviewed by an LLM than candidates in total")
        if not math.isfinite(self.duration_seconds):
            raise ValueError("duration_seconds must be finite")
        return self

    @classmethod
    def from_findings(
        cls,
        findings: Iterable[Finding],
        *,
        files_scanned: int,
        lines_scanned: int,
        candidates_total: int,
        candidates_reviewed_by_llm: int,
        egress: EgressTotals,
        duration_seconds: float,
        discovery: DiscoveryResults | None = None,
        context_rounds: int = 0,
        context_expansions: int = 0,
        taint_calls_blocked: int | None = None,
        taint_functions_unsummarised: int = 0,
        taint_functions_skipped: int = 0,
        files_left_out: tuple[tuple[str, int], ...] = (),
        changed_files_unread: int = 0,
        fail_on: Severity | Literal["none"] | None = None,
        fail_on_unread: bool | None = None,
        analyses_failed: tuple[str, ...] = (),
        files_without_rules: tuple[tuple[str, int], ...] = (),
        files_without_taint: tuple[tuple[str, int], ...] = (),
        exploit_snapshot: SnapshotState | None = None,
        exploit_snapshot_date: date | None = None,
    ) -> Self:
        """Aggregate findings; the result does not depend on the order of ``findings``."""
        items = list(findings)
        severities = Counter(finding.severity for finding in items)
        statuses = Counter(finding.status for finding in items)
        changes = Counter(f.change for f in items if f.change is not None)
        languages = Counter(finding.language for finding in items)
        cwes = Counter(f.primary_cwe for f in items if f.primary_cwe is not None)
        matrix = Counter((f.likelihood.level, f.impact.level) for f in items)
        abstained = [
            review
            for f in items
            for review in f.provenance.llm_reviews[:1]  # one review per finding is counted
            if review.abstained
        ]
        kinds = Counter(kind for review in abstained for kind in review.missing_facts)
        return cls(
            findings_total=len(items),
            by_severity=tuple((severity, severities[severity]) for severity in SEVERITY_ORDER),
            by_status=tuple((status, statuses[status]) for status in STATUS_ORDER),
            by_change=tuple(
                (state, changes[state]) for state in ChangeState if any(changes.values())
            ),
            by_language=tuple(
                sorted(languages.items(), key=lambda pair: (-pair[1], pair[0].value))
            ),
            top_cwes=tuple(sorted(cwes.items(), key=lambda pair: (-pair[1], pair[0])))[
                :TOP_CWE_LIMIT
            ],
            risk_matrix=tuple((a, b, count) for (a, b), count in sorted(matrix.items())),
            files_scanned=files_scanned,
            lines_scanned=lines_scanned,
            candidates_total=candidates_total,
            candidates_reviewed_by_llm=candidates_reviewed_by_llm,
            candidates_abstained=len(abstained),
            abstained_fact_kinds=tuple(sorted(kinds.items())),
            discovered_by_model=sum(
                len(review.discovered) for f in items for review in f.provenance.llm_reviews
            )
            + (len(discovery.issues) if discovery is not None else 0),
            discovery_planned=None if discovery is None else discovery.planned,
            discovery_reviewed=0 if discovery is None else discovery.reviewed,
            routers_planned=None if discovery is None else discovery.routers_planned,
            routers_reviewed=0 if discovery is None else discovery.routers_reviewed,
            context_rounds=context_rounds,
            context_expansions=context_expansions,
            taint_calls_blocked=taint_calls_blocked,
            taint_functions_unsummarised=taint_functions_unsummarised,
            taint_functions_skipped=taint_functions_skipped,
            files_left_out=files_left_out,
            changed_files_unread=changed_files_unread,
            fail_on=fail_on,
            fail_on_unread=fail_on_unread,
            analyses_failed=analyses_failed,
            files_without_rules=files_without_rules,
            files_without_taint=files_without_taint,
            exploit_snapshot=exploit_snapshot,
            exploit_snapshot_date=exploit_snapshot_date,
            egress=egress,
            duration_seconds=duration_seconds,
        )

    def count(self, severity: Severity) -> int:
        """Number of findings with ``severity``."""
        return dict(self.by_severity)[severity]

    @property
    def highest_severity(self) -> Severity | None:
        """The most severe level with at least one finding, or None."""
        return next((severity for severity, count in self.by_severity if count), None)
