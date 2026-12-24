"""The report document: what a renderer receives, and nothing it should not.

Owning epic: E13. MVP; extended by E30, which adds the audit report structure, the narrative
sections and the compliance mappings.

A renderer receives a finished ``ReportDocument`` and never a ``CodeSlice``, a ``SanitisedPayload``
or a vault value. The findings carry evidence cut from the original files (real names, real line
numbers), because the report is for the client on the client's machine; the privacy attestation
carries counts, hashes and settings only.
"""

import json
from datetime import datetime
from enum import StrEnum
from typing import ClassVar, Final

from pydantic import Field

from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.canonical import sha256_hex
from codekavach.core.models.finding import Finding
from codekavach.core.models.scan import Scan
from codekavach.core.models.summary import ScanSummary
from codekavach.report.model.access import AccessView
from codekavach.report.model.control import DocumentControl
from codekavach.report.model.decisions import ChangeView, SettledView
from codekavach.report.model.finding_view import DiscoveryView, FindingView
from codekavach.report.model.method import Methodology, RatingMethod
from codekavach.report.model.scope import GENERAL_COVERAGE, Coverage, EngagementScope, Limitation
from codekavach.report.narrative.base import AggregatedFacts, NarrativeBlock, RoadmapItem
from codekavach.report.narrative.maturity import MaturityRow
from codekavach.risk.posture import RiskPosture


class ReportProfile(StrEnum):
    """Which sections a report carries (``reporting.profile``); findings are never filtered."""

    FULL = "full"
    LEAN = "lean"
    ASSURANCE = "assurance"
    CERT_IN = "cert_in"
    EXECUTIVE = "executive"
    COMPLIANCE = "compliance"


# The sections of each profile, in reading order. The anchors are the HTML section ids.
SECTION_ORDER: Final[dict[ReportProfile, tuple[str, ...]]] = {
    ReportProfile.FULL: (
        "control",
        "executive",
        "scope",
        "methodology",
        "rating",
        "summary",
        "findings",
        "roadmap",
        "privacy",
        "appendix",
    ),
    ReportProfile.LEAN: ("control", "executive", "summary", "findings", "appendix"),
    ReportProfile.ASSURANCE: (
        "control",
        "executive",
        "scope",
        "methodology",
        "rating",
        "summary",
        "findings",
        "privacy",
        "appendix",
    ),
    ReportProfile.CERT_IN: (
        "control",
        "executive",
        "scope",
        "methodology",
        "rating",
        "summary",
        "findings",
        "roadmap",
        "privacy",
        "annex",
        "appendix",
    ),
    ReportProfile.EXECUTIVE: (
        "control",
        "executive",
        "summary",
        "roadmap",
        "privacy",
        "appendix",
    ),
    ReportProfile.COMPLIANCE: (
        "control",
        "executive",
        "scope",
        "methodology",
        "rating",
        "summary",
        "privacy",
        "annex",
        "appendix",
    ),
}
# The numbered chapters, in reading order. Document control and the contents stand before them,
# and the compliance annex is part of the appendices.
CHAPTERS: Final = (
    ("executive", "Executive summary"),
    ("scope", "Scope and approach"),
    ("methodology", "Methodology"),
    ("rating", "Risk rating method"),
    ("summary", "Summary of findings"),
    ("findings", "Detailed findings"),
    ("roadmap", "Remediation roadmap"),
    ("privacy", "Privacy attestation"),
    ("appendix", "Appendices"),
)
# Fields left out of the content hash: they change between two builds of the same scan.
VOLATILE_FIELDS: Final = frozenset({"generated_at", "content_hash"})


class ReportProfileError(ValueError):
    """A profile's required part is missing; the message names which one."""


NOT_COVERED: Final = (
    "What this attestation does not cover. The zero-leak check is verbatim: it looks for the "
    "listed terms as written and does not detect a term that was paraphrased, split or encoded. "
    "The structure of the code, its control flow, the libraries it uses and the technology stack "
    "are still disclosed to the model whatever the privacy level. Structural leakage, meaning what "
    "an observer could infer from that structure, is measured separately by the evaluation "
    "harness and is not part of this check."
)
OFFLINE_NOTICE: Final = (
    "This run used the {kind} provider, which answers locally. The ledger therefore shows what "
    "would have left the environment, not what did: no connection to any model was made."
)


class ZeroLeak(KavachModel):
    """The result of searching the ledger payloads for a list of terms that must not appear."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    checked: bool = False
    terms_checked: int = Field(default=0, ge=0)
    occurrences: int = Field(default=0, ge=0)

    @property
    def passed(self) -> bool:
        """True when a check ran and found no occurrence."""
        return self.checked and self.occurrences == 0

    @property
    def text(self) -> str:
        """One line for the attestation."""
        if not self.checked:
            return "not checked in this run"
        verdict = (
            "no occurrence"
            if self.occurrences == 0
            else f"{self.occurrences} occurrence{'' if self.occurrences == 1 else 's'}"
        )
        return f"{self.terms_checked} listed terms searched in every ledger payload: {verdict}"


class PrivacyAttestation(KavachModel):
    """What was removed, what was disclosed, what left, and what the check does not cover."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    default_level: str
    levels: tuple[tuple[str, str], ...] = ()
    provider: str | None = None
    model: str | None = None
    provider_is_local: bool = True
    # Who received the payloads and what they keep; None when they stayed on the machine.
    provider_terms: str | None = None
    offline_notice: str | None = None
    disclosure: tuple[tuple[str, str], ...] = ()
    ledger_head_hash: str | None = None
    ledger_entries: int = Field(default=0, ge=0)
    entries_by_outcome: tuple[tuple[str, int], ...] = ()
    zero_leak: ZeroLeak = ZeroLeak()
    retention: str = "not set"
    not_covered: str = NOT_COVERED
    chain_ok: bool | None = None
    chain_detail: str | None = None
    chain_guarantee: str | None = None  # what a verified chain was checked against
    # What codekavach-mcp told coding assistants, in words; empty when it told nothing.
    assistant_answers: str = ""
    requests_sent: int = Field(default=0, ge=0)
    requests_blocked: int = Field(default=0, ge=0)
    tokens_prompt: int = Field(default=0, ge=0)
    tokens_completion: int = Field(default=0, ge=0)
    placeholders_by_type: tuple[tuple[str, int], ...] = ()
    placeholders_counted: bool = False
    # E25-03: the policy that governed the run, grouped so that no file is listed.
    policy_hash: str | None = None
    policy_hashes_seen: int = Field(default=0, ge=0)
    levels_by_path_group: tuple[tuple[str, str, int], ...] = ()
    levels_by_provider: tuple[tuple[str, str], ...] = ()
    # Provider and what it was asked, when the client's own model took part (llm.local_provider).
    recipients: tuple[tuple[str, str], ...] = ()
    never_send_paths: int = Field(default=0, ge=0)
    comments_retained: bool = False

    @property
    def policy_text(self) -> str:
        """One line on the policy hash: one policy, several, or none recorded."""
        if self.policy_hash is not None:
            return self.policy_hash
        if self.policy_hashes_seen > 1:
            return f"{self.policy_hashes_seen} different policies governed this run"
        return "not recorded"

    @property
    def placeholders_total(self) -> int:
        """The number of placeholders across every payload."""
        return sum(count for _, count in self.placeholders_by_type)

    @property
    def chain_text(self) -> str:
        """One line on the ledger hash-chain verification."""
        if self.chain_ok is None:
            return "not checked: there is no ledger entry to verify"
        if self.chain_ok:
            text = "verified: every entry links to its predecessor and its hash recomputes"
            return f"{text}; {self.chain_guarantee}" if self.chain_guarantee else text
        return f"FAILED: {self.chain_detail or 'the chain does not verify'}"

    def figure(self, name: str, default: str = "n/a") -> str:
        """One disclosure figure by name."""
        return dict(self.disclosure).get(name, default)


class ReportDocument(KavachModel):
    """The audit report: control, narrative, scope, method, findings, attestation, appendices.

    The first fields (title to tools) are kept; the audit fields that E30 adds all have
    defaults, so a renderer can rely on them and an older caller still validates.
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    title: str
    classification: str = "Confidential"
    auditor: str | None = None
    generated_at: datetime
    scan: Scan
    scan_reference: str | None = None
    """The id a reader knows the scan by (the dashboard's ``SCN-...``), when it differs."""
    summary: ScanSummary
    findings: tuple[Finding, ...] = ()
    not_reviewed: tuple[tuple[str, int], ...] = ()
    privacy_attestation: PrivacyAttestation | None = None
    tools: tuple[tuple[str, str], ...] = ()
    report_id: str = "CK-RPT"
    version: str = "1.0"
    project_name: str = "Project"
    organisation: str = ""
    """Who prepared the report; empty when not stated, and the report then has no such line."""
    prepared_for: str = "Client"
    control: DocumentControl | None = None
    scope: EngagementScope | None = None
    coverage: Coverage = Coverage()
    methodology: Methodology = Methodology()
    rating_method: RatingMethod = RatingMethod()
    views: tuple[FindingView, ...] = ()
    # Issues the discover task suggested near hotspots: unconfirmed, listed apart (E23-02).
    discoveries: tuple[DiscoveryView, ...] = ()
    discoveries_dropped: int = 0  # those that failed the check of their line
    access: AccessView = AccessView()
    # What a change scan was compared with, and the findings a suppression or the baseline names.
    change: ChangeView = ChangeView()
    settled: SettledView = SettledView()
    facts: AggregatedFacts | None = None
    executive: tuple[NarrativeBlock, ...] = ()
    roadmap: tuple[RoadmapItem, ...] = ()
    limitations: tuple[Limitation, ...] = ()
    profile: ReportProfile = ReportProfile.FULL
    # Findings below ``reporting.min_severity``: counted in the summaries, with no detailed entry.
    summarised_only: int = Field(default=0, ge=0)
    sections: tuple[str, ...] = SECTION_ORDER[ReportProfile.FULL]
    posture: RiskPosture | None = None
    maturity: tuple[MaturityRow, ...] = ()
    content_hash: str | None = None

    def coverage_gaps(self) -> tuple[str, ...]:
        """What this scan did not look at; not what holds for every review of source code."""
        return tuple(
            item.statement
            for item in self.limitations
            if item.kind == "coverage" and item.id != GENERAL_COVERAGE
        )

    def has_section(self, name: str) -> bool:
        """Whether the profile includes section ``name``."""
        return name in self.sections

    def chapters(self) -> list[tuple[str, str]]:
        """The anchor and the title of each numbered chapter of the profile, in order."""
        return [
            (anchor, label)
            for anchor, label in CHAPTERS
            if self.has_section(anchor)
            and (anchor != "privacy" or self.privacy_attestation is not None)
        ]

    @property
    def brief(self) -> bool:
        """Whether the appendices leave out the compliance annex and the list of files."""
        return self.profile is ReportProfile.EXECUTIVE

    @property
    def details_elsewhere(self) -> str | None:
        """What a report without the detailed findings says about them."""
        if self.has_section("findings"):
            return None
        text = "The evidence and the remediation of each finding are in the technical report."
        if self.discoveries:
            text += (
                f" It also lists what the model suggested apart from the findings, unconfirmed "
                f"({len(self.discoveries)})."
            )
        return text

    def view(self, finding_id: str) -> FindingView | None:
        """The view of the finding ``finding_id``."""
        for item in self.views:
            if item.finding_id == finding_id:
                return item
        return None


class ReportOutput(KavachModel):
    """One file the report stage wrote, as ``report.outputs`` records it."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    format: str
    path: str
    size_bytes: int = Field(ge=0)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


def compute_content_hash(document: ReportDocument) -> str:
    """SHA-256 over the document's canonical JSON without the volatile fields.

    ``generated_at`` and the scan's ``duration_seconds`` are left out, so two builds of the same
    scan hash the same; a changed score, finding or text changes the hash. Floats are serialised
    through JSON, so ``9.3`` and ``9.3`` round-tripped through JSON hash the same.
    """
    data = document.model_dump(mode="json", exclude=set(VOLATILE_FIELDS))
    summary = data.get("summary")
    if isinstance(summary, dict):
        summary.pop("duration_seconds", None)
    scan = data.get("scan")
    if isinstance(scan, dict):
        scan.pop("finished_at", None)
        inner = scan.get("summary")
        if isinstance(inner, dict):
            inner.pop("duration_seconds", None)
    return sha256_hex(json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
