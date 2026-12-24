"""Finding: the final, restored and rated result that reports and integrations consume.

Owning epic: E02.

A finding is fully restored client data (real identifiers in its text) and must never reach
codekavach.llm (invariant I2); the ``summarise`` task works from aggregated, non-code facts.
Provenance records ledger sequence numbers and candidate ids only, never vault content or
pseudonym mappings (I3), and ``LLMReviewRef.reasoning`` holds restored text only, so a finding
cannot be used to rebuild the mapping pair by pair. The model holds the rating fields but does
not compute them (E29), and does not cross-check severity against CVSS or the risk matrix.
"""

import re
from typing import ClassVar, Literal, Self

from pydantic import Field, field_validator, model_validator

from codekavach.core.models.base import DataClassification, KavachModel, VersionedModel
from codekavach.core.models.change import FindingDecision
from codekavach.core.models.check import EvidenceCheck
from codekavach.core.models.enums import (
    CandidateKind,
    ChangeState,
    Confidence,
    ContextKind,
    DetectionOrigin,
    FindingStatus,
    Language,
    PrivacyLevel,
    Severity,
)
from codekavach.core.models.evidence import Evidence
from codekavach.core.models.fingerprint import (
    CORRELATION_PATTERN,
    FINGERPRINT_PATTERN,
)
from codekavach.core.models.gate import FindingGate
from codekavach.core.models.ids import CandidateIdField, FindingIdField, ScanIdField
from codekavach.core.models.lifecycle import StatusChange, apply_transition
from codekavach.core.models.location import Location
from codekavach.core.models.paths import RepoPath
from codekavach.core.models.taint import TaintPath
from codekavach.core.models.taxonomy import CweId, Reference, TaxonomyRef
from codekavach.core.models.timeutil import UtcDatetime
from codekavach.core.models.verdict import MAX_MODELS, ConsensusSummary, Verification

CVSS4_VECTOR_PATTERN = r"^CVSS:4\.0(/[A-Za-z]{1,3}:[A-Za-z]+)+$"
_CVSS4 = re.compile(CVSS4_VECTOR_PATTERN)
CVSS31_VECTOR_PATTERN = r"^CVSS:3\.1(/[A-Za-z]{1,3}:[A-Za-z])+$"
_CVSS31 = re.compile(CVSS31_VECTOR_PATTERN)


class RiskRating(KavachModel):
    """How the rating fields of a finding were derived (E29); shown in reports and the UI.

    ``owasp_*`` follow the OWASP Risk Rating Methodology (factors 0 to 9, bands low, medium and
    high, overall note to critical). ``matrix_*`` is the cell on the five-by-five matrix whose
    levels are also stored in ``Finding.likelihood`` and ``Finding.impact``.
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    method_version: str = Field(min_length=1, max_length=32)
    cvss4_nomenclature: str | None = Field(default=None, max_length=16)
    cvss4_macrovector: str | None = Field(default=None, pattern=r"^[0-2]{6}$")
    metric_rationale: tuple[tuple[str, str], ...] = ()
    adjustments: tuple[str, ...] = ()
    owasp_likelihood: float = Field(ge=0.0, le=9.0)
    owasp_impact: float = Field(ge=0.0, le=9.0)
    owasp_likelihood_band: str = Field(pattern=r"^(low|medium|high)$")
    owasp_impact_band: str = Field(pattern=r"^(low|medium|high)$")
    owasp_overall: str = Field(pattern=r"^(note|low|medium|high|critical)$")
    owasp_factors: tuple[tuple[str, int], ...] = ()
    matrix_label: str = Field(min_length=1, max_length=32)
    severity_source: str = Field(min_length=1, max_length=32)
    engine_severity: Severity | None = None
    family: str | None = Field(default=None, max_length=64)
    cwe_name: str | None = Field(default=None, max_length=300)
    top25_rank: int | None = Field(default=None, ge=1, le=25)
    knowledge_base_version: str | None = Field(default=None, max_length=32)


class Impact(KavachModel):
    """Impact on the five-by-five risk matrix, with a narrative."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    level: int = Field(ge=1, le=5)
    narrative: str = Field(default="", max_length=4000)


class Likelihood(KavachModel):
    """Likelihood on the five-by-five risk matrix, with a rationale."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    level: int = Field(ge=1, le=5)
    rationale: str = Field(default="", max_length=2000)


class EngineRef(KavachModel):
    """An engine rule that reported the finding."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    engine: str = Field(min_length=1, max_length=64)
    rule_id: str = Field(min_length=1, max_length=256)
    engine_version: str | None = None


class ModelDiscovery(KavachModel):
    """An issue the discover task suggested near a hotspot, restored to a real line (E23-02).

    Discoveries are lower-precision suggestions with no deterministic evidence: they are listed
    in their own report section and counted apart, and never become findings by themselves.
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    title: str = Field(min_length=1, max_length=120)
    reason: str = Field(default="", max_length=300)
    cwe: CweId
    location: Location
    task: Literal["discover", "authz"] = Field(
        default="discover",
        description="The review task that suggested it: discovery or the authorisation review.",
    )
    verification: Verification = Field(
        default="not_checked",
        description=(
            "Whether the model stood by the issue when it was asked about it alone, or, for an "
            "unclear route, whether the access-control analysis found the same; a confirmed "
            "suggestion is still not a finding."
        ),
    )
    ledger_seq: int | None = Field(
        default=None, ge=0, description="The ledger entry of the request that suggested it."
    )


class ReviewContextRequest(KavachModel):
    """What an undecided model still wanted to see, with the real name restored."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    kind: ContextKind
    symbol: str = Field(max_length=512)
    reason: str = Field(default="", max_length=1000)


class ModelReading(KavachModel):
    """What another model said about the finding, when several judged it (real names)."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    provider: str = Field(min_length=1, max_length=64)
    model: str = Field(min_length=1, max_length=128)
    reasoning: str = Field(default="", max_length=4000)
    ledger_seq: int | None = Field(default=None, ge=0)
    from_cache: bool = False


class LLMReviewRef(KavachModel):
    """One LLM review of the finding, shown to the auditor; it never changes the status.

    The task, the prompt, the payload and the ledger entry are those of the request whose answer
    was kept (``ReviewProvenance``), recorded when it was sent.
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    provider: str = Field(min_length=1, max_length=64)
    model: str = Field(min_length=1, max_length=128)
    task: str = Field(min_length=1, max_length=64)
    prompt_version: str | None = None
    prompt_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    level: PrivacyLevel
    ledger_seq: int | None = Field(default=None, ge=0)
    from_cache: bool = Field(
        default=False,
        description=(
            "Answered from the response cache: an earlier scan sent the same request, so this "
            "scan has no ledger entry for it."
        ),
    )
    context_rounds: int = Field(
        default=0, ge=0, description="How many times the model was given more code before it."
    )
    injection_suspected: bool = Field(
        default=False,
        description=(
            "The code that was sent holds text that addresses the model, or hidden characters: "
            "the answer may have been steered."
        ),
    )
    steered_dismissal: bool = Field(
        default=False,
        description=(
            "The model called the finding not vulnerable, and that was set aside because of "
            "``injection_suspected``: ``is_vulnerable`` is null and the rank did not change."
        ),
    )
    is_vulnerable: bool | None
    confidence: Confidence
    reasoning: str = Field(
        default="",
        max_length=4000,
        description="The model's reasoning after restoration to real names; never pseudonymised.",
    )
    consensus: ConsensusSummary | None = Field(
        default=None,
        description=(
            "How every answer about the finding voted. ``is_vulnerable`` is what they decided "
            "together; null in findings stored before votes were kept."
        ),
    )
    others: tuple[ModelReading, ...] = Field(
        default=(),
        max_length=MAX_MODELS - 1,
        description=(
            "What the other models of ``llm.consensus_models`` said; ``reasoning`` above is that "
            "of ``model``. How each of them decided is in ``consensus.models``."
        ),
    )
    exploit_preconditions: tuple[str, ...] = Field(
        default=(),
        max_length=5,
        description="What the model said must already hold for the flow to be exploitable.",
    )
    missing_facts: tuple[str, ...] = Field(
        default=(),
        max_length=9,
        description="At L4, the fact kinds the model said it would need: an abstention (E27-02).",
    )
    context_requests: tuple[ReviewContextRequest, ...] = Field(
        default=(),
        max_length=3,
        description="The code an undecided model still asked for, at the levels that send code.",
    )
    discovered: tuple[ModelDiscovery, ...] = Field(
        default=(),
        max_length=5,
        description="Issues the discover task suggested near this hotspot; reported apart.",
    )
    check: EvidenceCheck | None = Field(
        default=None,
        description=(
            "What this machine could confirm of the answer; null when the check did not run. A "
            "dismissal it set aside leaves ``is_vulnerable`` null."
        ),
    )

    @property
    def abstained(self) -> bool:
        """True when the model gave no verdict: the finding needs a person to decide."""
        return self.is_vulnerable is None


class Provenance(KavachModel):
    """Where a finding came from."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    origin: DetectionOrigin
    scan_id: ScanIdField
    candidate_ids: tuple[CandidateIdField, ...]
    engines: tuple[EngineRef, ...]
    llm_reviews: tuple[LLMReviewRef, ...] = ()
    codekavach_version: str = Field(min_length=1, max_length=64)

    @model_validator(mode="after")
    def _check_origin(self) -> Self:
        if self.origin is DetectionOrigin.DETERMINISTIC and (
            not self.engines or not self.candidate_ids
        ):
            raise ValueError("a deterministic finding needs at least one engine and candidate")
        return self


class Finding(VersionedModel):
    """The final, restored and rated result for one weakness."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW
    SCHEMA_VERSION: ClassVar[int] = 1

    id: FindingIdField
    title: str = Field(min_length=1, max_length=200)
    severity: Severity
    cvss4_vector: str | None = None
    cwe: tuple[CweId, ...] = ()
    owasp: tuple[TaxonomyRef, ...] = ()
    compliance: tuple[TaxonomyRef, ...] = ()
    locations: tuple[Location, ...] = Field(min_length=1)
    evidence: tuple[Evidence, ...] = ()
    impact: Impact
    likelihood: Likelihood
    remediation: str = Field(
        default="",
        max_length=8000,
        description="Guidance text only; never a patch that is applied automatically.",
    )
    references: tuple[Reference, ...] = ()
    status: FindingStatus = FindingStatus.OPEN
    provenance: Provenance
    fingerprint: str = Field(pattern=FINGERPRINT_PATTERN)
    fingerprint_path: RepoPath | None = Field(
        default=None,
        description=(
            "The path from the project root the fingerprint was computed for; null when the "
            "fingerprint holds for the scanned directory only, as in older documents."
        ),
    )
    earlier_fingerprints: tuple[str, ...] = Field(
        default=(),
        description=(
            "Fingerprints older versions gave this finding when only a directory of the project "
            "was scanned. One of them names this finding only together with its file."
        ),
    )
    correlation_key: str | None = Field(default=None, pattern=CORRELATION_PATTERN)
    confidence: Confidence
    description: str = Field(default="", max_length=8000)
    cvss4_score: float | None = Field(default=None, ge=0.0, le=10.0)
    taxonomy: tuple[TaxonomyRef, ...] = ()
    taint_path: TaintPath | None = None
    kind: CandidateKind = CandidateKind.VULNERABILITY
    language: Language = Language.UNKNOWN
    status_history: tuple[StatusChange, ...] = ()
    created_at: UtcDatetime
    first_seen_scan_id: ScanIdField | None = None
    cvss31_vector: str | None = None
    cvss31_score: float | None = Field(default=None, ge=0.0, le=10.0)
    risk: RiskRating | None = None
    change: ChangeState | None = Field(
        default=None,
        description=(
            "What the change under review has to do with it: introduced, exposed, existing, or "
            "unknown when the base could not be asked. Null when the scan was not compared with a "
            "base, and in findings stored before this was kept."
        ),
    )
    decision: FindingDecision | None = Field(
        default=None,
        description=(
            "The suppression or baseline entry that names the finding, with who approved it, why "
            "and until when, whether or not it is in effect."
        ),
    )
    gate: FindingGate | None = Field(
        default=None,
        description=(
            "Whether the finding is monitored, commented on or blocks, and which gate rule or "
            "team decision says so. Null when neither is about it, so its severity decides."
        ),
    )

    @field_validator("cvss31_vector")
    @classmethod
    def _check_vector31(cls, value: str | None) -> str | None:
        if value is not None and not _CVSS31.match(value):
            raise ValueError("cvss31_vector must be a CVSS:3.1 vector string")
        return value

    @field_validator("title")
    @classmethod
    def _single_line_title(cls, value: str) -> str:
        if "\n" in value or "\r" in value:
            raise ValueError("title must be a single line")
        return value

    @field_validator("cvss4_vector")
    @classmethod
    def _check_vector(cls, value: str | None) -> str | None:
        if value is not None and not _CVSS4.match(value):
            raise ValueError("cvss4_vector must be a CVSS:4.0 vector string")
        return value

    @field_validator("cvss4_score")
    @classmethod
    def _one_decimal(cls, value: float | None) -> float | None:
        if value is not None and round(value, 1) != value:
            raise ValueError("cvss4_score must have at most one decimal place")
        return value

    @model_validator(mode="after")
    def _check_consistency(self) -> Self:
        if (self.cvss4_vector is None) != (self.cvss4_score is None):
            raise ValueError("cvss4_vector and cvss4_score must both be set or both be None")
        if (self.cvss31_vector is None) != (self.cvss31_score is None):
            raise ValueError("cvss31_vector and cvss31_score must both be set or both be None")
        if self.status_history:
            if self.status_history[-1].to_status is not self.status:
                raise ValueError("the last status change must end in the current status")
            for earlier, later in zip(self.status_history, self.status_history[1:], strict=False):
                if later.from_status is not earlier.to_status:
                    raise ValueError("status history entries must chain")
        paths = {location.path for location in self.locations}
        if self.taint_path is not None:
            paths.update(self.taint_path.files)
        for item in self.evidence:
            if item.location.path not in paths:
                raise ValueError("evidence must refer to a file among the finding's locations")
        return self

    @property
    def primary_location(self) -> Location:
        """The first location."""
        return self.locations[0]

    @property
    def primary_cwe(self) -> int | None:
        """The first CWE, or None."""
        return self.cwe[0] if self.cwe else None

    def with_status(self, change: StatusChange) -> Self:
        """Return a copy with ``change`` applied; raises InvalidStatusTransition if illegal."""
        status, history = apply_transition(self.status, self.status_history, change)
        return self.evolve(status=status, status_history=history)

    def sort_key(self) -> tuple[int, int, str, int, str]:
        """Severity, then confidence (both descending), then path, line and id."""
        primary = self.primary_location
        return (
            -self.severity.rank,
            -self.confidence.rank,
            primary.path,
            primary.start_line,
            self.id,
        )
