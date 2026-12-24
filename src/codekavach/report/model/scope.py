"""Engagement scope, coverage and limitations.

Owning epic: E30 (E30-01).
"""

from typing import ClassVar, Final

from pydantic import Field

from codekavach.core.models.base import DataClassification, KavachModel


class Target(KavachModel):
    """One code base in scope."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    repository: str
    commit: str | None = None
    branch: str | None = None
    dirty: bool | None = None  # uncommitted changes; None when not known
    languages: tuple[str, ...] = ()
    paths_included: tuple[str, ...] = ()
    paths_excluded: tuple[str, ...] = ()


class EngagementScope(KavachModel):
    """What was reviewed, for whom, when and why."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    client_name: str
    engagement_id: str
    engagement_type: str = "Secure source code review (white-box, automated with model assistance)"
    period_start: str
    period_end: str
    targets: tuple[Target, ...] = ()
    assumptions: tuple[str, ...] = ()
    objectives: tuple[str, ...] = ()


class Coverage(KavachModel):
    """How much of the code base the analysis reached."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    files_discovered: int = Field(default=0, ge=0)
    files_analysed: int = Field(default=0, ge=0)
    lines_analysed: int = Field(default=0, ge=0)
    by_language: tuple[tuple[str, int], ...] = ()
    candidates_total: int = Field(default=0, ge=0)
    candidates_reviewed_by_llm: int = Field(default=0, ge=0)
    not_reviewed: tuple[tuple[str, int], ...] = ()
    files_reviewed: tuple[str, ...] = ()


GENERAL_COVERAGE: Final = "L-2"
"""The limitation of kind ``coverage`` that every report states, whatever was scanned."""


class Limitation(KavachModel):
    """One stated limitation of the review."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    id: str
    kind: str
    statement: str


NOT_REVIEWED_LABELS: dict[str, str] = {
    "privacy_slice_failed": "no code slice to send (a secret or a dependency)",
    "privacy_slice_language": (
        "a kind of file that is not prepared for a model (a language without a grammar, a log, or "
        "a configuration file at L4 or with privacy.structured.enabled off), so nothing was sent"
    ),
    "privacy_slice_unavailable": (
        "no usable slice could be cut around the finding (code that does not parse, a generated "
        "or vendored file, or over the size budget), so nothing was sent"
    ),
    "privacy_detector_unavailable": (
        "a detector that privacy.detect requires is not available on this host, so nothing was sent"
    ),
    "privacy_protected_unknown": (
        "the store of protected content could not be read, so nothing was sent (fail closed)"
    ),
    "privacy_pseudonymise_failed": (
        "the names in the code could not all be replaced (code with syntax errors, or a listed "
        "domain term that is a keyword of the language), so nothing was sent"
    ),
    "privacy_redaction_failed": (
        "the secrets and terms in the code could not all be replaced, so nothing was sent"
    ),
    "privacy_validation_failed": "the prepared code failed its last check, so nothing was sent",
    "existed_before_change": "not reviewed: existed before this change",
    "finding_suppressed": "not reviewed: suppressed, with the justification given in the report",
    "finding_in_baseline": "not reviewed: accepted as known in the baseline",
    "llm_review_limit": "over the per-scan review limit, ranked out by severity (llm.defence)",
    "llm_payload_too_long": "the code slice was longer than llm.defence.max_payload_lines",
    "llm_budget_exhausted": "a limit of llm.budget was reached before these were sent",
    "llm_prompt_too_large": "the prompt did not fit the model's context window",
    "llm_output_truncated": "the model's answer was cut off at the output limit",
    "llm_output_invalid": "the model's answer did not match the schema or failed a safety check",
    "llm_request_failed": "the request to the provider failed",
    "llm_local_unavailable": (
        "the model on your own network did not answer; no other provider was asked instead"
    ),
    "llm_refused": "the model declined to answer",
    "llm_defence_halted": "model calls stopped after a canary leaked (llm.defence)",
}


def not_reviewed_label(code: str) -> str:
    """Why candidates have no model verdict, worded for the reader."""
    return NOT_REVIEWED_LABELS.get(code, code.replace("_", " "))
