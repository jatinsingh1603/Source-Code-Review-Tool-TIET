"""The ``[risk]`` section: how findings are rated, and the client's asset profile (E29-01).

Owning epic: E29 (section conventions: E03); consumed by ``codekavach.risk``. Every key has an
inert default, so a project without a ``[risk]`` table rates exactly as before. ``risk.assets`` is
client business context: it is masked in every output of the settings and never sent to a model.
"""

from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, field_validator

from codekavach.config.models.base import SectionModel, bounds, in_range, restricted, sensitive

SeverityName = Literal["critical", "high", "medium", "low", "info"]
CriticalityName = Literal["low", "medium", "high", "critical"]
_WEIGHT_KEYS = frozenset({"critical", "high", "medium", "low", "info"})


class RiskCvssSettings(SectionModel):
    """CVSS vectors."""

    emit_v31: bool = Field(
        default=True, description="Also write the CVSS v3.1 vector and score on each finding."
    )
    allow_llm_vector: bool = Field(
        default=False,
        description="Let a model propose CVSS metrics; off keeps the vector deterministic.",
        json_schema_extra=restricted(),
    )


class SeverityBandSettings(SectionModel):
    """Scores from ``min_score`` up to the next band map to ``severity``."""

    severity: SeverityName = Field(description="The severity of the band.")
    min_score: float = Field(ge=0.0, le=10.0, description="Lowest CVSS score of the band.")


class RiskSeveritySettings(SectionModel):
    """How a rating becomes a severity."""

    source: Literal["cvss4", "owasp", "strictest"] = Field(
        default="cvss4", description="Which rating sets the severity."
    )
    bands: tuple[SeverityBandSettings, ...] = Field(
        default=(), description="Score bands; empty means the CVSS v4.0 qualitative bands."
    )
    downgrade_test_code: bool = Field(
        default=True, description="Lower findings in test code by one severity step."
    )


class RiskOwaspSettings(SectionModel):
    """The OWASP Risk Rating."""

    enabled: bool = Field(default=True, description="Rate likelihood and impact the OWASP way.")


class RiskExploitSettings(SectionModel):
    """Exploit signals for dependency findings, read from a local snapshot only."""

    snapshot_dir: Path | None = Field(
        default=None,
        description="Directory of dated KEV, EPSS and LEV files with a PROVENANCE.yaml.",
    )
    max_snapshot_age_days: Annotated[
        int, in_range(1, 3650, "risk.exploit.max_snapshot_age_days")
    ] = Field(
        default=30,
        description="Age in days past which the snapshot is reported as stale.",
        json_schema_extra=bounds(1, 3650),
    )


class RiskPostureSettings(SectionModel):
    """The scan's posture score."""

    weights: dict[str, float] = Field(
        default_factory=dict,
        description="Points per finding by severity; empty means 40, 15, 5, 1 and 0.",
    )

    @field_validator("weights")
    @classmethod
    def _check_weights(cls, value: dict[str, float]) -> dict[str, float]:
        unknown = sorted(set(value) - _WEIGHT_KEYS)
        if unknown:
            raise ValueError("risk.posture.weights keys must be severities")
        if any(not 0.0 <= weight <= 100.0 for weight in value.values()):
            raise ValueError("risk.posture.weights values must be between 0 and 100")
        return value


class RiskConfidenceSettings(SectionModel):
    """How a model's verdict weighs in a finding's confidence."""

    llm_weight: float = Field(
        default=0.4,
        ge=0.0,
        le=0.5,
        description=(
            "Share of the model's verdict in the confidence score, 0 to 0.5; 0 ignores the "
            "model. A verdict never moves confidence by more than one band."
        ),
    )


class AssetRuleSettings(SectionModel):
    """One rule of the asset profile."""

    path_glob: str = Field(
        min_length=1, max_length=500, description="Repository-relative glob, for example api/**."
    )
    criticality: CriticalityName = Field(description="How much the paths matter to the client.")
    data_classes: tuple[str, ...] = Field(
        default=(), max_length=16, description="Kinds of data the paths handle."
    )


class RiskSettings(SectionModel):
    """How findings are rated."""

    cvss: RiskCvssSettings = Field(default_factory=RiskCvssSettings, description="CVSS vectors.")
    severity: RiskSeveritySettings = Field(
        default_factory=RiskSeveritySettings, description="How a rating becomes a severity."
    )
    owasp: RiskOwaspSettings = Field(
        default_factory=RiskOwaspSettings, description="The OWASP Risk Rating."
    )
    exploit: RiskExploitSettings = Field(
        default_factory=RiskExploitSettings, description="Offline exploit signals."
    )
    posture: RiskPostureSettings = Field(
        default_factory=RiskPostureSettings, description="The scan's posture score."
    )
    confidence: RiskConfidenceSettings = Field(
        default_factory=RiskConfidenceSettings,
        description="How a model's verdict weighs in a finding's confidence.",
    )
    assets: tuple[AssetRuleSettings, ...] = Field(
        default=(),
        max_length=500,
        description=(
            "Client business context: which paths hold critical assets. Masked in every output "
            "and never sent to a model; the first matching rule wins."
        ),
        json_schema_extra=sensitive(),
    )
