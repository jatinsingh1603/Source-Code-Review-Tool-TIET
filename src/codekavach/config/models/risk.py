"""The ``[risk]`` section: how findings are rated, and the client's asset profile (E29-01).

Owning epic: E29 (section conventions: E03); consumed by ``codekavach.risk``. Every key has an
default that is the documented rating method. ``risk.assets`` is
client business context: it is masked in every output of the settings and never sent to a model.
"""

from itertools import pairwise
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, field_validator

from codekavach.config.models.base import SectionModel, bounds, in_range, restricted, sensitive

SeverityName = Literal["critical", "high", "medium", "low", "info"]
CriticalityName = Literal["low", "medium", "high", "critical"]
_SEVERITIES: tuple[SeverityName, ...] = ("critical", "high", "medium", "low", "info")
_WEIGHTS = {"critical": 40.0, "high": 15.0, "medium": 5.0, "low": 1.0, "info": 0.0}


class RiskCvssSettings(SectionModel):
    """CVSS vectors."""

    emit_v31: bool = Field(
        default=True, description="Also write the CVSS v3.1 vector and score on each finding."
    )


class SeverityBandSettings(SectionModel):
    """Scores from ``min_score`` up to the next band map to ``severity``."""

    severity: SeverityName = Field(description="The severity of the band.")
    min_score: float = Field(ge=0.0, le=10.0, description="Lowest CVSS score of the band.")


class RiskSeveritySettings(SectionModel):
    """How a rating becomes a severity."""

    source: Literal["cvss4", "owasp", "strictest"] = Field(
        default="cvss4",
        description=(
            "Which rating sets the severity: the CVSS v4.0 score, the OWASP risk rating or the "
            "higher of the two."
        ),
        json_schema_extra=restricted(),
    )
    bands: tuple[SeverityBandSettings, ...] = Field(
        default=(),
        description=(
            "Score bands, one for each of the five severities, the lowest starting at 0; empty "
            "means the CVSS v4.0 qualitative bands."
        ),
        json_schema_extra=restricted(),
    )
    downgrade_test_code: bool = Field(
        default=True,
        description="Lower findings in test code by one severity step.",
        json_schema_extra=restricted(),
    )

    @field_validator("bands")
    @classmethod
    def _check_bands(
        cls, value: tuple[SeverityBandSettings, ...]
    ) -> tuple[SeverityBandSettings, ...]:
        if not value:
            return value
        scores = {band.severity: band.min_score for band in value}
        if len(value) != len(_SEVERITIES) or len(scores) != len(_SEVERITIES):
            raise ValueError("risk.severity.bands must name each of the five severities once")
        rising = [scores[name] for name in reversed(_SEVERITIES)]
        if rising[0] != 0.0 or any(low >= high for low, high in pairwise(rising)):
            raise ValueError("risk.severity.bands must start at 0 and rise with severity")
        return value


class RiskExploitSettings(SectionModel):
    """Exploit signals for dependency findings, read from a local snapshot only."""

    snapshot_dir: Path | None = Field(
        default=None,
        description="Directory of dated KEV, EPSS and LEV files with a PROVENANCE.yaml.",
        json_schema_extra=restricted(),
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
        description=(
            "Points per finding by severity in the posture score of the report; a severity that "
            "is not named keeps its default of 40, 15, 5, 1 or 0. No weight may be higher than "
            "that of the severity above it."
        ),
        json_schema_extra=restricted(),
    )

    @field_validator("weights")
    @classmethod
    def _check_weights(cls, value: dict[str, float]) -> dict[str, float]:
        unknown = sorted(set(value) - _WEIGHTS.keys())
        if unknown:
            raise ValueError("risk.posture.weights keys must be severities")
        if any(not 0.0 <= weight <= 100.0 for weight in value.values()):
            raise ValueError("risk.posture.weights values must be between 0 and 100")
        merged = [value.get(name, _WEIGHTS[name]) for name in _SEVERITIES]
        if any(later > earlier for earlier, later in pairwise(merged)):
            raise ValueError("risk.posture.weights must not rise as severity falls")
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
        default=(),
        max_length=16,
        description=(
            "Kinds of protected data the paths handle, for example pii or payments; naming one "
            "raises the non-compliance and privacy factors of the OWASP business impact."
        ),
    )


class RiskTaxonomySettings(SectionModel):
    """The editions of the yearly lists that findings are mapped to."""

    owasp_edition: Literal["2021", "2025"] = Field(
        default="2025",
        description=(
            "Edition of the OWASP Top 10 whose categories findings carry. The 2021 edition is for "
            "clients whose policy or earlier reports refer to it."
        ),
    )
    cwe_top25_edition: Literal["2024", "2025", "2026"] = Field(
        default="2026", description="Edition of the CWE Top 25 whose ranks findings carry."
    )


class RiskSettings(SectionModel):
    """How findings are rated."""

    cvss: RiskCvssSettings = Field(default_factory=RiskCvssSettings, description="CVSS vectors.")
    severity: RiskSeveritySettings = Field(
        default_factory=RiskSeveritySettings, description="How a rating becomes a severity."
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
    taxonomy: RiskTaxonomySettings = Field(
        default_factory=RiskTaxonomySettings,
        description="Editions of the OWASP Top 10 and the CWE Top 25.",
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
