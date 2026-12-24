"""One overall risk posture score and grade for a scan, for the executive summary.

Owning epic: E29. ``compute_posture`` is a pure function of the scan summary and the findings:
no clock, no randomness, no network. It weighs the findings that are still a risk (a fixed, false
positive or suppressed finding is not; an accepted risk still is) by severity, scales the sum by
the size of the scan so a large repository is not punished for its size, and subtracts it from
100. The result summarises what this scan found, with its method stated; it is not a measure of
the organisation's security, and the report says so.
"""

from collections import Counter
from collections.abc import Mapping, Sequence
from itertools import pairwise
from typing import ClassVar, Final, Literal

from pydantic import Field, model_validator

from codekavach.config.models.risk import RiskPostureSettings
from codekavach.core.log import get_logger
from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.enums import FindingStatus, Severity
from codekavach.core.models.finding import Finding
from codekavach.core.models.summary import ScanSummary

_log = get_logger(__name__)

METHOD_VERSION: Final = "ckposture1"
NOT_A_RISK: Final = frozenset(
    {FindingStatus.FIXED, FindingStatus.FALSE_POSITIVE, FindingStatus.SUPPRESSED}
)
GRADE_FLOORS: Final[tuple[tuple[Literal["A", "B", "C", "D"], float], ...]] = (
    ("A", 90.0),
    ("B", 75.0),
    ("C", 60.0),
    ("D", 40.0),
)
MAX_DRIVERS: Final = 5
_ORDER: Final = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)


class PostureWeights(KavachModel):
    """Points each still-standing finding costs, by severity, before size scaling."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    critical: float = Field(default=40.0, ge=0.0, le=100.0, allow_inf_nan=False)
    high: float = Field(default=15.0, ge=0.0, le=100.0, allow_inf_nan=False)
    medium: float = Field(default=5.0, ge=0.0, le=100.0, allow_inf_nan=False)
    low: float = Field(default=1.0, ge=0.0, le=100.0, allow_inf_nan=False)
    info: float = Field(default=0.0, ge=0.0, le=100.0, allow_inf_nan=False)

    @model_validator(mode="after")
    def _ordered(self) -> "PostureWeights":
        values = [self.weight(severity) for severity in _ORDER]
        if any(later > earlier for earlier, later in pairwise(values)):
            raise ValueError("posture weights must not rise as severity falls")
        return self

    def weight(self, severity: Severity) -> float:
        """The weight of one finding of ``severity``."""
        value: float = getattr(self, severity.value)
        return value


DEFAULT_WEIGHTS: Final = PostureWeights()


def weights_from_settings(settings: RiskPostureSettings) -> PostureWeights:
    """The weights of ``risk.posture.weights``; a severity it does not name keeps its default."""
    return PostureWeights.model_validate(settings.weights)


class RiskPosture(KavachModel):
    """The posture score (0 to 100, higher is better), its grade and what moved it."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    score: float = Field(ge=0.0, le=100.0, allow_inf_nan=False)
    grade: Literal["A", "B", "C", "D", "E"]
    drivers: tuple[str, ...] = Field(default=(), max_length=MAX_DRIVERS)
    method_version: str = METHOD_VERSION

    @model_validator(mode="after")
    def _consistent(self) -> "RiskPosture":
        if self.score != round(self.score, 1):
            raise ValueError("score must be rounded to one decimal place")
        if self.grade != grade_for(self.score):
            raise ValueError("grade does not match the score")
        return self


def grade_for(score: float) -> Literal["A", "B", "C", "D", "E"]:
    """The letter grade of a posture score."""
    for grade, floor in GRADE_FLOORS:
        if score >= floor:
            return grade
    return "E"


def size_scale(files_scanned: int) -> float:
    """The divisor that keeps a large scan from being punished for its size."""
    return max(1.0, files_scanned / 100)


def compute_posture(
    summary: ScanSummary,
    findings: Sequence[Finding],
    *,
    weights: PostureWeights = DEFAULT_WEIGHTS,
) -> RiskPosture:
    """Score ``findings`` (those still a risk) against the size of the scan in ``summary``."""
    counts: Mapping[Severity, int] = Counter(
        finding.severity for finding in findings if finding.status not in NOT_A_RISK
    )
    scale = size_scale(summary.files_scanned)
    penalty = sum(weights.weight(severity) * counts.get(severity, 0) for severity in _ORDER)
    score = round(100.0 - min(100.0, penalty / scale), 1)
    drivers = tuple(
        f"{counts[severity]} {severity.value} finding{'s' if counts[severity] != 1 else ''}"
        for severity in _ORDER
        if counts.get(severity, 0) and weights.weight(severity) > 0
    )[:MAX_DRIVERS]
    _log.debug("posture_computed", score=score, files=summary.files_scanned)
    return RiskPosture(score=score, grade=grade_for(score), drivers=drivers)
