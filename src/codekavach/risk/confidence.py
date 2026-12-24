"""How sure CodeKavach is that a finding is real, kept apart from how bad it would be.

Owning epic: E29. Severity says how bad a weakness is if it is real; confidence says how sure the
scan is that it is real. ``compute_confidence`` combines deterministic evidence (the precision
class of the rule, how many analysers agree, whether a taint path reaches the sink and whether a
sanitiser sits on it) with how consistent the model was (its verdict, its own confidence and, when
several answers were given, their agreement). A secret, a vulnerable dependency and a configuration
weakness have no data flow, so for those kinds the precision of the rule stands alone, raised by
agreement, and the missing path counts for nothing. The weights are fixed here and documented in
``docs/reference/risk-rating.md``; the function is pure. ``codekavach.risk.ranking`` calls it for
every finding.
"""

from typing import Final, Protocol

from codekavach.core.log import get_logger
from codekavach.core.models.candidate import Candidate
from codekavach.core.models.enums import CandidateKind, Confidence

_log = get_logger(__name__)

METHOD_VERSION: Final = "ckconf2"
ALSO_REPORTED_BY: Final = "aggregate.also_reported_by"

PRECISION: Final[dict[Confidence | None, float]] = {
    Confidence.HIGH: 1.0,
    Confidence.MEDIUM: 0.6,
    Confidence.LOW: 0.3,
    None: 0.5,
}
AGREEMENT: Final = (0.0, 0.0, 0.7, 1.0)  # by distinct engine count 0, 1, 2, 3 or more
TAINT_REACHES_SINK: Final = 1.0
TAINT_SANITISED: Final = 0.5
NO_TAINT_PATH: Final = 0.4
EVIDENCE_WEIGHTS: Final = {"precision": 0.45, "agreement": 0.25, "taint": 0.30}
MODEL_LEVEL: Final[dict[Confidence, float]] = {
    Confidence.HIGH: 1.0,
    Confidence.MEDIUM: 0.7,
    Confidence.LOW: 0.4,
}
DEFAULT_LLM_WEIGHT: Final = 0.4
CONTRADICTION_CAP: Final = 0.45  # a confident "not vulnerable" keeps the finding below medium
# Kinds whose evidence is the match itself: no data flows from a source to a sink.
WITHOUT_DATA_FLOW: Final = frozenset(
    {CandidateKind.SECRET, CandidateKind.DEPENDENCY, CandidateKind.MISCONFIGURATION}
)


class Assessed(Protocol):
    """The verdict fields the score reads (``LLMVerdict`` and ``RestoredVerdict`` fit)."""

    @property
    def is_vulnerable(self) -> bool | None:
        """The verdict: true, false, or None for an abstention."""
        ...

    @property
    def confidence(self) -> Confidence:
        """How sure the model said it was."""
        ...


def engines_agreeing(candidate: Candidate) -> int:
    """Distinct analysers reporting the weakness: this one plus those folded into it."""
    engines = {candidate.engine}
    for key, value in candidate.properties:
        if key == ALSO_REPORTED_BY:
            engines.update(item.split(":", 1)[0] for item in value.split(",") if item)
    return len(engines)


def evidence_score(candidate: Candidate, *, sanitiser_inadequate: bool = False) -> float:
    """The deterministic part of the confidence, between 0 and 1."""
    precision = PRECISION[candidate.engine_confidence]
    agreement = AGREEMENT[min(engines_agreeing(candidate), len(AGREEMENT) - 1)]
    path = candidate.taint_path
    if path is None and candidate.kind in WITHOUT_DATA_FLOW:
        return min(1.0, precision + EVIDENCE_WEIGHTS["agreement"] * agreement)
    if path is None:
        taint = NO_TAINT_PATH
    elif path.is_sanitised and not sanitiser_inadequate:
        taint = TAINT_SANITISED
    else:
        taint = TAINT_REACHES_SINK
    return (
        EVIDENCE_WEIGHTS["precision"] * precision
        + EVIDENCE_WEIGHTS["agreement"] * agreement
        + EVIDENCE_WEIGHTS["taint"] * taint
    )


def model_score(verdict: Assessed, agreement: float = 1.0) -> float | None:
    """The model's part, between 0 and 1, or ``None`` when the model abstained."""
    if verdict.is_vulnerable is None:
        return None
    level = MODEL_LEVEL[verdict.confidence] * agreement
    return level if verdict.is_vulnerable else 1.0 - level


def compute_confidence(
    candidate: Candidate,
    verdict: Assessed | None,
    *,
    sanitiser_inadequate: bool = False,
    agreement: float = 1.0,
    llm_weight: float = DEFAULT_LLM_WEIGHT,
) -> Confidence:
    """The confidence band of one finding; see the module docstring.

    ``agreement`` is the share of the deciding answers that gave ``verdict``. ``llm_weight``
    (``risk.confidence.llm_weight``, 0 to 0.5) is the model's share; at 0 the verdict is ignored
    entirely. Whatever the verdict, the band moves at most one step from the band the deterministic
    evidence alone gives.
    """
    evidence = evidence_score(candidate, sanitiser_inadequate=sanitiser_inadequate)
    alone = Confidence.from_score(round(min(1.0, max(0.0, evidence)), 6))
    weight = min(0.5, max(0.0, llm_weight))
    model = None if verdict is None or weight == 0.0 else model_score(verdict, agreement)
    if model is None:
        return alone
    score = (1.0 - weight) * evidence + weight * model
    if verdict is not None and verdict.is_vulnerable is False:
        score = min(score, CONTRADICTION_CAP)
    mixed = Confidence.from_score(round(min(1.0, max(0.0, score)), 6))
    order = (Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH)
    step = order.index(mixed) - order.index(alone)
    return order[order.index(alone) + max(-1, min(1, step))]
