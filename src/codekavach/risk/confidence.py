"""How sure CodeKavach is that a finding is real, kept apart from how bad it would be.

Owning epic: E29. Severity says how bad a weakness is if it is real; confidence says how sure the
scan is that it is real. ``compute_confidence`` combines deterministic evidence (the precision
class of the rule, how many analysers agree, whether a taint path reaches the sink and whether a
sanitiser sits on it) with how consistent the model was (its verdict, its own confidence and, when
several samples ran, their agreement). The weights are fixed here and documented in
``docs/risk-rating.md``; the function is pure.
"""

from collections.abc import Sequence
from typing import Final

from codekavach.core.log import get_logger
from codekavach.core.models.candidate import Candidate
from codekavach.core.models.enums import Confidence
from codekavach.core.models.verdict import LLMVerdict
from codekavach.risk.rating import RatingResult

_log = get_logger(__name__)

METHOD_VERSION: Final = "ckconf1"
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
EVIDENCE_SHARE: Final = 0.6  # the model's share is the rest when there is a verdict
CONTRADICTION_CAP: Final = 0.45  # a confident "not vulnerable" keeps the finding below medium


def engines_agreeing(candidate: Candidate) -> int:
    """Distinct analysers reporting the weakness: this one plus those folded into it."""
    engines = {candidate.engine}
    for key, value in candidate.properties:
        if key == ALSO_REPORTED_BY:
            engines.update(item.split(":", 1)[0] for item in value.split(",") if item)
    return len(engines)


def evidence_score(candidate: Candidate, rating: RatingResult | None = None) -> float:
    """The deterministic part of the confidence, between 0 and 1."""
    precision = PRECISION[candidate.engine_confidence]
    agreement = AGREEMENT[min(engines_agreeing(candidate), len(AGREEMENT) - 1)]
    path = candidate.taint_path
    if path is None:
        taint = NO_TAINT_PATH
    elif path.is_sanitised and not (rating is not None and rating.context.sanitiser_inadequate):
        taint = TAINT_SANITISED
    else:
        taint = TAINT_REACHES_SINK
    return (
        EVIDENCE_WEIGHTS["precision"] * precision
        + EVIDENCE_WEIGHTS["agreement"] * agreement
        + EVIDENCE_WEIGHTS["taint"] * taint
    )


def model_score(verdict: LLMVerdict, samples: Sequence[LLMVerdict] = ()) -> float | None:
    """The model's part, between 0 and 1, or ``None`` when the model abstained."""
    if verdict.is_vulnerable is None:
        return None
    level = MODEL_LEVEL[verdict.confidence]
    voted = [sample.is_vulnerable for sample in samples if sample.is_vulnerable is not None]
    if voted:
        level *= sum(vote is verdict.is_vulnerable for vote in voted) / len(voted)
    return level if verdict.is_vulnerable else 1.0 - level


def compute_confidence(
    candidate: Candidate,
    verdict: LLMVerdict | None,
    *,
    rating: RatingResult | None = None,
    samples: Sequence[LLMVerdict] = (),
) -> Confidence:
    """The confidence band of one finding; see the module docstring."""
    evidence = evidence_score(candidate, rating)
    model = None if verdict is None else model_score(verdict, samples)
    if model is None:
        score = evidence
    else:
        score = EVIDENCE_SHARE * evidence + (1.0 - EVIDENCE_SHARE) * model
        if verdict is not None and verdict.is_vulnerable is False:
            score = min(score, CONTRADICTION_CAP)
    return Confidence.from_score(round(min(1.0, max(0.0, score)), 6))
