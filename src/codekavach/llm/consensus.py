"""LLM consensus, the second look and confidence calibration (E23-03, issue 247).

Owning epic: E23. Normative layout: docs/ARCHITECTURE.md section 3.

``vote`` combines several verdicts about one payload into one. The rules are chosen so that a
model can never talk a finding out of existence:

* a majority of *decided* verdicts (true or false) wins; an abstention (``is_vulnerable`` null)
  counts for neither side;
* a tie decides nothing: the finding is undecided and asks for a person. With
  ``llm.consensus_tie = keep_candidate`` it stays "vulnerable" at low confidence instead;
* the combined confidence is the lowest one on the winning side, the cited lines are the union of
  that side's lines, and a CWE is kept only when every answer of that side named it. When they
  name none in common, the engine's CWE stands;
* the representative answer, whose words are shown, is the most confident one of the winning side.
  When it does not name the sanitiser a dismissal rests on, one that another answer of that side
  names is kept, so that the evidence check still tests it.

``needs_second_look`` says which outcomes are worth one more request: a dismissal of a finding of
medium or higher severity, a dismissal that contradicts a taint path without a sanitiser, and any
verdict given with low confidence. ``settle`` folds the answer in. A dismissal stands only when the
second look repeats it and cites the line that makes the data safe.

``across_models`` combines what several models decided (``llm.consensus_models``).

``calibrate`` lowers a stated confidence one band when the reviewed code tried to steer the model.
Agreement between the answers is weighed once, when the finding is rated
(``codekavach.risk.confidence``), and not here as well.
"""

from collections.abc import Sequence
from dataclasses import dataclass, replace
from typing import Final

from codekavach.core.models.enums import Confidence, Severity
from codekavach.core.models.verdict import (
    MAX_CITED_LINES,
    MAX_CWES,
    LLMVerdict,
    ReviewHint,
    SecondLook,
)

_ORDER: Final = (Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH)


@dataclass(frozen=True, slots=True)
class ConsensusResult:
    """The combined verdict and how the samples voted.

    ``decision`` is what the samples decided together; when it is null, ``verdict`` is only the
    answer whose words are shown.
    """

    verdict: LLMVerdict
    decision: bool | None
    votes_vulnerable: int
    votes_safe: int
    abstained: int
    tie: bool
    winner: int = 0  # the position of the representative sample, whose request is cited
    second_look: SecondLook | None = None

    @property
    def samples(self) -> int:
        """How many answers there were."""
        return self.votes_vulnerable + self.votes_safe + self.abstained

    @property
    def agreement(self) -> float:
        """The share of the decided answers on the larger side; 0 when none decided."""
        decided = self.votes_vulnerable + self.votes_safe
        return max(self.votes_vulnerable, self.votes_safe) / decided if decided else 0.0


def _rank(verdict: LLMVerdict) -> int:
    return _ORDER.index(verdict.confidence)


def _representative(side: Sequence[LLMVerdict]) -> LLMVerdict:
    """The most confident answer; answers that differ in nothing else are ordered by content."""
    return max(side, key=lambda item: (_rank(item), item.model_dump_json()))


def _merged(side: Sequence[LLMVerdict], engine_cwe: Sequence[int]) -> LLMVerdict:
    """The representative of ``side`` with the lines, CWEs and confidence of the whole side."""
    best = _representative(side)
    if len(side) == 1:
        return best
    named = [item for item in side if item.claimed_sanitiser is not None]
    common = tuple(number for number in best.cwe if all(number in item.cwe for item in side))
    rest = sorted({line for item in side for line in item.cited_lines} - set(best.cited_lines))
    lines = (*best.cited_lines, *rest)[:MAX_CITED_LINES]
    return best.model_copy(
        update={
            "cwe": common or tuple(engine_cwe)[:MAX_CWES],
            "cited_lines": tuple(sorted(lines)),
            "confidence": min((item.confidence for item in side), key=_ORDER.index),
            # one answer that says what a dismissal rests on is enough to have it tested
            "claimed_sanitiser": best.claimed_sanitiser
            or (_representative(named).claimed_sanitiser if named else None),
        }
    )


def vote(
    verdicts: Sequence[LLMVerdict],
    *,
    engine_cwe: Sequence[int] = (),
    keep_tie: bool = False,
) -> ConsensusResult:
    """Combine ``verdicts`` (at least one) into one; their order changes nothing but ``winner``.

    ``engine_cwe`` is what the deterministic engine reported; ``keep_tie`` keeps a tied candidate
    as vulnerable at low confidence instead of leaving it undecided.

    Raises:
        ValueError: ``verdicts`` is empty.
    """
    if not verdicts:
        raise ValueError("vote needs at least one verdict")
    yes = [v for v in verdicts if v.is_vulnerable is True]
    no = [v for v in verdicts if v.is_vulnerable is False]
    undecided = [v for v in verdicts if v.is_vulnerable is None]
    tie = bool(yes) and len(yes) == len(no)
    side = undecided if not yes and not no else yes if len(yes) >= len(no) else no
    best = _representative(side)
    merged = best if side is undecided else _merged(side, engine_cwe)
    if tie:
        merged = merged.model_copy(update={"confidence": Confidence.LOW})
    return ConsensusResult(
        verdict=merged,
        decision=None if tie and not keep_tie else merged.is_vulnerable,
        votes_vulnerable=len(yes),
        votes_safe=len(no),
        abstained=len(undecided),
        tie=tie,
        winner=next(position for position, item in enumerate(verdicts) if item is best),
    )


@dataclass(frozen=True, slots=True)
class ModelAnswer:
    """What one model decided about a candidate, and the answer whose words stand for it."""

    verdict: LLMVerdict
    decision: bool | None


@dataclass(frozen=True, slots=True)
class ModelsResult:
    """What several models decided together; ``shown`` is the position of the answer to show."""

    decision: bool | None
    confidence: Confidence
    shown: int


def across_models(answers: Sequence[ModelAnswer]) -> ModelsResult:
    """Combine what each of several models decided (at least one answered).

    No model outranks another, and neither the order nor a name changes the result:

    * models that contradict each other decide nothing, whatever ``llm.consensus_tie`` says about
      the samples of one model. The case for the flaw is shown first, beside the other answer;
    * a confirmation needs one model, when none dismisses;
    * a dismissal needs every model that answered: one that is undecided keeps the finding open.

    The confidence is the lowest on the deciding side.

    Raises:
        ValueError: ``answers`` is empty.
    """
    if not answers:
        raise ValueError("across_models needs at least one answer")

    def shown(side: Sequence[ModelAnswer]) -> int:
        # the answer that also holds the impact and the fix, then the most confident one
        best = max(
            side,
            key=lambda each: (
                bool(each.verdict.impact.strip() or each.verdict.remediation.strip()),
                _rank(each.verdict),
                each.verdict.model_dump_json(),
            ),
        )
        return next(position for position, each in enumerate(answers) if each is best)

    yes = [each for each in answers if each.decision is True]
    no = [each for each in answers if each.decision is False]
    if yes and no:
        return ModelsResult(None, Confidence.LOW, shown(yes))
    if yes or len(no) == len(answers):
        side = yes or no
        lowest = min((each.verdict.confidence for each in side), key=_ORDER.index)
        return ModelsResult(bool(yes), lowest, shown(side))
    return ModelsResult(
        None, Confidence.LOW, shown([each for each in answers if each.decision is None])
    )


def needs_second_look(result: ConsensusResult, hint: ReviewHint | None) -> bool:
    """Whether the outcome is one a second, adversarial request should check.

    A severity the engine did not give counts as medium: an unrated finding is not dismissed on
    less evidence than a rated one.
    """
    if result.decision is None:
        return False  # it already asks for a person
    if result.verdict.confidence is Confidence.LOW:
        return True
    if result.decision:
        return False
    severity = hint.engine_severity if hint is not None else None
    contradicts = hint is not None and hint.complete_path
    return contradicts or severity is None or severity.rank >= Severity.MEDIUM.rank


def settle(
    first: ConsensusResult,
    verdicts: Sequence[LLMVerdict],
    *,
    engine_cwe: Sequence[int] = (),
    keep_tie: bool = False,
) -> ConsensusResult:
    """The outcome once the second look, the last of ``verdicts``, has answered ``first``.

    A challenged dismissal stands only when the second look also dismisses and cites a line;
    otherwise the candidate is undecided, whatever the majority. A challenged low-confidence
    confirmation is one more vote.
    """
    answer = verdicts[-1]
    result = vote(verdicts, engine_cwe=engine_cwe, keep_tie=keep_tie)
    look: SecondLook = "agreed" if answer.is_vulnerable is first.decision else "disagreed"
    if answer.is_vulnerable is None:
        look = "undecided"
    if first.decision or (look == "agreed" and answer.cited_lines):
        return replace(result, second_look=look)
    if look == "agreed":
        look = "unsupported"
    # what an auditor needs to read is the case for the flaw, when the model made one
    against = [v for v in verdicts if v.is_vulnerable is True]
    shown = _representative(against) if against else result.verdict
    position = next((i for i, item in enumerate(verdicts) if item is shown), result.winner)
    shown = shown.model_copy(update={"confidence": Confidence.LOW})
    return replace(result, verdict=shown, decision=None, winner=position, second_look=look)


def calibrate(stated: Confidence, *, injection_suspected: bool = False) -> Confidence:
    """``stated``, one band lower when the reviewed code tried to steer the model."""
    if not injection_suspected:
        return stated
    return _ORDER[max(0, _ORDER.index(stated) - 1)]


__all__ = [
    "ConsensusResult",
    "ModelAnswer",
    "ModelsResult",
    "across_models",
    "calibrate",
    "needs_second_look",
    "settle",
    "vote",
]
