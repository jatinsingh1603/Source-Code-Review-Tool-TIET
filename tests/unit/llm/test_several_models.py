"""What several models decide together: no order and no name counts (``llm.consensus_models``)."""

from itertools import permutations, product

import pytest

from codekavach.core.models.enums import Confidence
from codekavach.core.models.verdict import LLMVerdict
from codekavach.llm.budget import Estimate, Spent, together
from codekavach.llm.consensus import ModelAnswer, across_models


def said(decision: bool | None, confidence: str = "high", impact: str = "") -> ModelAnswer:
    verdict = LLMVerdict.model_validate(
        {
            "is_vulnerable": decision,
            "confidence": confidence,
            "reasoning": "r",
            "impact": impact,
            "needs_context": [{"kind": "caller", "symbol": "fn_1", "reason": "r"}]
            if decision is None
            else [],
        }
    )
    return ModelAnswer(verdict, decision)


@pytest.mark.parametrize("decisions", list(product((True, False, None), repeat=3)))
def test_the_outcome_follows_the_decisions_and_not_their_order(
    decisions: tuple[bool | None, ...],
) -> None:
    answers = [
        said(each, conf) for each, conf in zip(decisions, ("high", "medium", "low"), strict=True)
    ]
    outcomes = {
        (result.decision, result.confidence, order[result.shown].verdict.model_dump_json())
        for order in permutations(answers)
        for result in [across_models(order)]
    }
    assert len(outcomes) == 1
    ((decision, confidence, _shown),) = outcomes
    if True in decisions and False in decisions:
        assert (decision, confidence) == (None, Confidence.LOW)
    elif True in decisions:
        assert decision is True
    elif None in decisions:
        assert (decision, confidence) == (None, Confidence.LOW)
    else:
        assert decision is False


def test_the_lowest_confidence_of_the_deciding_side_holds() -> None:
    result = across_models([said(True, "high"), said(True, "medium"), said(None, "low")])
    assert (result.decision, result.confidence) == (True, Confidence.MEDIUM)


def test_a_contradiction_shows_the_case_for_the_flaw() -> None:
    answers = [said(False), said(True, "low"), said(True, "low", impact="Reads any account.")]
    assert across_models(answers).shown == 2


def test_nothing_is_decided_without_an_answer() -> None:
    with pytest.raises(ValueError, match="at least one"):
        across_models([])


def test_estimates_add_up_and_an_unknown_price_stays_unknown() -> None:
    one, two = Estimate(2, 100, 10, 0.5), Estimate(3, 50, 5, None)
    both = together([one, one])
    assert (both.requests, both.input_tokens, both.output_tokens, both.cost_usd) == (4, 200, 20, 1)
    assert together([one, two]).cost_usd is None


def test_what_was_spent_counts_a_model_without_prices_as_no_cost() -> None:
    used = [{"requests": 2, "input_tokens": 9, "output_tokens": 3, "cost_usd": 0.25}]
    unpriced = {"requests": 1, "input_tokens": 1, "output_tokens": 1, "cost_usd": None}
    assert Spent.of([*used, unpriced]) == Spent(3, 10, 4, 0.25)
