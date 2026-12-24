"""``apply_verdict``: every branch keeps the candidate (E23-02)."""

from dataclasses import fields

import pytest

from codekavach.core.models.enums import Confidence, ContextKind
from codekavach.core.models.verdict import ContextRequest, LLMVerdict
from codekavach.risk.ranking import VerdictApplication, apply_verdict
from tests.support.factories import make_candidate


def verdict(is_vulnerable: bool | None) -> LLMVerdict:
    needs = (
        ()
        if is_vulnerable is not None
        else (ContextRequest(kind=ContextKind.CALLER, symbol="fn_1", reason="who calls it"),)
    )
    return LLMVerdict(
        is_vulnerable=is_vulnerable,
        confidence=Confidence.HIGH,
        cwe=(89,),
        reasoning="param_2 is bound on line 6",
        needs_context=needs,
        cited_lines=(6,),
    )


def test_the_application_has_no_way_to_remove_a_candidate() -> None:
    names = {f.name for f in fields(VerdictApplication)}
    assert names == {"candidate_id", "disposition", "confidence", "justification"}


@pytest.mark.parametrize(
    ("given", "cited", "disposition", "confidence"),
    [
        (True, True, "llm_confirmed", Confidence.HIGH),
        (False, True, "llm_dismissed", Confidence.LOW),
        (None, True, "abstained", Confidence.MEDIUM),
        (False, False, "ignored", Confidence.MEDIUM),  # uncited dismissal of a sure candidate
    ],
)
def test_each_verdict_changes_standing_only(
    given: bool | None, cited: bool, disposition: str, confidence: Confidence
) -> None:
    candidate = make_candidate(engine_confidence=Confidence.HIGH)
    assert apply_verdict(candidate, None, cited=False).confidence is Confidence.MEDIUM
    applied = apply_verdict(candidate, verdict(given), cited=cited)
    assert applied.candidate_id == str(candidate.id)
    assert (applied.disposition, applied.confidence) == (disposition, confidence)
    assert applied.justification == "param_2 is bound on line 6"


def test_an_uncited_dismissal_of_a_less_sure_candidate_still_dismisses() -> None:
    applied = apply_verdict(
        make_candidate(engine_confidence=Confidence.MEDIUM), verdict(False), cited=False
    )
    assert applied.disposition == "llm_dismissed"
    off = apply_verdict(
        make_candidate(engine_confidence=Confidence.HIGH),
        verdict(False),
        cited=False,
        requires_citation=False,
    )
    assert off.disposition == "llm_dismissed"


def test_no_verdict_leaves_the_deterministic_evidence() -> None:
    applied = apply_verdict(make_candidate(engine_confidence=None), None, cited=False)
    assert (applied.disposition, applied.confidence) == ("kept", Confidence.MEDIUM)


def test_the_weight_and_the_agreement_of_the_model_reach_the_confidence() -> None:
    candidate = make_candidate(engine_confidence=Confidence.HIGH)
    said = verdict(True)
    weights = {w: apply_verdict(candidate, said, cited=True, llm_weight=w) for w in (0.0, 0.5)}
    assert weights[0.0].confidence is Confidence.MEDIUM
    assert weights[0.5].confidence is Confidence.HIGH
    split = apply_verdict(candidate, said, cited=True, agreement=0.6)
    assert split.confidence is Confidence.MEDIUM
