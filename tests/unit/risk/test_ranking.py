"""``apply_verdict``: every branch keeps the candidate (E23-02)."""

from dataclasses import fields

import pytest

from codekavach.core.models.enums import Confidence, ContextKind
from codekavach.core.models.verdict import ContextRequest, LLMVerdict
from codekavach.risk.ranking import DISMISSED_RANK_OFFSET, VerdictApplication, apply_verdict
from tests.support.factories import make_candidate


def verdict(is_vulnerable: bool | None) -> LLMVerdict:
    needs = (
        ()
        if is_vulnerable is not None
        else (ContextRequest(kind=ContextKind.CALLER, symbol="fn_1", reason="who calls it"),)
    )
    return LLMVerdict(
        is_vulnerable=is_vulnerable,
        confidence=Confidence.MEDIUM,
        cwe=(89,),
        reasoning="param_2 is bound on line 6",
        needs_context=needs,
        cited_lines=(6,),
    )


def test_the_application_has_no_way_to_remove_a_candidate() -> None:
    names = {f.name for f in fields(VerdictApplication)}
    assert names == {"candidate_id", "disposition", "confidence", "rank_offset", "justification"}


@pytest.mark.parametrize(
    ("given", "cited", "disposition", "confidence", "offset"),
    [
        (True, True, "llm_confirmed", Confidence.HIGH, 0),
        (False, True, "llm_dismissed", Confidence.LOW, DISMISSED_RANK_OFFSET),
        (None, True, "abstained", Confidence.HIGH, 0),
        (False, False, "ignored", Confidence.HIGH, 0),  # uncited dismissal of a sure candidate
    ],
)
def test_each_verdict_changes_standing_only(
    given: bool | None, cited: bool, disposition: str, confidence: Confidence, offset: int
) -> None:
    candidate = make_candidate(engine_confidence=Confidence.HIGH)
    applied = apply_verdict(candidate, verdict(given), cited=cited)
    assert applied.candidate_id == str(candidate.id)
    assert (applied.disposition, applied.confidence, applied.rank_offset) == (
        disposition,
        confidence,
        offset,
    )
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


def test_no_verdict_keeps_the_engine_confidence() -> None:
    applied = apply_verdict(make_candidate(engine_confidence=None), None, cited=False)
    assert (applied.disposition, applied.confidence) == ("kept", Confidence.MEDIUM)
