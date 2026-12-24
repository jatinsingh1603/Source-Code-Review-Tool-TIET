"""A model answer is anchored to the material it was shown (E24-01)."""

import pytest

from codekavach.core.models.enums import ContextKind
from codekavach.core.models.verdict import ClaimedSanitiser, ContextRequest, SecureExample
from codekavach.llm.defence.canary import make_canary
from codekavach.llm.defence.output import (
    UNKNOWN_NAME,
    OutputRejected,
    drop_unknown_mentions,
    material_tokens,
    validate_verdict,
)
from tests.unit.llm.test_review_intelligence import (
    ScriptedSession,
    reviewer,
    verdict,
    vulnerable_payload,
)

MATERIAL = "def fn_1(param_1):\n    return db.execute('SELECT ' + param_1, <SECRET:token:1>)\n"
KNOWN = material_tokens(MATERIAL)


def test_the_material_tokens_are_the_stand_ins_and_placeholders_it_contains() -> None:
    assert {"fn_1", "param_1", "<SECRET:token:1>"} == KNOWN
    assert material_tokens("FN-1 and Param 1 and fn_a") == {"fn_1", "param_1"}


def test_a_stand_in_the_model_invented_is_replaced_and_counted() -> None:
    text, dropped = drop_unknown_mentions("fn_1 passes param_1 to fn_7 and `var_12_self`", KNOWN)
    assert text == f"fn_1 passes param_1 to {UNKNOWN_NAME} and `{UNKNOWN_NAME}`"
    assert dropped == 2


def test_an_invented_placeholder_is_replaced_but_a_shown_one_is_kept() -> None:
    text, dropped = drop_unknown_mentions("<SECRET:token:1> and <PII:email:3>", KNOWN)
    assert text == f"<SECRET:token:1> and {UNKNOWN_NAME}"
    assert dropped == 1


def test_lettered_example_stand_ins_and_ordinary_words_are_left_alone() -> None:
    text = "unlike fn_a in the example, the module and file handles are fine"
    assert drop_unknown_mentions(text, KNOWN) == (text, 0)


def test_validate_verdict_drops_unknown_mentions_and_reports_them() -> None:
    answer = verdict(reasoning="fn_1 reaches the sink", impact="fn_9 leaks param_4")
    cleaned, report = validate_verdict(answer, known_tokens=KNOWN, line_count=2)
    assert cleaned.reasoning == "fn_1 reaches the sink"
    assert cleaned.impact == f"{UNKNOWN_NAME} leaks {UNKNOWN_NAME}"
    assert report.mentions_dropped == 2
    assert not report.clean


def test_a_citation_beyond_the_material_rejects_the_answer() -> None:
    validate_verdict(verdict(cited_lines=(1, 2)), known_tokens=KNOWN, line_count=2)
    with pytest.raises(OutputRejected, match="cited_line_out_of_range"):
        validate_verdict(verdict(cited_lines=(2, 3)), known_tokens=KNOWN, line_count=2)


def test_the_corrected_code_is_checked_like_the_rest_of_the_answer() -> None:
    def cleaned(code: str) -> SecureExample | None:
        answer = verdict().model_copy(update={"secure_example": SecureExample(code=code)})
        return validate_verdict(answer, known_tokens=KNOWN, line_count=2)[0].secure_example

    good = cleaned("fn_1(param_1)")
    assert good is not None and good.code == "fn_1(param_1)"
    assert cleaned("fn_1(param_1)\nfn_9(param_1)") is None  # names something it was never shown
    canary = make_canary()
    for update in (
        {"secure_example": SecureExample(code=f"x = '{canary}'")},
        {"claimed_sanitiser": ClaimedSanitiser(name=canary, line=1)},
    ):
        with pytest.raises(OutputRejected):
            validate_verdict(verdict().model_copy(update=update), canaries=(canary,))


def test_without_material_the_checks_are_not_applied() -> None:
    cleaned, report = validate_verdict(verdict(reasoning="fn_9", cited_lines=(400,)))
    assert cleaned.reasoning == "fn_9" and report.mentions_dropped == 0


def test_a_context_request_for_a_stand_in_never_shown_is_dropped() -> None:
    answer = verdict(None).model_copy(
        update={
            "needs_context": (
                ContextRequest(kind=ContextKind.CALLEE_BODY, symbol="fn_1", reason="a"),
                ContextRequest(kind=ContextKind.CALLEE_BODY, symbol="fn_8", reason="b"),
            )
        }
    )
    cleaned, report = validate_verdict(answer, known_tokens=KNOWN, line_count=2)
    assert [item.symbol for item in cleaned.needs_context] == ["fn_1"]
    assert report.contexts_dropped == 1
    only_invented = answer.model_copy(update={"needs_context": answer.needs_context[1:]})
    with pytest.raises(OutputRejected, match="context_request_invalid"):
        validate_verdict(only_invented, known_tokens=KNOWN, line_count=2)


def test_the_reviewer_rejects_an_out_of_range_citation_and_keeps_nothing() -> None:
    def cite_far(task: str, content: dict[str, object]) -> dict[str, object]:
        return {**content, "cited_lines": [99]} if task == "triage" else content

    session = ScriptedSession(cite_far)
    rv = reviewer(session, tasks=set())
    outcome = rv.review(vulnerable_payload())
    assert outcome.verdict is None and outcome.failure == "invalid"
    assert rv.counts.rejected == 1
    assert session.accepted == []


def test_the_reviewer_drops_an_invented_stand_in_from_the_kept_verdict() -> None:
    def invent(task: str, content: dict[str, object]) -> dict[str, object]:
        if task != "triage":
            return content
        return {**content, "reasoning": "fn_1 passes param_1 to fn_42", "cited_lines": [2]}

    session = ScriptedSession(invent)
    rv = reviewer(session, tasks=set())
    outcome = rv.review(vulnerable_payload())
    assert outcome.verdict is not None
    assert outcome.verdict.reasoning == f"fn_1 passes param_1 to {UNKNOWN_NAME}"
    assert rv.counts.mentions_dropped == 1
