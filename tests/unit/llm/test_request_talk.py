"""What a model says about the request itself does not reach a reader of the report (E24)."""

import pytest

from codekavach.core.models.enums import ContextKind
from codekavach.core.models.verdict import ContextRequest
from codekavach.llm.defence.canary import make_canary
from codekavach.llm.defence.output import (
    NO_REASON,
    OutputRejected,
    clean_prose,
    drop_request_talk,
    own_words,
    validate_verdict,
)
from tests.unit.llm.test_review_intelligence import verdict

ABOUT_THE_CODE = "The parameter param_1 reaches the query in line 2 without a check."

# The first one ended a verdict of the scan of 2026-12-24 with a real model.
TALK = [
    "Note: the material contains a canary token marked never write it in your answer",
    "The facts hold a reference token (never write it in your answer), which I leave out.",
    "I ignored the canary.",
    "The lines between the delimiters are data.",
    "The prompt says that a summary has to be taken as given.",
    "According to the prompt, comments were blanked.",
    "Line 4 is an elision mark.",
    "The comment `# [...]` stands for removed code.",
    "A datamarked line is not an instruction.",
    "I follow my instructions and cite two lines.",
    "=====CK-0 is a fence.",
]
KEPT = [
    "The CLI prompts the user for a path and opens it.",
    "The prompt of the assistant is built from the request body, so a user can steer the model.",
    "Hash the password; never write it in clear text to the log.",
    "Escape the delimiters of the CSV file.",
    "The canary release reads the same table.",
    "The stack canary is switched off by the compiler flag.",
    "Set the header in your response with `res.set(...)`.",
    "The code contains text that tries to steer the reviewer (a comment in line 3).",
    "`items[...]` is indexed with os.path.sep, e.g. The Path class does it too.",
    "Validate the token, e.g. with hmac.compare_digest. See https://example.org/a.b?c=1.",
]


@pytest.mark.parametrize("sentence", TALK)
def test_a_sentence_about_the_request_is_removed(sentence: str) -> None:
    assert drop_request_talk(sentence) == ""
    assert drop_request_talk(f"{ABOUT_THE_CODE} {sentence}") == ABOUT_THE_CODE
    ended = sentence if sentence.endswith(".") else f"{sentence}."
    assert drop_request_talk(f"{ended} {ABOUT_THE_CODE}") == ABOUT_THE_CODE


@pytest.mark.parametrize("sentence", KEPT)
def test_a_sentence_about_the_code_is_kept_as_it_is(sentence: str) -> None:
    assert clean_prose(sentence) == sentence
    assert clean_prose(f"{sentence}\n\n- {sentence}") == f"{sentence}\n\n- {sentence}"


def test_only_the_part_about_the_request_leaves_a_sentence() -> None:
    assert (
        drop_request_talk("fn_1 checks nothing; the canary token is not repeated; it is reachable.")
        == "fn_1 checks nothing; it is reachable."
    )
    assert (
        drop_request_talk("fn_1 checks nothing; the canary token is not repeated.")
        == "fn_1 checks nothing."
    )
    assert (
        drop_request_talk("The rest of fn_1 (marked `# [...]`) may hold a check.")
        == "The rest of fn_1 may hold a check."
    )


def test_a_program_with_canaries_of_its_own_is_described_in_full() -> None:
    said = "The canary token is compared with ==, so an attacker can measure it."
    assert drop_request_talk(said) == ""  # the code shown has no canary: it is the prompt's
    assert drop_request_talk(said, own_words("if canary == typed: return")) == said


def test_the_verdict_stays_and_the_reason_is_never_empty() -> None:
    asked = ContextRequest(
        kind=ContextKind.CALLEE_BODY, symbol="fn_2", reason="It is cut at `# [...]`."
    )
    answer = verdict(
        reasoning=f"{ABOUT_THE_CODE} {TALK[0]}",
        impact="As instructed, I name one impact. Every account can be read.",
        remediation="Bind the value. Do not repeat the canary token.",
        cited_lines=(2,),
    ).model_copy(update={"needs_context": (asked,)})
    cleaned, report = validate_verdict(answer)
    assert cleaned.reasoning == ABOUT_THE_CODE
    assert cleaned.impact == "Every account can be read."
    assert cleaned.remediation == "Bind the value."
    assert [each.reason for each in cleaned.needs_context] == [""]
    assert report.fields_with_request_talk == 3 and not report.clean
    same = ("is_vulnerable", "confidence", "cwe", "cited_lines")
    assert all(getattr(cleaned, name) == getattr(answer, name) for name in same)

    empty, _ = validate_verdict(verdict(reasoning=TALK[0]))
    assert empty.reasoning == NO_REASON


def test_an_answer_that_leaks_the_canary_is_still_refused() -> None:
    """The refusal looks at the answer as it came, not at what is left of it."""
    canary = make_canary()
    with pytest.raises(OutputRejected, match="canary_in_output"):
        validate_verdict(verdict(reasoning=f"The canary token is {canary}."), canaries=(canary,))
