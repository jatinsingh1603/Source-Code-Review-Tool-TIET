"""The canary gate: what must never leave, counted without being shown (#281)."""

import json

import pytest
from hypothesis import given
from hypothesis import strategies as st

from codekavach.core.termsearch import MIN_TERM_LENGTH, TermIndex
from codekavach.eval.canary import CanaryCheck
from codekavach.eval.corpus import PayloadView
from codekavach.eval.datasets.layouts import Canary

CANARIES = [
    Canary("hunter2hunter2", "secret"),
    Canary("zq_customer_ref", "identifier", "canary parameter"),
    Canary("festival bonus", "term"),
    Canary("Asha Verma", "pii"),
]


def view(text: str, seq: int = 1, outcome: str = "sent") -> PayloadView:
    return PayloadView("cand", text, outcome, seq=seq)


def test_a_clean_payload_passes_and_says_what_was_checked() -> None:
    result = CanaryCheck(CANARIES, level="L3").run([view("password = <SECRET_1>\nvar_1 = 2")])
    assert result["passed"] and result["hard_occurrences"] == 0 and result["seq"] == []
    assert {name: row["checked"] for name, row in result["by_category"].items()} == {
        "secret": 1, "identifier": 1, "term": 1, "pii": 1,
    }  # fmt: skip


@pytest.mark.parametrize("level", ["L1", "L2", "L3", "L4"])
@pytest.mark.parametrize("text", ["x = 'hunter2hunter2'", "# Festival BONUS", "asha verma"])
def test_a_secret_a_term_or_a_personal_datum_fails_at_every_level(text: str, level: str) -> None:
    result = CanaryCheck(CANARIES, level=level).run([view("ok", 4), view(text, 7)])
    assert not result["passed"] and result["seq"] == [7]


def test_an_identifier_fails_from_l2_and_is_only_counted_at_l1() -> None:
    dirty = [view("def f(zq_customer_ref): pass", 3)]
    strict = CanaryCheck(CANARIES, level="L2").run(dirty)
    assert not strict["passed"] and strict["seq"] == [3]
    clear = CanaryCheck(CANARIES, level="L1").run(dirty)
    assert clear["passed"] and clear["by_category"]["identifier"]["occurrences"] == 1


def test_secrets_match_exactly_and_the_rest_without_case() -> None:
    assert CanaryCheck(CANARIES, level="L3").run([view("HUNTER2HUNTER2")])["passed"]
    assert not CanaryCheck(CANARIES, level="L3").run([view("ZQ_Customer_Ref")])["passed"]


def test_a_three_character_term_is_not_searched() -> None:
    result = CanaryCheck([Canary("fee", "term")], level="L3").run([view("fee fee")])
    assert result["passed"]
    assert result["by_category"]["term"] == {"checked": 0, "too_short": 1, "occurrences": 0}


@pytest.mark.parametrize("text", ["festival_bonus = 1", "festivalBonus()", "FESTIVAL-BONUS"])
def test_a_term_is_found_where_its_words_are_joined_another_way(text: str) -> None:
    result = CanaryCheck(CANARIES, level="L3").run([view(text)])
    assert result["by_category"]["term"]["occurrences"] == 1


def test_a_rate_is_out_of_the_values_in_the_code_that_was_used() -> None:
    canaries = [*CANARIES, Canary("Ravi Shastry", "pii"), Canary("unused-secret", "secret")]
    code = ["password = 'hunter2hunter2'", "# Asha Verma, Ravi Shastry: festival_bonus"]
    rates = CanaryCheck(canaries, level="L2").run([view("# asha verma")], code=code)["rates"]
    assert rates["secret"] == {
        "planted": 2, "count": 0, "of": 1, "rate": 0.0, "ci95": [0.0, 0.975],
    }  # fmt: skip
    assert (rates["pii"]["count"], rates["pii"]["of"], rates["pii"]["rate"]) == (1, 2, 0.5)
    assert rates["term"]["of"] == 1
    # Not in the code used: there is nothing to give a rate of.
    assert rates["identifier"] == {
        "planted": 1, "count": 0, "of": 0, "rate": None, "ci95": None,
    }  # fmt: skip
    assert CanaryCheck(canaries, level="L2").run([view("x")])["rates"] is None


def test_values_made_up_for_the_run_have_a_rate_of_their_own() -> None:
    """The tool may know the words of a bundled dataset; one rate over both would hide that."""
    held = [Canary("velora quin", "term", "held-out term"), Canary("unsent word", "term")]
    code = ["# festival_bonus, velora quin"]
    check = CanaryCheck([*CANARIES, *held], level="L1", held_out=held)
    found = check.run([view("# velora quin")], code=code)
    assert (found["rates"]["term"]["count"], found["rates"]["term"]["of"]) == (1, 2)
    assert set(found["held_out"]) == {"term"}
    assert found["held_out"]["term"] == {
        "planted": 2, "count": 1, "of": 1, "rate": 1.0, "ci95": [0.025, 1.0],
    }  # fmt: skip
    assert CanaryCheck(CANARIES, level="L1").run([view("x")], code=code)["held_out"] is None


def test_a_blocked_payload_is_checked_as_well() -> None:
    assert not CanaryCheck(CANARIES, level="L3").run([view("hunter2hunter2", 2, "blocked:x")])[
        "passed"
    ]


def test_the_report_and_the_repr_hold_no_value() -> None:
    check = CanaryCheck(CANARIES, level="L2")
    text = " ".join(f"x {canary.value}" for canary in CANARIES)
    shown = json.dumps(check.run([view(text)])) + repr(check) + repr(view(text))
    for canary in CANARIES:
        assert canary.value not in shown


@given(
    st.text(alphabet="abAB \n", max_size=40),
    st.text(alphabet="abAB ", min_size=1, max_size=8),
    st.text(alphabet="abAB \n", max_size=40),
)
def test_a_term_is_found_exactly_when_it_occurs_and_is_long_enough(
    before: str, term: str, after: str
) -> None:
    for text in (before + term + after, before + after):
        searched = len(term) >= MIN_TERM_LENGTH
        assert bool(TermIndex([term]).counts(text)) == (searched and term in text)
        assert bool(TermIndex([term], ignore_case=True).counts(text)) == (
            searched and term.casefold() in text.casefold()
        )
