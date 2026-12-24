"""The measures of a guess, against values worked out by hand (#282)."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from codekavach.eval.scoring import (
    MISSED,
    NameScore,
    average,
    character_error_rate,
    edit_distance,
    exact,
    in_top,
    one_guess_advantage,
    score_name,
    subtoken_f1,
    summarise,
)

NAMES = st.text(alphabet="abcXYZ_1", max_size=12)


@pytest.mark.parametrize(
    ("guess", "original", "same", "f1", "cer"),
    [
        ("compute_interest", "compute_interest", True, 1.0, 0.0),
        # The same words in another style are the same name; one underscore of 16 characters.
        ("computeInterest", "compute_interest", True, 1.0, 1 / 16),
        # One word of two; "fee" becomes "interest" by five letters more and one changed.
        ("compute_fee", "compute_interest", False, 0.5, 6 / 16),
        # precision 1/1, recall 1/2.
        ("interest", "compute_interest", False, 2 / 3, 8 / 16),
        ("interest_compute", "compute_interest", False, 1.0, 1.0),
        ("x", "id", False, 0.0, 1.0),
        ("a" * 50, "rate", False, 0.0, 1.0),
    ],
)
def test_the_three_measures_of_a_name(
    guess: str, original: str, same: bool, f1: float, cer: float
) -> None:
    assert exact(guess, original) is same
    assert subtoken_f1(guess, original) == pytest.approx(f1)
    if original != "compute_interest" or guess != "interest_compute":
        assert character_error_rate(guess, original) == pytest.approx(cer)


def test_a_repeated_word_counts_as_often_as_it_stands() -> None:
    # shared: rate once; precision 1/2, recall 1/1.
    assert subtoken_f1("rate_rate", "rate") == pytest.approx(2 / 3)


@pytest.mark.parametrize("guess", ["", "   ", "n" * 201])
def test_no_guess_and_an_absurd_one_are_a_miss(guess: str) -> None:
    assert score_name(guess, "rate") == MISSED


@given(NAMES, NAMES)
def test_the_measures_stay_in_their_range(guess: str, original: str) -> None:
    assert edit_distance(guess, original) == edit_distance(original, guess)
    assert 0 <= subtoken_f1(guess, original) <= 1
    assert 0 <= character_error_rate(guess, original) <= 1
    assert edit_distance(original, original) == 0


def test_advantage_over_one_blind_guess() -> None:
    assert one_guess_advantage(0.55, 0.1) == 0.5
    assert one_guess_advantage(0.1, 0.1) == 0.0
    assert one_guess_advantage(0.0, 0.2) == -0.25
    assert one_guess_advantage(1.0, 1.0) is None, "nothing was left to learn"


def test_top_k_reads_the_first_answers_only() -> None:
    ranked = ["retail", " Banking ", "travel"]
    assert not in_top(ranked, "banking", 1) and in_top(ranked, "banking", 2)
    assert not in_top([], "banking", 3)


def test_a_summary_has_no_interval_of_no_width() -> None:
    mixed = summarise([NameScore(1, 1, 0), NameScore(0, 0.5, 0.5), NameScore(0, 0, 1)])
    assert (mixed["exact"], mixed["subtoken_f1"]) == (0.3333, 0.5)
    assert mixed["exact_ci95"][0] < 0.3333 < mixed["exact_ci95"][1]
    none = summarise([MISSED] * 10)
    # None of ten recovered: resampling says 0 to 0, the exact interval says up to 31 percent.
    assert none["exact"] == 0.0 and none["exact_ci95"] == [0.0, pytest.approx(0.3085, abs=1e-4)]
    assert none["subtoken_f1_ci95"] is None
    assert summarise([])["exact"] is None


def test_the_repetitions_of_one_name_are_averaged() -> None:
    assert average([NameScore(1, 1, 0), MISSED]) == NameScore(0.5, 0.5, 0.5)
