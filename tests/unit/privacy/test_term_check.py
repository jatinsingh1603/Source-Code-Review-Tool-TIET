"""``public_terms``: listed domain terms that are also names of a language or a library."""

import pytest

from codekavach.config.models.root import Settings
from codekavach.privacy.term_check import public_terms


def public(*terms: str, **privacy: object) -> tuple[str, ...]:
    return public_terms(Settings.model_validate({"privacy": {"domain_terms": terms, **privacy}}))


@pytest.mark.parametrize("term", ["request", "Request", "return", "flask", "render-template"])
def test_a_name_that_stays_in_clear_is_reported_however_it_is_written(term: str) -> None:
    assert public(term) == (term,)


@pytest.mark.parametrize("term", ["overdraft", "festival bonus", "kisan credit"])
def test_a_word_of_the_business_is_not(term: str) -> None:
    assert public(term) == ()


def test_the_order_of_the_list_is_kept_and_a_repeated_term_counts_once() -> None:
    assert public("request", "overdraft", "flask", "request") == ("request", "flask")


def test_a_name_the_user_made_public_counts_too() -> None:
    assert public("kisanlib") == ()
    assert public("kisanlib", public_allowlist_extra=["kisanlib"]) == ("kisanlib",)


def test_a_term_the_detector_ignores_is_not_reported() -> None:
    assert public("get") == ()  # shorter than four characters: never matched
