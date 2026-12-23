"""Unit tests for ``generalise_number`` (E09-03): the keep-list, the coarsening table and the worked
examples of the issue."""

import pytest

from codekavach.privacy.pseudonymise.numbers import NumberContext, NumberSite, generalise_number

COMPARISON = NumberSite.COMPARISON
ARG = NumberSite.PUBLIC_ARGUMENT
CONST = NumberSite.CONSTANT_ASSIGNMENT
INDEX = NumberSite.INDEX
OTHER = NumberSite.OTHER


@pytest.mark.parametrize(
    ("value", "site", "name"),
    [
        ("5432", CONST, "PORT"),
        ("0o777", ARG, "chmod"),
        ("2048", CONST, "KEY_SIZE"),
        ("3", COMPARISON, "attempts"),
        ("30", COMPARISON, "timeout_seconds"),
        ("10", COMPARISON, "rounds"),
        ("404", COMPARISON, "status_code"),
        ("7", INDEX, None),
        ("1024", COMPARISON, "buf_len"),
        ("256", COMPARISON, "keysize"),
        ("0", OTHER, None),
        ("1", OTHER, None),
        ("0.0", OTHER, None),
        ("1.0", OTHER, None),
    ],
)
def test_security_relevant_numbers_are_kept(value: str, site: NumberSite, name: str | None) -> None:
    assert generalise_number(value, NumberContext(site, name)) == value


@pytest.mark.parametrize(
    ("value", "site", "name", "expected"),
    [
        ("250000", OTHER, None, "111111"),
        ("0.0725", OTHER, None, "0.011"),
        ("250000", CONST, "festival_bonus_cap", "111111"),
        ("250000", COMPARISON, "balance", "111111"),
        ("250000", COMPARISON, "max_price", "111111"),
        ("5", OTHER, None, "1"),
        ("-4500", OTHER, None, "-1111"),
        ("5432", COMPARISON, "balance", "1111"),
        ("5432", ARG, "sleep", "1111"),
        ("1e6", OTHER, None, "1111111"),
        ("0x2A", OTHER, None, "11"),
        ("12.5", OTHER, None, "11"),
        ("250000L", OTHER, None, "111111"),
        ("300", INDEX, None, "111"),
        ("17", INDEX, None, "11"),
        ("1234", INDEX, None, "1111"),
        ("98765", INDEX, None, "11111"),
        ("not-a-number", OTHER, None, "0"),
    ],
)
def test_other_numbers_are_coarsened_to_their_magnitude(
    value: str, site: NumberSite, name: str | None, expected: str
) -> None:
    assert generalise_number(value, NumberContext(site, name)) == expected


def test_zero_and_one_are_kept_at_every_site() -> None:
    for site in NumberSite:
        assert generalise_number("0", NumberContext(site)) == "0"
        assert generalise_number("1", NumberContext(site)) == "1"


def test_default_context_coarsens() -> None:
    assert generalise_number("250000", NumberContext()) == "111111"


def test_the_issue_worked_examples() -> None:
    assert generalise_number("3", NumberContext(COMPARISON, "attempts")) == "3"
    assert generalise_number("2048", NumberContext(CONST, "KEY_SIZE")) == "2048"
    assert generalise_number("5432", NumberContext(CONST, "PORT")) == "5432"
    assert generalise_number("0o777", NumberContext(ARG, "chmod")) == "0o777"
    assert generalise_number("0.0725", NumberContext(CONST, "interest_rate")) == "0.011"
    assert generalise_number("250000", NumberContext(CONST, "festival_bonus_cap")) == "111111"


# --- the public list (E26-02, ADR-0015) ---------------------------------------------------------

EQUALITY = NumberSite.EQUALITY
RETURNED = NumberSite.RETURNED
CASE = NumberSite.CASE_LABEL

# value, site, name, what a payload shows: every group of the list, negatives, floats and octal.
KEEP_SET = [
    ("-1", OTHER, None, "-1"),
    ("2", OTHER, None, "2"),
    ("10", OTHER, "radix", "10"),
    ("100", CONST, "percent", "100"),
    ("4", OTHER, None, "4"),
    ("255", OTHER, None, "255"),
    ("256", OTHER, None, "256"),
    ("4096", CONST, "festival_bonus", "4096"),
    ("65536", ARG, "pay", "65536"),
    ("4294967296", OTHER, None, "4294967296"),
    ("56", ARG, "pay", "56"),
    ("160", OTHER, None, "160"),
    ("192", OTHER, None, "192"),
    ("384", OTHER, None, "384"),
    ("3072", OTHER, None, "3072"),
    ("1000", OTHER, None, "1000"),
    ("10000", ARG, "pay", "10000"),
    ("310000", ARG, "pay", "310000"),
    ("600000", CONST, "festival_bonus", "600000"),
    ("65537", ARG, "pay", "65537"),
    ("403", ARG, "abort", "403"),
    ("404", RETURNED, None, "404"),
    ("500", CASE, None, "500"),
    ("401", EQUALITY, "answer", "401"),
    ("500", COMPARISON, "response.status_code", "500"),
    ("500", COMPARISON, "balance", "111"),
    ("403", CONST, "festival_bonus", "111"),
    ("250", ARG, "abort", "111"),
    ("8443", OTHER, None, "8443"),
    ("8443", ARG, "app.listen", "8443"),
    ("6379", CONST, "festival_bonus", "1111"),
    ("443", ARG, "server.bind", "443"),
    ("443", OTHER, None, "111"),
    ("0o600", OTHER, None, "0o600"),
    ("0o7777", ARG, "pay", "0o7777"),
    ("29000", ARG, "hashlib.pbkdf2_hmac", "29000"),
    ("29000", ARG, "pay", "11111"),
    ("768", ARG, "OpenSSL PKey RSA.new", "768"),
    ("50000", COMPARISON, "amount", "11111"),
    ("50000", ARG, "transfer", "11111"),
    ("19.75", CONST, "rate", "11"),
    ("-19.75", OTHER, None, "-11"),
    ("0.05", OTHER, None, "0.011"),
    ("73125", ARG, "conversation", "11111"),
]


@pytest.mark.parametrize(("value", "site", "name", "shown"), KEEP_SET)
def test_the_keep_set_is_applied_by_value_and_place(
    value: str, site: NumberSite, name: str | None, shown: str
) -> None:
    assert generalise_number(value, NumberContext(site, name)) == shown


def test_the_table_is_as_long_as_the_issue_asks() -> None:
    assert len(KEEP_SET) >= 40
