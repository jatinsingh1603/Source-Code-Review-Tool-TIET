"""Whether a value put in a query stands between quotes (E17-02)."""

import pytest

from codekavach.analysis.taint.querytext import ending, quoted_behind
from codekavach.analysis.taint.strings import places_of, stands_in_quotes


@pytest.mark.parametrize(
    ("before", "expected"),
    [
        ("SELECT a FROM t WHERE b = '", True),
        ("SELECT a FROM t WHERE b LIKE '%", True),
        ('SELECT a FROM t WHERE b = "x" AND c = "', True),
        ("SELECT a FROM t WHERE b = 'it' AND c = ", False),
        ("SELECT a FROM t ORDER BY ", False),
        ("SELECT a FROM t WHERE b IN (", False),
        ("SELECT a FROM t ORDER BY `", False),
        ("SELECT a FROM t WHERE b >", False),
        ("' AND c = ", False),  # the quote ends a value of the step before
        (" ? ' AND c = ", False),
        ("' AND c = '", None),  # as above, and this place is between quotes
        ("", None),
        ("SELECT a FROM t WHERE ? ", None),  # what stands there is not known
    ],
)
def test_the_text_before_a_value_says_whether_it_is_quoted(
    before: str, expected: bool | None
) -> None:
    assert stands_in_quotes(before) is expected


def test_a_format_says_where_each_argument_goes() -> None:
    assert list(places_of("a = '%s' AND 5%% b = %2$d", braces=False)) == [
        ("a = '", 1),
        ("a = '%s' AND 5%% b = ", 2),
    ]
    assert list(places_of("{{x}} a = '{0}' AND b = {1:D3}", braces=True)) == [
        ("{{x}} a = '", 1),
        ("{{x}} a = '{0}' AND b = ", 2),
    ]


def test_hostile_formats_are_read_in_linear_time() -> None:
    for text in ("%" + "0" * 200_000, "%'" * 100_000, "{0" * 100_000, "{0" + "x" * 200_000):
        assert not [at for braces in (True, False) for _, at in places_of(text, braces=braces)]


PIECES = (
    "SELECT a FROM t WHERE b = '",
    'SELECT a FROM t WHERE b = "',
    "SELECT a FROM t WHERE b = ",
    "SELECT a FROM t WHERE b",
    "' AND c = ",
    "' ORDER BY c",
    "' AND c = '",
    " ? ",
    " ?  AND c",
    " ? ' AND c = ",
    "'",
    "",
)


@pytest.mark.parametrize("text", PIECES)
@pytest.mark.parametrize("more", ["", "1", "'", " AND d = ", "' AND d = ", " LIKE '%", ","])
def test_an_ending_answers_for_the_whole_text(text: str, more: str) -> None:
    assert stands_in_quotes(ending(text) + more) is stands_in_quotes(text + more)


@pytest.mark.parametrize("text", PIECES)
def test_an_ending_is_one_of_a_few_texts(text: str) -> None:
    short = ending(text)
    assert ending(short) == short
    longer = short
    seen = set()
    for _ in range(50):  # a loop that adds to a query
        longer = ending(longer + ", ? ")
        seen.add(longer)
    assert len(seen) <= 2


def test_a_quote_on_one_way_only_is_the_decision_of_the_program() -> None:
    assert quoted_behind({"a = ", "b = "}) is False
    assert quoted_behind({"a = ", " ? "}) is False
    assert quoted_behind({"a = '", "b = '"}) is True
    assert quoted_behind({"a = '", "a = "}) is None
    assert quoted_behind({" ? "}) is None
