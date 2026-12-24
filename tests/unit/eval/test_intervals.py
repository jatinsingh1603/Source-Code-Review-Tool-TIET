"""Counts with an honest interval (#281)."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from codekavach.eval.intervals import exact_interval, mean_interval, proportion, rate_text


@pytest.mark.parametrize(
    ("k", "n", "low", "high"),
    [
        # 1 - 0.025 ** (1 / n) for no success, and its mirror image.
        (0, 10, 0.0, 0.3085),
        (10, 10, 0.6915, 1.0),
        # Clopper and Pearson for 5 of 10, a tabulated value.
        (5, 10, 0.1871, 0.8129),
        (1, 1, 0.025, 1.0),
        (0, 300, 0.0, 0.0122),
    ],
)
def test_the_interval_is_the_exact_one(k: int, n: int, low: float, high: float) -> None:
    assert exact_interval(k, n) == pytest.approx((low, high), abs=1e-4)


@given(st.integers(1, 400).flatmap(lambda n: st.tuples(st.integers(0, n), st.just(n))))
def test_the_interval_holds_the_rate_and_is_never_a_bare_zero(pair: tuple[int, int]) -> None:
    k, n = pair
    low, high = exact_interval(k, n)
    assert 0 <= low <= k / n + 1e-4 and k / n - 1e-4 <= high <= 1
    assert high > 0
    if k == 0:
        assert f"at most {100 * high:.1f}%" in rate_text(proportion(k, n))


def test_nothing_to_count_is_no_rate() -> None:
    assert proportion(0, 0) == {"count": 0, "of": 0, "rate": None, "ci95": None}
    assert rate_text(proportion(0, 0)) == "nothing to measure"
    assert rate_text(proportion(4, 19)) == "4 of 19 (21.1%, 6.1% to 45.6%)"
    for k, n in ((1, 0), (3, 2), (-1, 2)):
        with pytest.raises(ValueError, match="needs"):
            exact_interval(k, n)


def test_the_bootstrap_is_seeded_and_brackets_the_mean() -> None:
    values = [0.0, 0.25, 0.5, 1.0, 1.0, 0.5]
    first = mean_interval(values, seed=3)
    assert first == mean_interval(values, seed=3)
    assert first is not None and first[0] < sum(values) / len(values) < first[1]
    assert mean_interval([]) is None and mean_interval([0.5, 0.5]) == (0.5, 0.5)
