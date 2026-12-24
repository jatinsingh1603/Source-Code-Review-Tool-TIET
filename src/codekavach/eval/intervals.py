"""A rate with its counts and a 95 percent interval, for figures with few units (#281, #282).

Owning epic: E37.

``proportion`` answers "k of n" with the exact (Clopper-Pearson) interval. It has the property a
privacy figure needs: with no leak among ``n`` values the upper end is not zero, it is what ``n``
values can rule out (0 of 10 still allows a rate of 31 percent). ``mean_interval`` is the seeded
percentile bootstrap for scores that are not yes or no.
"""

import math
import random
from collections.abc import Callable, Sequence
from typing import Any, Final

ALPHA: Final = 0.05
ROUNDS: Final = 1000
_STEPS: Final = 60


def _at_most(k: int, n: int, p: float) -> float:
    """The probability of at most ``k`` successes in ``n`` trials of probability ``p``."""
    if p <= 0:
        return 1.0
    if p >= 1:
        return 1.0 if k >= n else 0.0
    log_p, log_q = math.log(p), math.log1p(-p)
    top = math.lgamma(n + 1)
    return min(
        1.0,
        math.fsum(
            math.exp(
                top - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * log_p + (n - i) * log_q
            )
            for i in range(k + 1)
        ),
    )


def _solve(falling: Callable[[float], float], target: float) -> float:
    """Where a function that falls from 1 to 0 over [0, 1] passes ``target``."""
    low, high = 0.0, 1.0
    for _ in range(_STEPS):
        middle = (low + high) / 2
        if falling(middle) > target:
            low = middle
        else:
            high = middle
    return (low + high) / 2


def exact_interval(k: int, n: int) -> tuple[float, float]:
    """The Clopper-Pearson interval of ``k`` in ``n``; ``n`` must not be zero."""
    if not 0 <= k <= n or n == 0:
        raise ValueError("an interval needs 0 <= k <= n and n > 0")
    low = 0.0 if k == 0 else _solve(lambda p: _at_most(k - 1, n, p), 1 - ALPHA / 2)
    high = 1.0 if k == n else _solve(lambda p: _at_most(k, n, p), ALPHA / 2)
    return round(low, 5), round(high, 5)


def proportion(k: int, n: int) -> dict[str, Any]:
    """``k`` of ``n`` as counts, rate and interval; with ``n`` zero there is no rate, not zero."""
    if n == 0:
        return {"count": k, "of": 0, "rate": None, "ci95": None}
    return {"count": k, "of": n, "rate": round(k / n, 4), "ci95": list(exact_interval(k, n))}


def mean_interval(values: Sequence[float], *, seed: int = 0) -> tuple[float, float] | None:
    """The bootstrap interval of the mean of ``values``; ``None`` when there are none."""
    if not values:
        return None
    rng = random.Random(seed)  # noqa: S311 - resampling, not security
    size = len(values)
    means = sorted(math.fsum(rng.choices(values, k=size)) / size for _ in range(ROUNDS))
    return round(means[round(0.025 * (ROUNDS - 1))], 4), round(
        means[round(0.975 * (ROUNDS - 1))], 4
    )


def rate_text(figure: dict[str, Any]) -> str:
    """``0 of 12 (at most 26.5%)`` or ``4 of 19 (21.1%, 6.1% to 45.6%)``: never a bare zero."""
    if figure["rate"] is None:
        return "nothing to measure"
    low, high = figure["ci95"]
    counted = f"{figure['count']} of {figure['of']}"
    if figure["count"] == 0:
        return f"{counted} (at most {100 * high:.1f}%)"
    return f"{counted} ({100 * figure['rate']:.1f}%, {100 * low:.1f}% to {100 * high:.1f}%)"
