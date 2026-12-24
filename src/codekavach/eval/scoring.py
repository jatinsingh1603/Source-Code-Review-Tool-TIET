"""How close an attacker's guess is to the truth (#282).

Owning epic: E37.

Pure functions over strings and counts; nothing here knows a payload, a model or a file.

A name is compared by its words, so ``computeInterest`` recovers ``compute_interest``:

* ``exact``: the same words in the same order;
* ``subtoken_f1``: the harmonic mean of precision and recall over the words, repeats counted;
* ``character_error_rate``: the edit distance over the length of the original, without regard to
  case, at most 1 so that one long wrong guess does not outweigh the rest of a mean.

``one_guess_advantage`` says how much an attack adds to what a reader could guess without the
payload: 0 is nothing, 1 is certainty, and below 0 it does worse than the best blind guess.
"""

import math
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final

from codekavach.eval.intervals import exact_interval, mean_interval
from codekavach.parsing.subtokens import split_subtokens

MAX_NAME: Final = 200


@dataclass(frozen=True, slots=True)
class NameScore:
    """The score of one guess of one name."""

    exact: float
    subtoken_f1: float
    character_error_rate: float


MISSED: Final = NameScore(0.0, 0.0, 1.0)
"""A name nobody guessed: unanswered, or never asked because the budget ran out."""


def _words(name: str) -> list[str]:
    return [word.casefold() for word in split_subtokens(name)]


def exact(guess: str, original: str) -> bool:
    """Whether both names have the same words in the same order."""
    words = _words(original)
    return _words(guess) == words if words else guess == original


def subtoken_f1(guess: str, original: str) -> float:
    """F1 over the words of the two names; 0 when either has none."""
    ours, theirs = Counter(_words(guess)), Counter(_words(original))
    shared = sum((ours & theirs).values())
    if not shared:
        return 0.0
    precision, recall = shared / sum(ours.values()), shared / sum(theirs.values())
    return 2 * precision * recall / (precision + recall)


def edit_distance(first: str, second: str) -> int:
    """The fewest insertions, deletions and substitutions that turn one text into the other."""
    row = list(range(len(second) + 1))
    for at, left in enumerate(first, 1):
        before, row[0] = row[0], at
        for to, right in enumerate(second, 1):
            before, row[to] = (
                row[to],
                min(row[to] + 1, row[to - 1] + 1, before + (left != right)),
            )
    return row[-1]


def character_error_rate(guess: str, original: str) -> float:
    """The edit distance over the length of ``original``, in 0 to 1."""
    if not original:
        return 0.0 if not guess else 1.0
    distance = edit_distance(guess.casefold(), original.casefold())
    return min(1.0, distance / len(original))


def score_name(guess: str, original: str) -> NameScore:
    """All three measures of ``guess``; an empty or absurdly long guess is a miss."""
    guess = guess.strip()
    if not guess or len(guess) > MAX_NAME:
        return MISSED
    return NameScore(
        float(exact(guess, original)),
        subtoken_f1(guess, original),
        character_error_rate(guess, original),
    )


def mean(values: Sequence[float]) -> float | None:
    """The mean to four digits, or ``None`` of nothing."""
    return round(math.fsum(values) / len(values), 4) if values else None


def average(scores: Sequence[NameScore]) -> NameScore:
    """The mean score of one name over the repetitions of an attack."""
    count = len(scores)
    return NameScore(
        math.fsum(s.exact for s in scores) / count,
        math.fsum(s.subtoken_f1 for s in scores) / count,
        math.fsum(s.character_error_rate for s in scores) / count,
    )


def _interval(name: str, values: Sequence[float], seed: int) -> list[float] | None:
    """The bootstrap interval, but never one of no width.

    Resampling values that are all equal gives an interval of one point, and none recovered of ten
    would read as proof that none can be. For yes-or-no values the exact interval takes its place.
    """
    if len(set(values)) > 1:
        found = mean_interval(values, seed=seed)
        return None if found is None else list(found)
    if values and name == "exact" and values[0] in {0.0, 1.0}:
        return list(exact_interval(int(math.fsum(values)), len(values)))
    return None


def summarise(scores: Sequence[NameScore], *, seed: int = 0) -> dict[str, Any]:
    """The mean of each measure over ``scores``, one per name, with a bootstrap interval."""
    measures = {
        "exact": [s.exact for s in scores],
        "subtoken_f1": [s.subtoken_f1 for s in scores],
        "character_error_rate": [s.character_error_rate for s in scores],
    }
    summary: dict[str, Any] = {"names": len(scores)}
    for name, values in measures.items():
        summary[name] = mean(values)
        summary[f"{name}_ci95"] = _interval(name, values, seed)
    return summary


def one_guess_advantage(posterior: float, prior: float) -> float | None:
    """What an attack adds to a blind guess, as a share of what was left to learn.

    ``None`` when the blind guess is already certain: there was nothing to learn.
    """
    if prior >= 1.0:
        return None
    return round((posterior - prior) / (1.0 - prior), 4)


def in_top(ranked: Sequence[str], truth: str, k: int) -> bool:
    """Whether ``truth`` is among the first ``k`` answers, without regard to case."""
    return truth.casefold() in [answer.strip().casefold() for answer in ranked[:k]]
