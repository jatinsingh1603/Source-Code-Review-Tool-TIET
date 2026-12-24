"""Do the payloads point to one project among many (#282)?

Owning epic: E37.

A provider that keeps payloads could look for the project they come from. This attack does what
that needs and nothing more: it reduces code to its shape, indexes the shapes of a background corpus
and of the project itself, and ranks the projects for each payload.

**Shape.** Comments go, texts and numbers become one token, every name that is not public becomes
one token, and keywords, operators and public names stay. A payload with pseudonyms and the original
it was cut from therefore have nearly the same shape, which is why hiding names does not hide a
project from a reader who already has its code.

**Rank.** Runs of ``SHINGLE`` tokens are compared, each weighted by how few projects have it. The
rank of the true project is one more than the number of projects that score higher; a payload that
shares nothing with it has the last rank. ``k`` counts the projects that score at least as high as
the true one, itself included: with ``k`` of 1 the payload singles the project out.

The attacker here holds the project's code, so this answers "can a known project be recognised",
not "can an unknown one be found".
"""

import math
import re
import statistics
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from codekavach.core.models.payload import PLACEHOLDER_PATTERN
from codekavach.eval.background import describe
from codekavach.eval.intervals import proportion
from codekavach.eval.scoring import mean, one_guess_advantage

SHINGLE: Final = 5
PROJECT: Final = "the project"
TOKEN: Final = re.compile(
    rf"(?P<hidden>{PLACEHOLDER_PATTERN})"
    r"|(?P<comment>\#[^\n]*+|//[^\n]*+|/\*.*?\*/)"
    r'|(?P<text>"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:[^"\\\n]|\\.)*+"|\'(?:[^\'\\\n]|\\.)*+\''
    r"|`[^`]*+`)"
    r"|(?P<number>\b\d[\w.]*+)"
    r"|(?P<name>[^\W\d]\w*+)"
    r"|(?P<mark>[^\w\s])",
    re.DOTALL,
)

Shape = Counter[tuple[str, ...]]


def shape_of(code: str, is_public: Callable[[str], bool]) -> Shape:
    """The runs of ``SHINGLE`` tokens of ``code`` after names, texts and numbers are levelled."""
    tokens: list[str] = []
    for match in TOKEN.finditer(code):
        kind = match.lastgroup
        if kind == "comment":
            continue
        if kind == "name":
            tokens.append(match.group() if is_public(match.group()) else "N")
        elif kind == "mark":
            tokens.append(match.group())
        else:
            tokens.append("V")
    return Counter(tuple(tokens[at : at + SHINGLE]) for at in range(len(tokens) - SHINGLE + 1))


@dataclass(frozen=True)
class Index:
    """The shapes of the candidate projects; the true one is ``PROJECT``."""

    shapes: Mapping[str, frozenset[tuple[str, ...]]]
    weights: Mapping[tuple[str, ...], float]

    @classmethod
    def of(cls, projects: Mapping[str, str], is_public: Callable[[str], bool]) -> "Index":
        """Index ``projects`` (name to code)."""
        shapes = {name: frozenset(shape_of(code, is_public)) for name, code in projects.items()}
        seen = Counter(shingle for shape in shapes.values() for shingle in shape)
        return cls(
            shapes, {shingle: math.log(1 + len(shapes) / count) for shingle, count in seen.items()}
        )

    def place(self, query: Shape) -> tuple[int, int]:
        """``(rank, k)`` of the true project for one payload."""
        scores = {
            name: math.fsum(self.weights[s] for s in sorted(query.keys() & shape))
            for name, shape in self.shapes.items()
        }
        ours = scores[PROJECT]
        if ours <= 0.0:
            return len(scores), len(scores)
        higher = sum(score > ours for score in scores.values())
        return higher + 1, sum(score >= ours for score in scores.values())


def reidentify(
    payloads: Sequence[str],
    project: str,
    background: Mapping[str, str],
    is_public: Callable[[str], bool],
) -> dict[str, Any]:
    """How often one payload points to ``project`` among it and ``background``."""
    index = Index.of({**background, PROJECT: project}, is_public)
    places = [index.place(shape_of(text, is_public)) for text in payloads]
    ranks = [rank for rank, _ in places]
    size = len(index.shapes)
    first = sum(rank == 1 and k == 1 for rank, k in places)
    top1 = proportion(first, len(places))
    return {
        "status": "measured",
        "corpus": describe(),
        "projects": size,
        "payloads": len(places),
        "top1": top1,
        "top10": proportion(sum(rank <= 10 for rank in ranks), len(ranks)),
        "median_rank": statistics.median(ranks),
        "mean_reciprocal_rank": mean([1 / rank for rank in ranks]),
        "smallest_k": min(k for _, k in places),
        "median_k": statistics.median(k for _, k in places),
        "top1_rate": top1["rate"],
        "one_guess_advantage": one_guess_advantage(first / len(places), 1 / size),
    }
