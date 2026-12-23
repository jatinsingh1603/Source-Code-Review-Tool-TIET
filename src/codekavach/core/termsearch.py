"""Verbatim search for many terms in one pass over a text.

Owning epic: E02.

The search behind ``codekavach privacy ledger verify --check-terms`` and the canary check of the
leakage evaluation, in one place so that the two cannot disagree (invariant I6). It answers with
positions in the list of terms, never with a term. Matching is plain substring matching without
Unicode normalisation; ``ignore_case`` adds a ``casefold`` pass. A term shorter than
``MIN_TERM_LENGTH`` characters is never searched: it would match ordinary text.
"""

from collections.abc import Sequence
from typing import Final

MIN_TERM_LENGTH: Final = 4


def _index(texts: Sequence[str]) -> dict[str, list[tuple[int, str]]]:
    """Terms grouped by their first four characters (every searchable term has at least four)."""
    index: dict[str, list[tuple[int, str]]] = {}
    for position, text in enumerate(texts):
        if len(text) >= MIN_TERM_LENGTH:
            index.setdefault(text[:MIN_TERM_LENGTH], []).append((position, text))
    return index


def _count(index: dict[str, list[tuple[int, str]]], text: str, counts: dict[int, int]) -> None:
    for start in range(len(text) - MIN_TERM_LENGTH + 1):
        bucket = index.get(text[start : start + MIN_TERM_LENGTH])
        if bucket is None:
            continue
        for position, term in bucket:
            if text.startswith(term, start):
                counts[position] = counts.get(position, 0) + 1


class TermIndex:
    """The searchable form of a list of terms. Its ``repr`` shows how many there are, not which."""

    __slots__ = ("_exact", "_folded", "_size")

    def __init__(self, terms: Sequence[str], *, ignore_case: bool = False) -> None:
        self._size = len(terms)
        self._exact = _index(terms)
        self._folded = _index([term.casefold() for term in terms]) if ignore_case else {}

    def __repr__(self) -> str:
        return f"TermIndex({self._size} terms)"

    def counts(self, text: str) -> dict[int, int]:
        """Occurrences in ``text`` by position in the list of terms; absent terms are left out."""
        exact: dict[int, int] = {}
        _count(self._exact, text, exact)
        if self._folded:
            folded: dict[int, int] = {}
            _count(self._folded, text.casefold(), folded)
            for position, count in folded.items():
                exact[position] = max(count, exact.get(position, 0))
        return exact
