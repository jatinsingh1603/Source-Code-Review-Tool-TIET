"""Registered values: how one is stored without its text and found again in a request.

Owning epic: E25.

A value (a customer number, a project name, a credential without a recognisable shape) is reduced
to its letters and digits after the folding the leak scanners use (``textview.normalise``), so
``ACME-0012 345`` and ``acme0012345`` are one value. The store keeps for it

* ``digest``: BLAKE2b of the reduced value under the store's key;
* ``length``: how many characters the reduced value has;
* ``bucket``: two bytes of a keyed hash of its first ``MIN_VALUE_LENGTH`` characters. A search
  hashes every position of a request once and looks further only where the bucket is known, so its
  cost does not grow with the number of lengths. Two bytes tell almost nothing about the value.

Whoever holds both the key and the file can test guesses, so a short or guessable value is not kept
secret by this. That is why the file stays in the private state directory and a value of fewer than
``MIN_VALUE_LENGTH`` letters and digits is refused.

**What counts as an occurrence.** The value as it is written, anywhere, also inside a longer word;
and the value with other separators (``ACME 0012.345``) where it begins and ends at a word or at a
change between letters and digits, so that the ends of two unrelated words do not add up to one.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from hashlib import blake2b
from typing import Final

from codekavach.privacy.egress.textview import normalise

MIN_VALUE_LENGTH: Final = 6
MAX_VALUE_LENGTH: Final = 512
DIGEST_BYTES: Final = 16
BUCKET_BYTES: Final = 2


@dataclass(frozen=True, slots=True)
class HashedValue:
    """One registered value, without its text."""

    digest: bytes
    length: int
    bucket: bytes


def reduced(text: str) -> str:
    """The letters and digits of ``text`` after folding."""
    return "".join(char for char in normalise(text) if char.isalnum())


def _hash(key: bytes, part: str) -> bytes:
    return blake2b(part.encode("utf-8"), key=key, digest_size=DIGEST_BYTES).digest()


def _bucket(key: bytes, part: str) -> bytes:
    return blake2b(
        part.encode("utf-8"), key=key, digest_size=BUCKET_BYTES, person=b"ck-bucket"
    ).digest()


def hash_value(text: str, key: bytes) -> HashedValue | None:
    """``text`` as the store keeps it, or ``None`` when it is too short or too long to register."""
    value = reduced(text)
    if not MIN_VALUE_LENGTH <= len(value) <= MAX_VALUE_LENGTH:
        return None
    return HashedValue(_hash(key, value), len(value), _bucket(key, value[:MIN_VALUE_LENGTH]))


class ValueMatcher:
    """Finds registered values in a normalised text; it answers with counts and offsets only."""

    __slots__ = ("_by_bucket", "_key")
    __ck_never_persist__ = True

    def __init__(self, values: Iterable[HashedValue], key: bytes) -> None:
        self._key = key
        self._by_bucket: dict[bytes, dict[int, set[bytes]]] = {}
        for value in values:
            lengths = self._by_bucket.setdefault(value.bucket, {})
            lengths.setdefault(value.length, set()).add(value.digest)

    def __repr__(self) -> str:
        return "ValueMatcher(<hashes>)"

    def __bool__(self) -> bool:
        return bool(self._by_bucket)

    def scan(self, text: str) -> tuple[int, int]:
        """``(count, first_offset)`` over ``text``, which is already normalised."""
        if not self._by_bucket:
            return 0, -1
        kept = [(at, char) for at, char in enumerate(text) if char.isalnum()]
        compact = "".join(char for _, char in kept)
        places = [at for at, _ in kept]
        count, first = 0, -1
        for start in range(len(compact) - MIN_VALUE_LENGTH + 1):
            lengths = self._by_bucket.get(
                _bucket(self._key, compact[start : start + MIN_VALUE_LENGTH])
            )
            if lengths is None:
                continue
            for length, digests in lengths.items():
                end = start + length
                if end > len(compact) or _hash(self._key, compact[start:end]) not in digests:
                    continue
                if not _stands_alone(text, places[start], places[end - 1], length):
                    continue
                count += 1
                first = places[start] if first < 0 else first
        return count, first


def _stands_alone(text: str, first: int, last: int, length: int) -> bool:
    """Whether the characters from ``first`` to ``last`` are one value, not parts of two words."""
    if last - first + 1 == length:
        return True  # written without a separator
    return _edge(text, first - 1, first) and _edge(text, last, last + 1)


def _edge(text: str, left: int, right: int) -> bool:
    """Whether a word, or a run of letters or of digits, ends between the two neighbours."""
    if left < 0 or right >= len(text) or not (text[left].isalnum() and text[right].isalnum()):
        return True
    kind: Callable[[str], bool] = str.isdigit
    return kind(text[left]) != kind(text[right])
