"""Per-request delimiters that fence the client material, and datamarking (E24-01).

Owning epic: E24.

Spotlighting marks where untrusted material starts so that the model can tell it from the rubric.
Every request gets a fresh nonce of 128 bits from a cryptographically secure source (never the
scan salt, never vault material), and the delimiter is built from it: ``=====CK-<nonce>=====``
opens the material and ``=====/CK-<nonce>=====`` closes it. A delimiter is only useful if the
material cannot contain it, so ``choose_delimiters`` checks the material first: on a collision it
draws a new nonce once, and if that collides as well it refuses with ``BoundaryForgery`` (code
``boundary_forgery``) rather than send bytes whose boundary is ambiguous. With 128 random bits a
real collision means the material was built to match, which is itself worth refusing.

``datamark`` is the second spotlighting mode: it prefixes every line of a text with a short mark
derived from the nonce, so that text the model reads as instructions carries the mark of data on
every line. It is applied only to text CodeKavach produced (extra context and earlier answers),
never to the payload itself, whose exact bytes the egress guard hashes and the ledger records; it
runs only when ``llm.defence.datamark`` is on.
"""

from collections.abc import Iterable
from random import SystemRandom
from typing import Final

from codekavach.core.models.base import KavachModel

NONCE_BYTES: Final = 16
BOUNDARY_FORGERY: Final = "boundary_forgery"
_ATTEMPTS: Final = 2


class BoundaryForgery(ValueError):  # noqa: N818 - a refusal, named for what the material did
    """The material contains the delimiter even after one regeneration."""

    def __init__(self) -> None:
        super().__init__(BOUNDARY_FORGERY)
        self.code = BOUNDARY_FORGERY


class Delimiters(KavachModel):
    """The opening and closing markers for one request, and the nonce they are built from."""

    open: str
    close: str
    nonce: str


def make_delimiters(*, rng: SystemRandom | None = None) -> Delimiters:
    """A fresh pair of delimiters around a 128-bit nonce from the operating system's source."""
    bits = NONCE_BYTES * 8
    nonce = f"{(rng or SystemRandom()).getrandbits(bits):0{bits // 4}x}"
    return Delimiters(open=f"=====CK-{nonce}=====", close=f"=====/CK-{nonce}=====", nonce=nonce)


def collides(delimiters: Delimiters, parts: Iterable[str]) -> bool:
    """True when any of ``parts`` contains the opening or the closing marker."""
    return any(delimiters.open in part or delimiters.close in part for part in parts)


def choose_delimiters(parts: Iterable[str], *, rng: SystemRandom | None = None) -> Delimiters:
    """Delimiters that occur in none of ``parts``, regenerated once on a collision.

    Raises:
        BoundaryForgery: the second pair collides as well.
    """
    material = tuple(parts)
    for _ in range(_ATTEMPTS):
        delimiters = make_delimiters(rng=rng)
        if not collides(delimiters, material):
            return delimiters
    raise BoundaryForgery


def wrap_payload(text: str, delimiters: Delimiters) -> str:
    """``text`` between the opening and the closing marker, each on its own line."""
    body = text if text.endswith("\n") or not text else text + "\n"
    return f"{delimiters.open}\n{body}{delimiters.close}\n"


def datamark(text: str, delimiters: Delimiters) -> str:
    """Every line of ``text`` prefixed with a mark derived from the nonce."""
    mark = f"^{delimiters.nonce[:8]}^ "
    return "".join(mark + line for line in text.splitlines(keepends=True))
