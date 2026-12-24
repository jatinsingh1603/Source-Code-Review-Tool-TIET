"""Password hashing with scrypt from the standard library.

Owning epic: E32.

The stored form is ``scrypt$<n>$<r>$<p>$<salt hex>$<hash hex>``, so parameters can be raised later
and ``needs_rehash`` tells when a stored hash is weaker than the current parameters. Verification
uses ``hmac.compare_digest``. ``DUMMY_HASH`` lets the login route spend the same time on an
unknown user as on a wrong password.

``FORMER_DEFAULT_PASSWORD`` was the documented first admin password of earlier releases. It is
public, so no account may have it: the server refuses it wherever a password is set and replaces it
where an older installation still uses it.
"""

import hashlib
import hmac
import secrets
import threading
from typing import Final

# One of the equivalent settings of the OWASP password storage guidance. It takes 32 MiB for each
# sign-in where N=2**17 with P=1 takes 128, so sign-ins at the same time do not exhaust the memory.
N: Final = 2**15
R: Final = 8
P: Final = 3
MAX_N: Final = 2**17
MAX_R: Final = 16
MAX_P: Final = 8
MAX_MEMORY: Final = 256 * 1024 * 1024  # OpenSSL needs a little more than the 128 * N * r of scrypt
DKLEN: Final = 32
SALT_BYTES: Final = 16
PREFIX: Final = "scrypt"
MIN_PASSWORD_LENGTH: Final = 10
MAX_PASSWORD_LENGTH: Final = 256  # what a sign-in request may carry
FORMER_DEFAULT_PASSWORD: Final = "kavach-admin"  # noqa: S105 - public, refused everywhere


_AT_ONCE: Final = threading.BoundedSemaphore(4)
"""Hashes computed at the same time: a flood of sign-ins waits instead of taking all memory."""


def _derive(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    with _AT_ONCE:
        return hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=DKLEN, maxmem=MAX_MEMORY
        )


def hash_password(password: str) -> str:
    """The storable hash of ``password`` with a fresh random salt."""
    salt = secrets.token_bytes(SALT_BYTES)
    digest = _derive(password, salt, N, R, P)
    return f"{PREFIX}${N}${R}${P}${salt.hex()}${digest.hex()}"


def _within_bounds(n: int, r: int, p: int) -> bool:
    """Whether a stored hash asks for no more work than any version of this module would.

    The parameters come from the database. Unchecked, one changed row would let each sign-in
    attempt take as much memory and time as somebody writes into it.
    """
    return 0 < n <= MAX_N and 0 < r <= MAX_R and 0 < p <= MAX_P and 128 * n * r <= MAX_MEMORY // 2


def verify_password(password: str, stored: str) -> bool:
    """Whether ``password`` matches ``stored``; a malformed or costlier hash never matches."""
    try:
        prefix, n, r, p, salt, digest = stored.split("$")
        if prefix != PREFIX:
            return False
        if not _within_bounds(int(n), int(r), int(p)):
            return False
        candidate = _derive(password, bytes.fromhex(salt), int(n), int(r), int(p))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(candidate, bytes.fromhex(digest))


def typed_password(raw: str) -> str:
    """``raw`` as a sign-in request delivers it: the API drops spaces at either end.

    A password from a variable, a file or standard input goes through this too. Stored with the
    space that a line in ``.env`` ended in, it could never be entered.
    """
    return raw.strip()


def password_problem(password: str, *, minimum: int = MIN_PASSWORD_LENGTH) -> str | None:
    """Why ``password`` cannot be an account's password, in words without the value, or ``None``."""
    if len(password) < minimum:
        return f"needs at least {minimum} characters"
    if len(password) > MAX_PASSWORD_LENGTH:
        return f"has more than {MAX_PASSWORD_LENGTH} characters"
    try:
        password.encode("utf-8")
    except UnicodeEncodeError:  # bytes of a variable that were not UTF-8
        return "is not valid UTF-8 text"
    if password.strip().lower() == FORMER_DEFAULT_PASSWORD:
        return "is the published default of earlier releases; choose another one"
    return None


def generate_password() -> str:
    """A random password of 24 URL-safe characters (144 bits)."""
    return secrets.token_urlsafe(18)


def needs_rehash(stored: str) -> bool:
    """Whether ``stored`` was made with other parameters than the current ones."""
    parts = stored.split("$")
    return len(parts) != 6 or parts[:4] != [PREFIX, str(N), str(R), str(P)]


DUMMY_HASH: Final = hash_password(secrets.token_hex(8))
