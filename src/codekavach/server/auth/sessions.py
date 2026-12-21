"""Browser sessions in an ``httponly`` cookie, with a double-submit CSRF token.

Owning epic: E32.

A password or single-sign-on login sets two cookies besides returning the bearer token:
``ck_session`` (the session token; ``httponly``, ``samesite=lax``, ``secure`` over https, the
token's lifetime) and ``ck_csrf`` (a random value the dashboard can read). A request that has no
``Authorization`` header is authenticated by the session cookie; when it changes state (any
method but GET, HEAD and OPTIONS) it must also send ``X-CSRF-Token`` equal to the ``ck_csrf``
cookie, which another site can neither read nor set, or it is refused with ``403 csrf_failed``.
The session is the same server-side token as a bearer login, so it expires and is revoked the
same way: a role change or a revocation ends it at once, and logout clears both cookies.
"""

import hmac
import secrets
from typing import Final

from fastapi import Request, Response

SESSION_COOKIE: Final = "ck_session"
CSRF_COOKIE: Final = "ck_csrf"
CSRF_HEADER: Final = "x-csrf-token"
SAFE_METHODS: Final = frozenset({"GET", "HEAD", "OPTIONS"})


def set_session_cookies(response: Response, token: str, *, ttl_seconds: int, secure: bool) -> str:
    """Set the session and CSRF cookies on ``response``; returns the CSRF value."""
    csrf = secrets.token_urlsafe(24)
    response.set_cookie(
        SESSION_COOKIE, token, max_age=ttl_seconds, path="/", httponly=True, samesite="lax",
        secure=secure,
    )  # fmt: skip
    response.set_cookie(
        CSRF_COOKIE, csrf, max_age=ttl_seconds, path="/", httponly=False, samesite="lax",
        secure=secure,
    )  # fmt: skip
    return csrf


def clear_session_cookies(response: Response) -> None:
    """Remove both cookies."""
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")


def session_token(request: Request) -> str | None:
    """The session cookie's token, or ``None``."""
    return request.cookies.get(SESSION_COOKIE) or None


def csrf_ok(request: Request) -> bool:
    """Whether a cookie-authenticated request may proceed: safe method, or matching CSRF token."""
    if request.method.upper() in SAFE_METHODS:
        return True
    sent = request.headers.get(CSRF_HEADER, "")
    expected = request.cookies.get(CSRF_COOKIE, "")
    return bool(sent and expected) and hmac.compare_digest(sent.encode(), expected.encode())


def is_secure(request: Request) -> bool:
    """Whether the request came over https (so the cookies are marked ``secure``)."""
    return request.url.scheme == "https"
