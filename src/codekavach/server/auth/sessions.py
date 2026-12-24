"""Browser sessions in an ``httponly`` cookie, with a double-submit CSRF token.

Owning epic: E32.

A password or single-sign-on login sets two cookies: ``ck_session`` (the session token;
``httponly``, ``samesite=lax``, ``secure`` over https) and ``ck_csrf`` (a value the dashboard can
read, computed from the token, so that it opens nothing and belongs to this session only). Both end
with the browser, unless the user asked to stay signed in; they then last as long as the token. A
request that has no ``Authorization`` header is authenticated by the session cookie; when it changes
state (any method but GET, HEAD and OPTIONS) it must also send ``X-CSRF-Token`` with the value for
its session, which another site cannot read, or it is refused with ``403 csrf_failed``. A cookie
that somebody else managed to set, from a neighbouring host name for example, is therefore of no use.
The session is the same server-side token as a bearer login, so it expires and is revoked the
same way: a role change or a revocation ends it at once, and logout clears both cookies.
"""

import hashlib
import hmac
import os
from typing import Final

from fastapi import Request, Response

PUBLIC_URL_ENV: Final = "CODEKAVACH_PUBLIC_URL"
SESSION_COOKIE: Final = "ck_session"
CSRF_COOKIE: Final = "ck_csrf"
CSRF_HEADER: Final = "x-csrf-token"
SAFE_METHODS: Final = frozenset({"GET", "HEAD", "OPTIONS"})


def csrf_for(token: str) -> str:
    """The CSRF value of the session ``token``; the token cannot be computed from it."""
    return hashlib.sha256(b"codekavach csrf\0" + token.encode("utf-8")).hexdigest()[:43]


def set_session_cookies(
    response: Response, token: str, *, secure: bool, ttl_seconds: int | None = None
) -> None:
    """Set the session and CSRF cookies on ``response``.

    Without ``ttl_seconds`` they end with the browser; the token itself expires on the server.
    """
    response.set_cookie(
        SESSION_COOKIE, token, max_age=ttl_seconds, path="/", httponly=True, samesite="lax",
        secure=secure,
    )  # fmt: skip
    response.set_cookie(
        CSRF_COOKIE, csrf_for(token), max_age=ttl_seconds, path="/", httponly=False,
        samesite="lax", secure=secure,
    )  # fmt: skip


def renew_csrf_cookie(request: Request, response: Response) -> None:
    """Give a cookie session of an earlier release the CSRF value this one expects."""
    token = session_token(request)
    if token is None or request.cookies.get(CSRF_COOKIE) == csrf_for(token):
        return
    response.set_cookie(
        CSRF_COOKIE, csrf_for(token), path="/", httponly=False, samesite="lax",
        secure=is_secure(request),
    )  # fmt: skip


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
    token = session_token(request)
    return token is not None and hmac.compare_digest(sent.encode(), csrf_for(token).encode())


def is_secure(request: Request) -> bool:
    """Whether people reach the server over https (so the cookies are marked ``secure``).

    Behind a proxy the request itself is plain http; the address the operator gave says it then.
    """
    public = os.environ.get(PUBLIC_URL_ENV, "").strip().lower()
    return request.url.scheme == "https" or public.startswith("https://")
