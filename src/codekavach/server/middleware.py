"""HTTP middleware: request identifiers, security headers, body-size limit.

Owning epic: E32.

API responses get ``Content-Security-Policy: default-src 'none'; frame-ancestors 'none'``,
``X-Content-Type-Options: nosniff``, ``Referrer-Policy: no-referrer``, ``X-Frame-Options: DENY``
and ``Cache-Control: no-store``. The dashboard's static pages and the API documentation page get a
CSP that allows their own scripts and styles only; no policy names another host.

Request bodies above the limit are refused with 413 before they are read; a body sent without
``Content-Length`` (chunked) is counted as it arrives and refused once it passes the same limit.
The limit is ``MAX_JSON_BYTES``; only the routes that take a file (``UPLOAD_PATH``) accept a body
as large as the upload limit, and the list of values to protect one of ``MAX_VALUES_BYTES``. Both
only from a caller who is signed in, because a file is stored before the route's own checks run.
A delivery to the GitHub App, which GitHub signs, may have ``MAX_WEBHOOK_BYTES``.
API requests are rate limited per caller and per client address
(``ServerConfig.api_requests_per_minute``); over the limit the answer is 429 with
``Retry-After``. The query of a sign-in callback is redacted from the access log, and so is an
``access_token`` parameter: the server accepts none, but a client may still send one.
"""

import hashlib
import logging
import re
import secrets
from collections.abc import Awaitable, Callable
from typing import Final
from urllib.parse import unquote

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from codekavach.server import audit
from codekavach.server.auth.dependencies import bearer_token, client_of
from codekavach.server.auth.sessions import SESSION_COOKIE, session_token
from codekavach.server.auth.throttle import source_of
from codekavach.server.auth.tokens import authenticate_token
from codekavach.server.errors import error_body
from codekavach.server.vault_access import PassphraseHeader

API_CSP: Final = "default-src 'none'; frame-ancestors 'none'"
UI_CSP: Final = (
    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
    "img-src 'self' data: blob:; connect-src 'self'; frame-src 'self'; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)
# The API documentation page: its own bundled script, the schema of this server, nothing else.
# Swagger UI sets style attributes from script and draws its icons from data: URLs.
DOCS_CSP: Final = (
    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
    "form-action 'none'"
)
DOCS_PATH: Final = "/api/docs"


_TOKEN_PARAM: Final = re.compile(r"(?i)(access_token=)[^&\s\"]*")
_PARAM_ENDS: Final = re.compile(r"([?&\s\"])")
# Every sign-in callback (/auth/<provider>/callback) carries the one-time code and the state. The
# rule names no provider, so a provider added later is covered from its first request.
_SSO_CALLBACK: Final = re.compile(r"(?i)(/auth/[^/?\s\"]+/callback/?\?)[^\s\"]*")
ACCESS_LOGGER: Final = "uvicorn.access"


def redact_token(text: str) -> str:
    """``text`` without ``access_token`` values and without a sign-in callback's query."""
    text = _TOKEN_PARAM.sub(r"\1[redacted]", text)
    if "%" in text:
        # The server decodes a name before it reads it, so "access%5Ftoken" carries a token too.
        text = "".join(_without_encoded_token(part) for part in _PARAM_ENDS.split(text))
    return _SSO_CALLBACK.sub(r"\1[redacted]", text)


def _without_encoded_token(part: str) -> str:
    name, equals, _value = part.partition("=")
    if equals and "%" in name and unquote(name).lower() == "access_token":
        return f"{name}=[redacted]"
    return part


class TokenRedactor(logging.Filter):
    """Keeps ``?access_token=`` bearer tokens and sign-in callback queries out of the access log."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Redact the record in place; never drops it."""
        if isinstance(record.args, tuple):
            record.args = tuple(
                redact_token(arg) if isinstance(arg, str) else arg for arg in record.args
            )
        if isinstance(record.msg, str):
            record.msg = redact_token(record.msg)
        return True


def install_log_redaction() -> None:
    """Add the token redactor to the access logger (once)."""
    logger = logging.getLogger(ACCESS_LOGGER)  # noqa: TID251 - uvicorn's stdlib logger
    if not any(isinstance(item, TokenRedactor) for item in logger.filters):
        logger.addFilter(TokenRedactor())


MAX_JSON_BYTES: Final = 1024 * 1024
FORM_ALLOWANCE: Final = 1024 * 1024  # what the form around an uploaded file may add
UPLOAD_PATH: Final = re.compile(r"/api/v1/projects/[^/]+/(?:upload|sarif)/?")
# A list of up to 50,000 values to protect (``ProtectValuesBody``) is JSON, but not a small one.
VALUES_PATH: Final = re.compile(r"/api/v1/projects/[^/]+/protected/values/?")
MAX_VALUES_BYTES: Final = 8 * 1024 * 1024
WEBHOOK_PATH: Final = "/api/v1/webhooks/github"
MAX_WEBHOOK_BYTES: Final = 5 * 1024 * 1024
"""A push of many commits to a repository of the GitHub App. GitHub cannot sign in, so this holds
only while an App is configured, and the route checks the signature before it parses anything."""


class BodyLimit:
    """Counts the request body as it is read; past the limit the read fails with 413.

    The limit is the one the ``security`` middleware chose for the path, else ``max_bytes``.

    The ``Content-Length`` check below cannot see a chunked body, which carries no length.
    """

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Hand the application a ``receive`` that enforces the limit."""
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        limit = scope.get("state", {}).get("max_body_bytes", self.max_bytes)
        seen = 0

        async def counted() -> Message:
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > limit:
                    raise HTTPException(status_code=413, detail="request body too large")
            return message

        await self.app(scope, counted, send)


UNLIMITED_PATHS: Final = ("/api/v1/health", "/api/v1/healthz", "/api/v1/readyz")


def _over_limit(request: Request) -> float | None:
    """Seconds to wait when the caller or its address is over the API limit, else ``None``.

    The limit counts API requests only (not the dashboard's static files, the health probes or a
    scan's event stream, which stays open). The caller is keyed by a hash of its bearer token or
    session cookie, so the token itself is never held by the limiter.
    """
    path = request.url.path
    server = getattr(request.app.state, "server", None)
    limiter = getattr(server, "api_limiter", None)
    config = getattr(server, "config", None)
    if (
        limiter is None
        or not getattr(config, "api_requests_per_minute", 0)
        or not path.startswith("/api/")
        or path.startswith(UNLIMITED_PATHS)
        or path.endswith("/events")
    ):
        return None
    token = bearer_token(request) or session_token(request)
    keys = [f"ip:{source_of(client_of(request))}"]
    if token:
        keys.append("tok:" + hashlib.sha256(token.encode()).hexdigest()[:16])
    waits = [wait for key in keys if (wait := limiter.hit(key)) is not None]
    return max(waits) if waits else None


def _signed_in(request: Request) -> bool:
    """Whether the request carries a valid token; its rights are checked by the route."""
    token = bearer_token(request) or session_token(request)
    if token is None:
        return False
    with request.app.state.server.db.transaction() as session:
        return authenticate_token(session, token) is not None


def _body_limit(request: Request, max_upload_bytes: int) -> int:
    """The largest body this route accepts; past ``MAX_JSON_BYTES`` only from a signed-in caller."""
    if request.method == "POST" and UPLOAD_PATH.fullmatch(request.url.path):
        return max_upload_bytes + FORM_ALLOWANCE
    if request.method == "POST" and VALUES_PATH.fullmatch(request.url.path):
        return MAX_VALUES_BYTES
    if _from_github(request):
        return MAX_WEBHOOK_BYTES
    return MAX_JSON_BYTES


def _from_github(request: Request) -> bool:
    """Whether the request may be a delivery to the GitHub App of this server."""
    app = getattr(request.app.state, "github_app", None)
    return app is not None and (request.method, request.url.path) == ("POST", WEBHOOK_PATH)


def _refused(
    request: Request, status: int, code: str, message: str, headers: dict[str, str] | None = None
) -> JSONResponse:
    """An answer that is sent instead of calling the application."""
    return JSONResponse(
        error_body(request, code, message),
        status_code=status,
        headers={"X-Request-ID": request.state.request_id, "Cache-Control": "no-store",
                 "X-Content-Type-Options": "nosniff", **(headers or {})},
    )  # fmt: skip


def install_middleware(app: FastAPI, *, max_upload_bytes: int) -> None:
    """Add the middleware to ``app``."""
    app.add_middleware(PassphraseHeader)
    app.add_middleware(PassphraseHeader, new=True)
    app.add_middleware(BodyLimit, max_bytes=MAX_JSON_BYTES)

    @app.middleware("http")
    async def security(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        request_id = request.headers.get("x-request-id", "")[:64] or secrets.token_hex(8)
        request.state.request_id = request_id
        audit.begin_request()
        wait = _over_limit(request)
        if wait is not None:
            return _refused(request, 429, "rate_limited", "too many requests",
                            {"Retry-After": str(int(wait) + 1)})  # fmt: skip
        limit = _body_limit(request, max_upload_bytes)
        if (
            limit > MAX_JSON_BYTES
            and not _from_github(request)
            and not await run_in_threadpool(_signed_in, request)
        ):
            return _refused(request, 401, "unauthenticated", "authentication required",
                            {"WWW-Authenticate": "Bearer"})  # fmt: skip
        request.state.max_body_bytes = limit
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > limit:
            return _refused(request, 413, "body_too_large", "request body too large")
        response = await call_next(request)
        path = request.url.path
        headers = response.headers
        headers["X-Request-ID"] = request_id
        headers.setdefault("X-Content-Type-Options", "nosniff")
        headers.setdefault("Referrer-Policy", "no-referrer")
        headers.setdefault("X-Frame-Options", "DENY")
        headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if path == DOCS_PATH or path.startswith(f"{DOCS_PATH}/"):
            headers.setdefault("Content-Security-Policy", DOCS_CSP)
        elif path.startswith("/api/"):
            headers.setdefault("Content-Security-Policy", API_CSP)
            if "authorization" in request.headers or SESSION_COOKIE in request.cookies:
                headers["Cache-Control"] = "no-store"
            else:
                headers.setdefault("Cache-Control", "no-store")
        else:
            headers.setdefault("Content-Security-Policy", UI_CSP)
        if request.url.scheme == "https":
            headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        return response
