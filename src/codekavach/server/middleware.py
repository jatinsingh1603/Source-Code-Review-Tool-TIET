"""HTTP middleware: request identifiers, security headers, body-size limit.

Owning epic: E32.

API responses get ``Content-Security-Policy: default-src 'none'; frame-ancestors 'none'``,
``X-Content-Type-Options: nosniff``, ``Referrer-Policy: no-referrer``, ``X-Frame-Options: DENY``
and ``Cache-Control: no-store``. The dashboard's static pages and the API documentation page get a
CSP that allows their own scripts and styles only; no policy names another host.

Request bodies above the limit are refused with 413 before they are read; a body sent without
``Content-Length`` (chunked) is counted as it arrives and refused once it passes the same limit.
API requests are rate limited per caller and per client address
(``ServerConfig.api_requests_per_minute``); over the limit the answer is 429 with
``Retry-After``. The ``access_token`` query parameter and the query of a sign-in callback are
redacted from the access log.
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
from starlette.exceptions import HTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from codekavach.server import audit
from codekavach.server.vault_access import PassphraseHeader

API_CSP: Final = "default-src 'none'; frame-ancestors 'none'"
UI_CSP: Final = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "font-src 'self' data:; img-src 'self' data: blob:; connect-src 'self'; "
    "frame-src 'self' blob:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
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


class BodyLimit:
    """Counts the request body as it is read; past ``max_bytes`` the read fails with 413.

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
        seen = 0

        async def counted() -> Message:
            nonlocal seen
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > self.max_bytes:
                    raise HTTPException(status_code=413, detail="request body too large")
            return message

        await self.app(scope, counted, send)


UNLIMITED_PATHS: Final = ("/api/v1/health", "/api/v1/healthz", "/api/v1/readyz")


def _over_limit(request: Request) -> float | None:
    """Seconds to wait when the caller or its address is over the API limit, else ``None``.

    The limit counts API requests only (not the dashboard's static files, the health probes or a
    scan's event stream, which stays open). The caller is keyed by a hash of its bearer token, so
    the token itself is never held by the limiter.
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
    header = request.headers.get("authorization", "")
    token = header[7:].strip() if header.lower().startswith("bearer ") else ""
    token = token or request.query_params.get("access_token", "")
    keys = [f"ip:{request.client.host if request.client else 'unknown'}"]
    if token:
        keys.append("tok:" + hashlib.sha256(token.encode()).hexdigest()[:16])
    waits = [wait for key in keys if (wait := limiter.hit(key)) is not None]
    return max(waits) if waits else None


def install_middleware(app: FastAPI, *, max_body_bytes: int) -> None:
    """Add the middleware to ``app``."""
    app.add_middleware(PassphraseHeader)
    app.add_middleware(BodyLimit, max_bytes=max_body_bytes)

    @app.middleware("http")
    async def security(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        request_id = request.headers.get("x-request-id", "")[:64] or secrets.token_hex(8)
        request.state.request_id = request_id
        audit.begin_request()
        wait = _over_limit(request)
        if wait is not None:
            return JSONResponse(
                {
                    "ok": False,
                    "error": {"code": "rate_limited", "message": "too many requests"},
                    "detail": "too many requests",
                    "request_id": request_id,
                },
                status_code=429,
                headers={"Retry-After": str(int(wait) + 1), "X-Request-ID": request_id},
            )
        length = request.headers.get("content-length")
        if length and length.isdigit() and int(length) > max_body_bytes:
            return JSONResponse(
                {
                    "ok": False,
                    "error": {"code": "body_too_large", "message": "request body too large"},
                    "detail": "request body too large",
                    "request_id": request_id,
                },
                status_code=413,
            )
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
            if (
                "authorization" in request.headers
                or "access_token" in request.query_params
                or "ck_session" in request.cookies
            ):
                headers["Cache-Control"] = "no-store"
            else:
                headers.setdefault("Cache-Control", "no-store")
        else:
            headers.setdefault("Content-Security-Policy", UI_CSP)
        if request.url.scheme == "https":
            headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        return response
