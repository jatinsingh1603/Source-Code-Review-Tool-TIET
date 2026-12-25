"""API errors and the JSON error body.

Owning epic: E32.

Every error leaves the server as ``{"ok": false, "error": {"code", "message", "hint"},
"detail": message, "request_id"}``: a stable machine code, a human message and never a stack
trace. ``detail`` repeats the message for clients written against FastAPI's default shape.
"""

from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DBAPIError
from starlette.exceptions import HTTPException as StarletteHTTPException

from codekavach.cli.errors import BackendUnavailableError
from codekavach.config.errors import ConfigError
from codekavach.core.log import get_logger
from codekavach.server.auth.sessions import clear_session_cookies
from codekavach.server.db.engine import sqlstate

_log = get_logger("codekavach.server.errors")


class ApiError(Exception):
    """An error with a machine code, a message, an optional hint and an HTTP status."""

    def __init__(
        self,
        status: int,
        code: str,
        message: str,
        hint: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.headers = headers
        self.status = status
        self.code = code
        self.message = message
        self.hint = hint


def not_found(what: str) -> ApiError:
    """A 404 for ``what``."""
    return ApiError(404, "not_found", f"{what} not found")


def error_body(
    request: Request, code: str, message: str, hint: str | None = None
) -> dict[str, Any]:
    """The JSON body of an error; the request id ties it to the server's log."""
    # A name from an archive may hold bytes that are no text; JSON cannot carry them.
    message = message.encode("utf-8", "replace").decode("utf-8")
    return {
        "ok": False,
        "error": {"code": code, "message": message, "hint": hint},
        "detail": message,
        "request_id": getattr(request.state, "request_id", None),
    }


def install_handlers(app: FastAPI) -> None:
    """Register the handlers that turn every error into the JSON body above."""

    @app.exception_handler(ApiError)
    async def _api_error(request: Request, error: ApiError) -> JSONResponse:
        headers = dict(error.headers or {})
        if error.status == 401:
            headers["WWW-Authenticate"] = "Bearer"
        response = JSONResponse(
            error_body(request, error.code, error.message, error.hint),
            status_code=error.status,
            headers=headers,
        )
        if error.code == "invalid_token" and "authorization" not in request.headers:
            clear_session_cookies(response)  # they open nothing any more
        return response

    @app.exception_handler(BackendUnavailableError)
    async def _backend(request: Request, error: BackendUnavailableError) -> JSONResponse:
        # An installation without the code of a feature answers 501, not an empty success.
        return JSONResponse(
            error_body(request, "backend_unavailable", error.message, error.hint), status_code=501
        )

    @app.exception_handler(ConfigError)
    async def _config(request: Request, error: ConfigError) -> JSONResponse:
        # The message names settings and data files of the release, never a value or a path.
        issue = error.issues[0]
        _log.error("request_failed_on_configuration", code=issue.code.value, path=request.url.path)
        return JSONResponse(
            error_body(request, "configuration_invalid", issue.message, issue.hint), status_code=500
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, error: StarletteHTTPException) -> JSONResponse:
        code = {404: "not_found", 405: "method_not_allowed"}.get(error.status_code, "http_error")
        return JSONResponse(
            error_body(request, code, str(error.detail)),
            status_code=error.status_code,
            headers=getattr(error, "headers", None),
        )

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, error: RequestValidationError) -> JSONResponse:
        problems = [
            f"{'.'.join(str(part) for part in item.get('loc', ()))}: {item.get('msg', '')}"
            for item in error.errors()
        ]
        return JSONResponse(
            error_body(request, "validation_error", "; ".join(problems) or "invalid request"),
            status_code=422,
        )

    @app.exception_handler(DBAPIError)
    async def _database(request: Request, error: DBAPIError) -> JSONResponse:
        # Class 22 is PostgreSQL refusing the value itself: a NUL character, a number or a text
        # too large for its column. SQLite takes them all. Anything else is the server's fault.
        if not (sqlstate(error) or "").startswith("22"):
            raise error
        return JSONResponse(
            error_body(request, "value_refused", "the database cannot store or compare a value "
                       "of this request", "leave out control characters and very long values"),
            status_code=400,
        )  # fmt: skip

    @app.exception_handler(Exception)
    async def _unexpected(request: Request, error: Exception) -> JSONResponse:
        from codekavach.privacy.egress.ledger import LedgerKeyError  # noqa: PLC0415
        from codekavach.privacy.vault.errors import VaultKeyError  # noqa: PLC0415

        if isinstance(error, LedgerKeyError | VaultKeyError):
            _log.warning("api_key_mismatch", error_type=type(error).__name__, path=request.url.path)
            return JSONResponse(
                error_body(
                    request,
                    "vault_key_mismatch",
                    "This scan's stored payloads are encrypted with another vault key, "
                    "so they cannot be shown.",
                    "The vault passphrase or key changed since the scan ran, or the "
                    "key-management service refused. Restore the old "
                    "CODEKAVACH_VAULT_PASSPHRASE or key, or run the scan again.",
                ),
                status_code=409,
            )
        _log.error("api_unhandled_error", error_type=type(error).__name__, path=request.url.path)
        return JSONResponse(
            error_body(request, "internal_error", "internal server error"), status_code=500
        )
