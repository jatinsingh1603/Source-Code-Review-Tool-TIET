"""The FastAPI application: the API under ``/api/v1``, its docs at ``/api/docs``, the UI at ``/``.

Owning epic: E32.

``create_app(config)`` builds the server state (database, workers, event hub), seeds the first
admin and the sample project, and mounts the routers. The built dashboard (``ui/dist``) is served
from ``/`` with a single-page-application fallback; without a build a short page explains how to
make one. CORS is off unless origins are configured, or ``CODEKAVACH_DEV=1`` allows the Vite dev
server.
"""

from base64 import b64encode
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from hashlib import sha256
from pathlib import Path
from typing import Final

from fastapi import APIRouter, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response

from codekavach.core.log import get_logger
from codekavach.integrations.github.app_auth import Signer
from codekavach.server.api_docs import install_api_docs
from codekavach.server.config import ServerConfig
from codekavach.server.errors import error_body, install_handlers
from codekavach.server.github_app import Connect, GitHubApp
from codekavach.server.middleware import install_log_redaction, install_middleware
from codekavach.server.state import ServerState
from codekavach.server.vault_access import HEADER as VAULT_PASSPHRASE_HEADER
from codekavach.server.vault_access import NEW_HEADER as NEW_VAULT_PASSPHRASE_HEADER

_log = get_logger("codekavach.server.app")

API_PREFIX: Final = "/api/v1"
FOREVER: Final = "public, max-age=31536000, immutable"
FRESH: Final = "no-cache"  # kept, but checked with the server at every use
_NO_UI_STYLE: Final = (
    "body{font-family:system-ui,sans-serif;max-width:44rem;margin:4rem auto;padding:0 1rem;"
    "color:#1b2430;line-height:1.5}code{background:#eef1f5;padding:.1rem .3rem;border-radius:4px}"
    "h1{font-size:1.6rem}"
)
NO_UI_CSP: Final = (
    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; style-src "
    f"'sha256-{b64encode(sha256(_NO_UI_STYLE.encode()).digest()).decode()}'"
)
NO_UI_PAGE: Final = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>CodeKavach server</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>{style}</style></head><body>
<h1>CodeKavach API server is running</h1>
<p>The web dashboard has not been built, so only the REST API is available.</p>
<p>Build it with <code>cd ui &amp;&amp; npm ci &amp;&amp; npm run build</code> and restart
<code>codekavach serve</code>, or pass <code>--ui-dir</code>.</p>
<p>API documentation: <a href="/api/docs">/api/docs</a> &middot; health:
<a href="/api/v1/health">/api/v1/health</a></p>
</body></html>""".replace("{style}", _NO_UI_STYLE)


def _api_router() -> APIRouter:
    from codekavach.server.routers import (  # noqa: PLC0415
        admin,
        auth,
        decisions,
        evaluation,
        finding_review,
        findings,
        google_auth,
        me,
        oidc_auth,
        platform,
        privacy,
        project_access,
        projects,
        protected,
        providers,
        sarif,
        scans,
        system,
        webhooks_github,
    )

    router = APIRouter(prefix=API_PREFIX)
    modules = (
        providers,  # first: /providers/definitions/{id} before /providers/{id}/key
        system, platform, privacy, evaluation, auth, google_auth, admin, me, projects, scans,
        findings, finding_review, oidc_auth, sarif, protected, project_access, webhooks_github,
        decisions,
    )  # fmt: skip
    for module in modules:
        router.include_router(module.router)
    return router


def _mount_ui(app: FastAPI, ui_dir: Path | None) -> None:
    root = ui_dir.resolve() if ui_dir is not None and (ui_dir / "index.html").is_file() else None

    @app.get("/{path:path}", include_in_schema=False)
    async def spa(path: str, request: Request) -> Response:
        if path.startswith("api/"):
            return JSONResponse(error_body(request, "not_found", "no such endpoint"), 404)
        if root is None:
            return HTMLResponse(NO_UI_PAGE, headers={"Content-Security-Policy": NO_UI_CSP})
        candidate = (root / path).resolve() if path else root / "index.html"
        if candidate.is_file() and (candidate == root or root in candidate.parents):
            # The build puts a hash of the content in the name of every file below assets/; any
            # other file, the index page first of all, is asked for again after an upgrade.
            lasting = candidate.is_relative_to(root / "assets")
            return FileResponse(candidate, headers={"Cache-Control": FOREVER if lasting else FRESH})
        if path.startswith("assets/"):
            # A tab opened before an upgrade asks for the old build's chunks; answering with
            # index.html (text/html) makes the browser report a MIME error instead of a 404.
            return Response("not found", status_code=404, media_type="text/plain")
        return FileResponse(root / "index.html", headers={"Cache-Control": FRESH})


def create_app(
    config: ServerConfig | None = None,
    *,
    state: ServerState | None = None,
    github_signer: Signer | None = None,
    github_connect: Connect | None = None,
) -> FastAPI:
    """The application for ``config`` (or an existing ``state``, for tests).

    ``github_signer`` signs for the GitHub App in place of ``app_private_key``, so that the key can
    stay in a key management service; ``github_connect`` makes its GitHub clients.
    """
    server = state or ServerState(config or ServerConfig())
    seeded = server.bootstrap()
    github_app = GitHubApp.of(server, signer=github_signer, connect=github_connect)
    _log.info("server_ready", **{key: str(value) for key, value in seeded.items()})

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        install_log_redaction()  # after uvicorn has configured its loggers
        if github_app is not None:
            github_app.start()
        try:
            yield
        finally:
            if github_app is not None:
                github_app.stop()
            server.close()

    app = FastAPI(
        title="CodeKavach API",
        version="1.0",
        description="Privacy-preserving, LLM-assisted secure source code review.",
        docs_url=None,  # install_api_docs serves the bundled copy; FastAPI's pages use a CDN
        redoc_url=None,
        openapi_url=None,  # install_api_docs serves it to signed-in callers
        lifespan=lifespan,
    )
    app.state.server = server
    app.state.github_app = github_app
    install_handlers(app)
    install_log_redaction()
    install_middleware(app, max_upload_bytes=server.config.max_upload_bytes)
    origins = list(server.config.effective_cors_origins())
    if origins:
        if "*" in origins:
            raise ValueError("CORS with credentials cannot allow every origin ('*')")
        app.add_middleware(
            CORSMiddleware,
            allow_origins=origins,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=[
                "Authorization",
                "Content-Type",
                "Last-Event-ID",
                "X-Request-ID",
                "X-CodeKavach-Tenant",
                "X-CSRF-Token",
                VAULT_PASSPHRASE_HEADER,
                NEW_VAULT_PASSPHRASE_HEADER,
            ],
        )
    app.include_router(_api_router())
    install_api_docs(app)
    _mount_ui(app, server.config.ui_dir)
    return app
