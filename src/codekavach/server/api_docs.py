"""The interactive API documentation at ``/api/docs``, served from this server only.

Owning epic: E32.

FastAPI's own documentation pages load Swagger UI and ReDoc from a public CDN: blank without a
network, and otherwise a request to a third party from every reader's browser. This page uses the
copy of Swagger UI bundled in ``static/swagger-ui`` (Apache-2.0) and no inline script, so its
Content-Security-Policy (``middleware.DOCS_CSP``) allows this origin only. ReDoc is not offered:
it would be a second bundle showing the same schema.
"""

from pathlib import Path
from typing import Final

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

DOCS_URL: Final = "/api/docs"
ASSETS_URL: Final = f"{DOCS_URL}/assets"
ASSETS_DIR: Final = Path(__file__).parent / "static" / "swagger-ui"
PAGE: Final = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>CodeKavach API</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="data:,">
<link rel="stylesheet" href="{ASSETS_URL}/swagger-ui.css">
</head><body>
<div id="swagger-ui"></div>
<noscript>This page needs JavaScript; the schema is at /api/openapi.json.</noscript>
<script src="{ASSETS_URL}/swagger-ui-bundle.js"></script>
<script src="{ASSETS_URL}/init.js"></script>
</body></html>"""


def install_api_docs(app: FastAPI) -> None:
    """Serve the documentation page and its bundled assets."""
    app.mount(ASSETS_URL, StaticFiles(directory=ASSETS_DIR), name="api-docs-assets")

    @app.get(DOCS_URL, include_in_schema=False)
    def api_docs() -> HTMLResponse:
        return HTMLResponse(PAGE)
