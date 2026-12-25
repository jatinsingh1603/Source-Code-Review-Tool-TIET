"""Render the REST API page of the documentation site from the OpenAPI document (E41-01).

The document comes from, in order:

1. the server application itself, built in a scratch directory exactly as
   ``codekavach serve --print-openapi`` does, when the ``server`` extra is installed;
2. an exported copy at ``docs/reference/openapi.json``;
3. neither: the page is a short placeholder that carries the date it was generated, so a stale
   one is visible, and names the owning epic.

A document gives a page that lists every operation and links the raw JSON, which the hook writes
next to it. No case fails the strict build: a placeholder is a legitimate state, a broken link is
not.
"""

import json
import tempfile
from datetime import date
from pathlib import Path
from typing import Any, Final

OWNING_EPIC: Final = "E32 (REST API server, issue #268)"
METHODS: Final = ("get", "put", "post", "delete", "patch", "head", "options")


def _cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def render_document(document: dict[str, Any], *, link: str) -> str:
    """The page for a present OpenAPI document."""
    info = document.get("info", {})
    title = info.get("title", "CodeKavach API")
    version = info.get("version", "unknown")
    lines = [
        "# OpenAPI document",
        "",
        f"Operations of **{_cell(title)}** version `{_cell(version)}`, rendered from the "
        f"[served OpenAPI document]({link}) at build time. How to run and secure the server is in "
        "the [REST API reference](rest-api.md).",
        "",
        "| Method | Path | Summary |",
        "|--------|------|---------|",
    ]
    for path, operations in sorted(document.get("paths", {}).items()):
        for method in METHODS:
            operation = operations.get(method) if isinstance(operations, dict) else None
            if isinstance(operation, dict):
                summary = operation.get("summary") or operation.get("operationId") or ""
                lines.append(f"| `{method.upper()}` | `{_cell(path)}` | {_cell(summary)} |")
    return "\n".join(lines) + "\n"


def render_placeholder(today: date) -> str:
    """The page when no OpenAPI document has been exported."""
    return "\n".join(
        [
            "# OpenAPI document",
            "",
            f"Placeholder generated on {today.isoformat()}: no exported OpenAPI document was "
            "found at `docs/reference/openapi.json` when this site was built.",
            "",
            f"The document is owned by {OWNING_EPIC}. A running server serves it at "
            "`/api/openapi.json`; to publish it here, export it with "
            "`codekavach serve --print-openapi > docs/reference/openapi.json` and rebuild. "
            "Until then the [REST API reference](rest-api.md) describes the endpoints.",
            "",
        ]
    )


def export_document() -> dict[str, Any] | None:
    """The OpenAPI document of the server application, or ``None`` without the server extra."""
    try:
        from codekavach.server.app import create_app  # noqa: PLC0415 - optional extra
        from codekavach.server.config import ServerConfig  # noqa: PLC0415 - optional extra
    except ImportError:
        return None
    with tempfile.TemporaryDirectory() as scratch:
        app = create_app(
            ServerConfig(data_dir=Path(scratch), seed=False, workers=1, database_url=None)
        )
        document: dict[str, Any] = app.openapi()
    return document


def load_document(openapi: Path) -> dict[str, Any] | None:
    """The exported document at ``openapi``, or ``None`` when there is none."""
    if not openapi.is_file():
        return None
    document = json.loads(openapi.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise ValueError(f"{openapi}: not a JSON object")
    return document


def render(document: dict[str, Any] | None, today: date, *, link: str = "openapi.json") -> str:
    """The REST API page: the operations of ``document``, or the placeholder without one."""
    if document is None:
        return render_placeholder(today)
    return render_document(document, link=link)
