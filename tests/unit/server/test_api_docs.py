"""``/api/docs`` works with no network: bundled assets, a strict CSP and no external reference."""

import base64
import hashlib
import importlib.util
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.server.api_docs import ASSETS_DIR, PAGE
from codekavach.server.app import NO_UI_CSP, NO_UI_PAGE, create_app
from codekavach.server.config import ServerConfig
from codekavach.server.middleware import API_CSP, DOCS_CSP, UI_CSP
from tests.support.server import ADMIN, ADMIN_PASSWORD

ROOT = Path(__file__).resolve().parents[3]
# swagger-ui-dist 5.36.0, as published on npm: a changed byte must be a deliberate update.
PINNED = {
    "swagger-ui-bundle.js": "b164c5a22535e40dae08c00271674a67e437ec195098c55fcedf8ffac7ac3c88",
    "swagger-ui.css": "7eb9f5a125e4bc9b3f0b71869b66d1a3d7c501f972f53d44ef91c2ae6c5bda5e",
}
ABSOLUTE = re.compile(r"(?:https?:)?//[a-z0-9.-]+\.[a-z]{2,}", re.IGNORECASE)


def _scanner() -> ModuleType:
    """The external-request scan that also guards the documentation site."""
    path = ROOT / "tools" / "docs" / "assets.py"
    spec = importlib.util.spec_from_file_location("docs_assets", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["docs_assets"] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def client(tmp_path_factory: pytest.TempPathFactory) -> Iterator[TestClient]:
    data = tmp_path_factory.mktemp("docs-data")
    config = ServerConfig(data_dir=data, ui_dir=None, workers=1, seed=False,
                          admin_password=ADMIN_PASSWORD, force_password_change=False)  # fmt: skip
    with TestClient(create_app(config)) as running:
        yield running


def test_the_page_names_no_other_host_and_its_assets_answer(client: TestClient) -> None:
    page = client.get("/api/docs")
    assert page.status_code == 200
    assert ABSOLUTE.findall(page.text) == []
    assets = re.findall(r'(?:src|href)="(/[^"]+)"', page.text)
    assert len(assets) == 3
    for url in assets:
        response = client.get(url)
        assert response.status_code == 200, url
        assert response.headers["content-type"].split(";")[0] in {
            "text/css", "text/javascript", "application/javascript",
        }  # fmt: skip


def test_the_external_request_scan_covers_the_page_and_the_bundle() -> None:
    scanner = _scanner()
    assert scanner.scan_text("docs.html", PAGE) == []
    assert scanner.scan_site(ASSETS_DIR) == []


def test_the_bundled_files_are_the_published_ones_with_their_licence() -> None:
    for name, digest in PINNED.items():
        assert hashlib.sha256((ASSETS_DIR / name).read_bytes()).hexdigest() == digest, name
    assert "Apache License" in (ASSETS_DIR / "LICENSE").read_text(encoding="utf-8")
    assert "SmartBear" in (ASSETS_DIR / "NOTICE").read_text(encoding="utf-8")


def test_every_page_of_the_server_has_a_policy_that_names_only_this_origin(
    client: TestClient,
) -> None:
    assert client.get("/api/docs").headers["content-security-policy"] == DOCS_CSP
    assert client.get("/api/openapi.json").headers["content-security-policy"] == API_CSP
    assert client.get("/").headers["content-security-policy"] == NO_UI_CSP
    for policy in (UI_CSP, DOCS_CSP):
        directives = {}
        for part in policy.split(";"):
            name, *sources = part.split()
            directives[name] = sources
            assert set(sources) <= {"'self'", "'none'", "'unsafe-inline'", "data:", "blob:"}, part
        assert directives["script-src"] == ["'self'"]


def test_the_schema_is_for_signed_in_people(client: TestClient) -> None:
    client.cookies.clear()
    assert client.get("/api/openapi.json").status_code == 401
    assert client.post("/api/v1/auth/login", json=ADMIN).status_code == 200
    schema = client.get("/api/openapi.json")  # with the session cookie, as the page asks for it
    assert schema.status_code == 200 and "/api/v1/projects" in schema.json()["paths"]
    client.cookies.clear()


def test_redoc_is_gone_rather_than_loaded_from_a_cdn(client: TestClient) -> None:
    assert client.get("/api/redoc").status_code == 404
    assert client.get("/api/docs/oauth2-redirect").status_code == 404


def test_the_page_without_a_dashboard_may_use_its_own_style_only() -> None:
    style = NO_UI_PAGE.split("<style>")[1].split("</style>")[0]
    digest = base64.b64encode(hashlib.sha256(style.encode()).digest()).decode()
    assert f"style-src 'sha256-{digest}'" in NO_UI_CSP and "unsafe" not in NO_UI_CSP
