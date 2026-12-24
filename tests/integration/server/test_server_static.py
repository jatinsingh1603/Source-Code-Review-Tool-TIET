"""The dashboard build served at ``/``: page fallback, a real 404 for assets, exact headers."""

from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.server.app import create_app
from codekavach.server.config import ServerConfig


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    ui = tmp_path / "ui"
    (ui / "assets").mkdir(parents=True)
    (ui / "index.html").write_text("<!doctype html><title>CodeKavach</title>", encoding="utf-8")
    (ui / "favicon.svg").write_text("<svg/>", encoding="utf-8")
    (ui / "assets" / "Page-new.js").write_text("export default 1;", encoding="utf-8")
    config = ServerConfig(data_dir=tmp_path / "data", ui_dir=ui, workers=1)
    with TestClient(create_app(config)) as running:
        yield running


def test_a_missing_asset_is_a_404_not_the_index_page(client: TestClient) -> None:
    assert client.get("/assets/Page-new.js").status_code == 200
    stale = client.get("/assets/Page-old.js")
    assert stale.status_code == 404
    assert not stale.headers["content-type"].startswith("text/html")
    page = client.get("/privacy/policy")
    assert page.status_code == 200
    assert page.headers["content-type"].startswith("text/html")


@pytest.mark.parametrize("path", ["/", "/index.html", "/findings", "/favicon.svg"])
def test_everything_but_a_hashed_asset_is_checked_with_the_server(
    client: TestClient, path: str
) -> None:
    """A browser that kept the index page of the last release would ask for assets now gone."""
    assert client.get(path).headers["cache-control"] == "no-cache"


def test_a_hashed_asset_is_kept_for_good(client: TestClient) -> None:
    found = client.get("/assets/Page-new.js").headers["cache-control"]
    assert found == "public, max-age=31536000, immutable"


@pytest.mark.parametrize("path", ["/", "/index.html", "/findings", "/assets/Page-new.js"])
def test_the_pages_carry_exactly_this_policy(client: TestClient, path: str) -> None:
    headers = client.get(path).headers
    assert headers["content-security-policy"] == (
        "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
        "img-src 'self' data: blob:; connect-src 'self'; frame-src 'self'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["cross-origin-opener-policy"] == "same-origin"


@pytest.mark.parametrize(
    "path",
    ["/../data/server.key", "/%2e%2e/data/server.key", "/assets/%2e%2e/%2e%2e/data/server.key",
     "/assets/..%2f..%2fdata%2fserver.key", "//etc/passwd"],
)  # fmt: skip
def test_no_path_leaves_the_dashboard_folder(client: TestClient, path: str) -> None:
    key = (client.app.state.server.config.data_dir / "server.key").read_text()  # type: ignore[attr-defined]
    answer = client.get(path)
    assert key not in answer.text and "root:" not in answer.text
    assert answer.status_code == 404 or answer.headers["content-type"].startswith("text/html")
