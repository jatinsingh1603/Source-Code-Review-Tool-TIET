"""The access-control map of a scan over HTTP (E17)."""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.server.app import create_app
from codekavach.server.config import ServerConfig
from tests.support.server import ADMIN_PASSWORD

API = "/api/v1"
SOURCE = """\
from flask import Flask
from flask_login import login_required

app = Flask(__name__)


@app.get("/crates")
@login_required
def crates():
    return "[]"


@app.post("/crates")
def add():
    return "ok"
"""


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    config = ServerConfig(
        data_dir=tmp_path / "data", ui_dir=None, workers=1, admin_password=ADMIN_PASSWORD,
        force_password_change=False,
    )  # fmt: skip
    with TestClient(create_app(config)) as opened:
        login = {"username": "admin", "password": ADMIN_PASSWORD}
        token = opened.post(f"{API}/auth/login", json=login).json()["token"]
        opened.headers["Authorization"] = f"Bearer {token}"
        yield opened


def test_a_scan_shows_every_route_and_what_guards_it(client: TestClient, tmp_path: Path) -> None:
    root = tmp_path / "shop"
    root.mkdir()
    (root / "web.py").write_text(SOURCE, encoding="utf-8")
    body = {"name": "Shop", "source": {"type": "path", "path": str(root)}}
    project = client.post(f"{API}/projects", json=body).json()["id"]
    state: Any = client.app.state.server  # type: ignore[attr-defined]
    chosen = {"provider": "mock", "privacy_level": "L3", "send": True}
    scan_id = client.post(f"{API}/projects/{project}/scans", json=chosen).json()["id"]
    state.runner.wait(scan_id, timeout=240)

    found = client.get(f"{API}/scans/{scan_id}/access-map").json()
    assert (found["analysed"], found["omitted"]) == (True, 0)
    assert "Flask" in found["note"]
    assert {item["label"]: item["count"] for item in found["totals"]} == {
        "Guarded": 1,
        "No guard found": 1,
    }
    first, second = found["routes"]  # what needs attention comes first
    assert (first["method"], first["route"], first["line"]) == ("POST", "/crates", 14)
    assert (first["attention"], first["protection_label"]) == (True, "No guard found")
    assert (second["protection"], second["guards"]) == ("guarded", ["login_required (decorator)"])
    assert client.get(f"{API}/scans/scn_unknown/access-map").status_code == 404
