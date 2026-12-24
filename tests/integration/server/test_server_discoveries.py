"""A scan that also asks the model where no rule fired, over HTTP (#247)."""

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
# No rule reports this route: the query is bound, and nothing bounds the amount.
SOURCE = """\
from flask import Flask, request

app = Flask(__name__)


@app.route("/points/move")
def move_points(cursor):
    amount = int(request.args["amount"])
    cursor.execute("UPDATE loyalty SET points = points - ?", (amount,))
    return "moved"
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


def test_a_scan_with_discovery_lists_what_the_model_suggested(
    client: TestClient, tmp_path: Path
) -> None:
    root = tmp_path / "shop"
    root.mkdir()
    (root / "web.py").write_text(SOURCE, encoding="utf-8")
    body = {"name": "Shop", "source": {"type": "path", "path": str(root)}}
    project = client.post(f"{API}/projects", json=body).json()["id"]
    state: Any = client.app.state.server  # type: ignore[attr-defined]

    def scan(**options: Any) -> dict[str, Any]:
        chosen = {"provider": "mock", "privacy_level": "L3", "send": True, **options}
        started = client.post(f"{API}/projects/{project}/scans", json=chosen)
        assert started.status_code == 201, started.text
        scan_id = started.json()["id"]
        state.runner.wait(scan_id, timeout=240)
        done: dict[str, Any] = client.get(f"{API}/scans/{scan_id}").json()
        assert done["status"] == "completed", done
        return done

    plain = scan()
    off = client.get(f"{API}/scans/{plain['id']}/discoveries").json()
    assert (off["planned"], off["reviewed"], off["items"]) == (None, None, [])

    further = scan(discovery_limit=5)
    found = client.get(f"{API}/scans/{further['id']}/discoveries").json()
    assert (found["planned"], found["reviewed"]) == (1, 1)
    (item,) = found["items"]
    assert (item["path"], item["finding_id"]) == ("web.py", None)
    assert item["status"].startswith("model-suggested") and "not findings" in found["note"]
    # the suggestion is no finding, and the ledger has the extra payload
    assert further["findings_total"] == plain["findings_total"]
    ledger = client.get(f"{API}/scans/{further['id']}/ledger").json()
    assert "discover" in {entry["task"] for entry in ledger["entries"]}
    assert client.get(f"{API}/scans/scn_unknown/discoveries").status_code == 404
