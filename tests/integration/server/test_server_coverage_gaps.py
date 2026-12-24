"""The dashboard says what a scan did not analyse, next to its findings (E32)."""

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


def scan(client: TestClient, root: Path) -> dict[str, Any]:
    body = {"name": root.name, "source": {"type": "path", "path": str(root)}}
    project = client.post(f"{API}/projects", json=body).json()["id"]
    state: Any = client.app.state.server  # type: ignore[attr-defined]
    chosen = {"provider": "mock", "privacy_level": "L3", "send": True}
    scan_id = client.post(f"{API}/projects/{project}/scans", json=chosen).json()["id"]
    state.runner.wait(scan_id, timeout=240)
    done: dict[str, Any] = client.get(f"{API}/scans/{scan_id}").json()
    assert done["status"] == "completed", done
    return done


def test_a_project_nobody_can_analyse_does_not_look_clean(
    client: TestClient, tmp_path: Path
) -> None:
    root = tmp_path / "engine"
    root.mkdir()
    (root / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
    (root / "job.kt").write_text("fun main() {}\n", encoding="utf-8")
    done = scan(client, root)
    assert not sum(done["counts"].values())
    said = [notice["message"] for notice in done["notices"]]
    (nothing,) = [text for text in said if "no rules and no data-flow analysis" in text]
    (rules_only,) = [text for text in said if "pattern rules only" in text]
    assert "Rust (1)" in nothing and "Kotlin (1)" in rules_only
    assert len({notice["code"] for notice in done["notices"]}) == len(done["notices"])
    log = client.get(f"{API}/scans/{done['id']}/log").json()
    assert nothing in str(log)


def test_a_project_in_a_covered_language_has_no_such_notice(
    client: TestClient, tmp_path: Path
) -> None:
    root = tmp_path / "shop"
    root.mkdir()
    (root / "Main.java").write_text("class Main {}\n", encoding="utf-8")
    assert not [n for n in scan(client, root)["notices"] if n["code"].startswith("not_analysed")]
