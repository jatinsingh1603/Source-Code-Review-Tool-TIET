"""A project in a git checkout, scanned over HTTP on two branches (#312).

The scan list names the commit and the branch that were scanned, and a finding is new or fixed with
respect to the same branch.
"""

import subprocess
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
HOST = "git.kavachbank-internal.example.invalid"
FLAW = 'def load_{n}(cursor, given):\n    cursor.execute("SELECT * FROM t WHERE id = " + given)\n'


def git(root: Path, *arguments: str) -> str:
    identity = ("-c", "user.name=t", "-c", "user.email=t@example.invalid")
    done = subprocess.run(
        ["git", "-C", str(root), *identity, *arguments],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
    )
    return done.stdout.strip()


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


def test_scans_name_their_revision_and_compare_with_their_own_branch(
    client: TestClient, tmp_path: Path
) -> None:
    root = tmp_path / "bank"
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    git(root, "remote", "add", "origin", f"https://{HOST}/core.git")
    (root / "one.py").write_text(FLAW.replace("{n}", "one"), encoding="utf-8")
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", "one")
    body = {"name": "Bank", "source": {"type": "path", "path": str(root)}}
    created = client.post(f"{API}/projects", json=body)
    assert created.status_code == 201, created.text
    project = created.json()["id"]

    def scan() -> dict[str, Any]:
        started = client.post(f"{API}/projects/{project}/scans",
                              json={"provider": "mock", "send": False})  # fmt: skip
        assert started.status_code == 201, started.text
        scan_id = started.json()["id"]
        client.app.state.server.runner.wait(scan_id, timeout=240)  # type: ignore[attr-defined]
        done: dict[str, Any] = client.get(f"{API}/scans/{scan_id}").json()
        assert done["status"] == "completed", done
        return done

    def states(scan_id: str) -> tuple[str | None, set[str | None]]:
        page = client.get(f"{API}/findings", params={"scan_id": scan_id, "path": "two.py"}).json()
        return page["baseline_scan_id"], {item["baseline_state"] for item in page["items"]}

    first = scan()
    assert (first["commit"], first["ref"]) == (git(root, "rev-parse", "HEAD"), "main")
    git(root, "checkout", "-q", "-b", "feature/pay")
    (root / "two.py").write_text(FLAW.replace("{n}", "two"), encoding="utf-8")
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", "two")
    pull = scan()
    assert (pull["commit"], pull["ref"]) == (git(root, "rev-parse", "HEAD"), "feature/pay")
    assert states(pull["id"]) == (first["id"], {"new"})
    git(root, "checkout", "-q", "main")
    again = scan()
    assert states(again["id"])[0] == first["id"]
    trend = client.get(f"{API}/trends", params={"project_id": project}).json()["scans"]
    assert [(p["new"], p["fixed"]) for p in trend][-1] == (0, 0)
    listed = client.get(f"{API}/scans", params={"project_id": project}).text
    assert first["commit"] in listed and HOST not in listed
