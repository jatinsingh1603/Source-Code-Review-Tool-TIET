"""A finding is assigned to somebody who can act on it, and to nobody else (#272)."""

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.server.app import create_app
from codekavach.server.config import ServerConfig
from codekavach.server.db.models import FindingRow, Project, ScanRow
from codekavach.server.db.tenancy import DEFAULT_TENANT
from tests.support.server import ADMIN_PASSWORD

API = "/api/v1"
PASSWORD = "a-long-password-1"  # pragma: allowlist secret
Headers = dict[str, str]


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    config = ServerConfig(
        data_dir=tmp_path, ui_dir=None, workers=1, admin_password=ADMIN_PASSWORD,
        force_password_change=False, seed=False,
    )  # fmt: skip
    app = create_app(config)
    with TestClient(app) as test_client:
        with app.state.server.db.transaction() as session:
            session.add(Project(id="p1", name="Core", source_type="upload"))
            session.flush()
            session.add(ScanRow(id="s1", project_id="p1", status="completed"))
            session.flush()
            for name in ("f1", "f2"):
                session.add(FindingRow(id=name, scan_id="s1", title="SQL injection",
                                       severity="high", fingerprint=name))  # fmt: skip
        yield test_client


def _login(client: TestClient, username: str, password: str = PASSWORD) -> Headers:
    body = {"username": username, "password": password}
    token = client.post(f"{API}/auth/login", json=body).json()["token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def people(client: TestClient) -> dict[str, str]:
    """User name to id: a developer, a viewer, a disabled auditor and somebody of another tenant."""
    admin = _login(client, "admin", ADMIN_PASSWORD)
    ids: dict[str, str] = {}
    for name, role in (
        ("asha", "developer"), ("vik", "viewer"), ("left", "auditor"), ("other", "developer"),
    ):  # fmt: skip
        body = {"username": name, "password": PASSWORD, "role": role, "full_name": name.title(),
                "email": f"{name}@kavachbank.invalid"}  # fmt: skip
        ids[name] = client.post(f"{API}/users", json=body, headers=admin).json()["id"]
    client.patch(f"{API}/users/{ids['left']}", json={"active": False}, headers=admin)
    org = client.post(f"{API}/orgs", json={"name": "Acme", "slug": "acme"}, headers=admin).json()
    url = f"{API}/orgs/{org['id']}/members/{ids['other']}"
    assert client.put(url, json={"role": "developer"}, headers=admin).status_code == 200
    gone = client.delete(f"{API}/orgs/{DEFAULT_TENANT}/members/{ids['other']}", headers=admin)
    assert gone.status_code == 200
    return ids


def _patch(client: TestClient, headers: Headers, **body: Any) -> Any:
    return client.patch(f"{API}/findings/f1", json=body, headers=headers)


def test_a_developer_lists_and_assigns_only_reviewers_of_the_organisation(
    client: TestClient, people: dict[str, str]
) -> None:
    developer = _login(client, "asha")
    listed = client.get(f"{API}/users/assignable", headers=developer)
    assert listed.status_code == 200
    assert [row["username"] for row in listed.json()] == ["admin", "asha"]
    assert listed.json()[1] == {"username": "asha", "display_name": "Asha"}  # no mail, no id
    assert client.get(f"{API}/users", headers=developer).status_code == 403

    done = _patch(client, developer, assignee="asha")
    assert (done.status_code, done.json()["assignee"]) == (200, "asha")
    assert people.keys() == {"asha", "vik", "left", "other"}
    for name in ("nobody-here", "vik", "left", "other"):
        refused = _patch(client, developer, assignee=name)
        assert (refused.status_code, refused.json()["error"]["code"]) == (400, "unknown_assignee")
    assert client.get(f"{API}/findings/f1", headers=developer).json()["assignee"] == "asha"
    assert _patch(client, developer, assignee="").json()["assignee"] is None


def test_a_viewer_may_not_list_who_can_be_assigned(
    client: TestClient, people: dict[str, str]
) -> None:
    assert people["vik"]
    viewer = _login(client, "vik")
    assert client.get(f"{API}/users/assignable", headers=viewer).status_code == 403


def test_many_findings_are_assigned_at_once_or_not_at_all(
    client: TestClient, people: dict[str, str]
) -> None:
    assert people["asha"]
    developer = _login(client, "asha")
    url = f"{API}/findings/bulk"
    refused = client.post(url, json={"ids": ["f1", "f2"], "assignee": "left"}, headers=developer)
    assert refused.json()["error"]["code"] == "unknown_assignee"
    nothing = client.post(url, json={"ids": ["f1"]}, headers=developer)
    assert nothing.json()["error"]["code"] == "empty_patch"

    done = client.post(url, json={"ids": ["f1", "f2"], "assignee": "asha"}, headers=developer)
    assert (done.status_code, done.json()["changed"]) == (200, 2)
    again = client.post(url, json={"ids": ["f1", "f2"], "assignee": "asha"}, headers=developer)
    assert again.json()["changed"] == 0
    history = client.get(f"{API}/findings/f2/history", headers=developer).json()
    assert [(row["action"], row["assignee"], row["to_status"]) for row in history][-1:] == [
        ("assign", "asha", "open")
    ]
