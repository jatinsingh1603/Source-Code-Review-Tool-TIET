"""Tenant isolation over the REST API: another tenant's rows answer 404, never 403."""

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
        data_dir=tmp_path, ui_dir=None, workers=1,
        admin_password=ADMIN_PASSWORD,
        force_password_change=False, login_attempts_per_minute=1000, seed=False,
    )  # fmt: skip
    with TestClient(create_app(config)) as test_client:
        yield test_client


def _login(client: TestClient, username: str, password: str) -> dict[str, str]:
    response = client.post(f"{API}/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['token']}"}


def _project(client: TestClient, headers: dict[str, str], name: str) -> dict[str, Any]:
    body = {"name": name, "source": {"type": "upload"}}
    response = client.post(f"{API}/projects", json=body, headers=headers)
    assert response.status_code == 201, response.text
    return dict(response.json())


def test_tenants_isolate_projects_and_provider_keys(client: TestClient) -> None:
    admin = _login(client, "admin", ADMIN_PASSWORD)
    orgs = client.get(f"{API}/orgs", headers=admin).json()
    assert [org["slug"] for org in orgs] == ["default"]

    created = client.post(f"{API}/orgs", json={"name": "Acme", "slug": "acme"}, headers=admin)
    assert created.status_code == 201, created.text
    acme_id = created.json()["id"]
    again = client.post(f"{API}/orgs", json={"name": "Acme", "slug": "acme"}, headers=admin)
    assert again.status_code == 409
    acme = {**admin, "X-CodeKavach-Tenant": acme_id}

    home = _project(client, admin, "default project")
    other = _project(client, acme, "acme project")
    names = {p["name"] for p in client.get(f"{API}/projects", headers=admin).json()}
    assert names == {"default project"}
    names = {p["name"] for p in client.get(f"{API}/projects", headers=acme).json()}
    assert names == {"acme project"}
    assert client.get(f"{API}/projects/{other['id']}", headers=admin).status_code == 404
    assert client.get(f"{API}/projects/{home['id']}", headers=acme).status_code == 404
    deleted = client.delete(f"{API}/projects/{other['id']}", headers=admin)
    assert deleted.status_code == 404

    # A user who is not a member of Acme cannot act in it.
    user = {"username": "dev1", "password": "dev1-password", "role": "developer"}
    assert client.post(f"{API}/users", json=user, headers=admin).status_code == 201
    dev = _login(client, "dev1", "dev1-password")
    refused = client.get(f"{API}/projects", headers={**dev, "X-CodeKavach-Tenant": acme_id})
    assert refused.status_code == 403
    member = client.put(
        f"{API}/orgs/{acme_id}/members/{_user_id(client, admin, 'dev1')}",
        json={"role": "viewer"},
        headers=acme,
    )
    assert member.status_code == 200, member.text
    names = {
        p["name"]
        for p in client.get(
            f"{API}/projects", headers={**dev, "X-CodeKavach-Tenant": acme_id}
        ).json()
    }
    assert names == {"acme project"}

    # Provider keys are sealed per tenant and never returned.
    stored = client.put(
        f"{API}/providers/anthropic/key",
        json={"api_key": "sk-ant-secret-1", "model": "claude-synthetic"},
        headers=acme,
    )
    assert stored.status_code == 200, stored.text
    assert "sk-ant" not in stored.text and stored.json()["key_stored"] is True
    assert len(stored.json()["key_fingerprint"]) == 16
    assert client.get(f"{API}/providers/keys", headers=admin).json() == []
    listed = client.get(f"{API}/providers/keys", headers=acme)
    assert [row["provider_id"] for row in listed.json()] == ["anthropic"]
    assert "sk-ant" not in listed.text
    assert client.delete(f"{API}/providers/anthropic/key", headers=admin).status_code == 404
    assert client.delete(f"{API}/providers/anthropic/key", headers=acme).status_code == 200

    swept = client.post(f"{API}/retention/sweep", headers=admin)
    assert swept.status_code == 200 and swept.json()["retention_days"] == 365
    chain = client.get(f"{API}/audit", headers=admin).json()
    assert chain.get("chain_intact", chain.get("intact")) is not False


def _user_id(client: TestClient, admin: dict[str, str], username: str) -> str:
    for row in client.get(f"{API}/users", headers=admin).json():
        if row["username"] == username:
            return str(row["id"])
    raise AssertionError(username)


def test_projects_page_with_a_cursor(client: TestClient) -> None:
    admin = _login(client, "admin", ADMIN_PASSWORD)
    for index in range(5):
        _project(client, admin, f"paged {index}")
    seen: list[str] = []
    cursor = None
    pages = 0
    while True:
        params: dict[str, Any] = {"limit": 2}
        if cursor:
            params["cursor"] = cursor
        response = client.get(f"{API}/projects", params=params, headers=admin)
        assert response.status_code == 200
        seen.extend(item["id"] for item in response.json())
        pages += 1
        cursor = response.headers.get("X-Next-Cursor")
        if not cursor:
            break
    everything = [item["id"] for item in client.get(f"{API}/projects", headers=admin).json()]
    assert seen == everything and len(set(seen)) == len(seen) and pages >= 3
    bad = client.get(f"{API}/projects", params={"cursor": "%%%"}, headers=admin)
    assert bad.status_code == 400
