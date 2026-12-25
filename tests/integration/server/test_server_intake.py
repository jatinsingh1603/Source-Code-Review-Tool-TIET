"""What ``GET /intake`` tells the onboarding page is what the server then accepts (#272)."""

import base64
import io
import subprocess
import tarfile
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient
from pydantic import SecretStr

from codekavach.server.app import create_app
from codekavach.server.config import ServerConfig
from codekavach.server.jobs import workspace
from tests.support.server import ADMIN_PASSWORD

API = "/api/v1"
PASSWORD = "a-long-password-1"  # pragma: allowlist secret
TOKEN = "synthetic-github-token"
Headers = dict[str, str]


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    config = ServerConfig(
        data_dir=tmp_path / "data", ui_dir=None, workers=1, admin_password=ADMIN_PASSWORD,
        force_password_change=False, seed=False, max_upload_bytes=2048,
    )  # fmt: skip
    with TestClient(create_app(config)) as test_client:
        yield test_client


def _login(client: TestClient, username: str, password: str) -> Headers:
    body = {"username": username, "password": password}
    token = client.post(f"{API}/auth/login", json=body).json()["token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def admin(client: TestClient) -> Headers:
    return _login(client, "admin", ADMIN_PASSWORD)


def _other_admin(client: TestClient, admin: Headers) -> Headers:
    """An admin of another organisation: may create projects, may not read the server."""
    org = client.post(f"{API}/orgs", json={"name": "Acme", "slug": "acme"}, headers=admin).json()
    user = client.post(f"{API}/users", headers=admin,
                       json={"username": "dev", "password": PASSWORD, "role": "viewer"},
                       ).json()  # fmt: skip
    client.put(f"{API}/orgs/{org['id']}/members/{user['id']}", json={"role": "admin"},
               headers=admin)  # fmt: skip
    return {**_login(client, "dev", PASSWORD), "X-CodeKavach-Tenant": org["id"]}


def _create(client: TestClient, headers: Headers, source: dict[str, Any]) -> Any:
    return client.post(f"{API}/projects", json={"name": "P", "source": source}, headers=headers)


def test_a_source_said_to_be_unavailable_is_refused(
    client: TestClient, admin: Headers, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    outside = tmp_path / "code"
    outside.mkdir()
    path = {"type": "path", "path": str(outside)}
    github = {"type": "github", "url": "kavachbank/core"}

    mine = client.get(f"{API}/intake", headers=admin).json()
    assert (mine["path"]["available"], mine["github"]["available"]) == (True, True)
    assert _create(client, admin, path).status_code == 201

    other = _other_admin(client, admin)
    theirs = client.get(f"{API}/intake", headers=other).json()
    assert theirs["path"] == {"available": False, "reason": "operator_only"}
    assert theirs["github"] == {"available": False, "reason": "operator_only"}
    assert theirs["git"]["available"]
    assert theirs["upload"]["available"]
    for source in (path, github):
        assert _create(client, other, source).status_code == 403


def test_the_upload_limit_it_states_is_the_one_applied(client: TestClient, admin: Headers) -> None:
    limit = client.get(f"{API}/intake", headers=admin).json()["upload"]["max_bytes"]
    assert limit == 2048
    project = _create(client, admin, {"type": "upload"}).json()["id"]
    bundle = io.BytesIO()
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.writestr("app.py", "x = 1\n" * 500)
    url = f"{API}/projects/{project}/upload"
    big = client.post(url, files={"file": ("big.zip", bundle.getvalue())}, headers=admin)
    assert big.status_code == 413
    assert str(limit) in big.json()["error"]["message"]


def test_a_refused_archive_leaves_the_one_before_it(client: TestClient, admin: Headers) -> None:
    """Each of these was an internal error, and the long name had deleted the archive first."""
    project = _create(client, admin, {"type": "upload"}).json()["id"]
    url = f"{API}/projects/{project}/upload"

    def upload(name: str, data: bytes) -> tuple[int, str]:
        answer = client.post(url, files={"file": (name, data)}, headers=admin)
        return answer.status_code, answer.json().get("error", {}).get("code", "")

    bundle = io.BytesIO()
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.writestr("app.py", "x = 1\n")
    good = bundle.getvalue()
    secret = bytearray(good)
    secret[6] |= 1  # the flag of an entry with a password, in the entry and in the directory
    secret[good.index(b"PK\x01\x02") + 8] |= 1
    with tarfile.open(fileobj=(odd := io.BytesIO()), mode="w:gz", format=tarfile.GNU_FORMAT) as tar:
        tar.addfile(tarfile.TarInfo("/\udcff"))
    assert upload("a.zip", good) == (200, "")
    assert upload("b.zip", bytes(secret)) == (400, "archive_encrypted")
    assert upload("n" * 300 + ".zip", good) == (400, "file_name_too_long")
    assert upload("c.tgz", odd.getvalue()) == (400, "archive_absolute_path")
    kept = client.app.state.server.config.uploads_dir / project  # type: ignore[attr-defined]
    assert [item.name for item in kept.iterdir()] == ["a.zip"]
    assert upload("a.zip", good) == (200, "")  # the same name again
    assert upload("d.zip", good) == (200, "")
    assert [item.name for item in kept.iterdir()] == ["d.zip"]


def test_a_github_repository_is_named_and_needs_the_servers_token(
    client: TestClient, admin: Headers, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("GITHUB_TOKEN", "GH_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    assert client.get(f"{API}/intake", headers=admin).json()["github"] == {
        "available": False, "reason": "not_configured",
    }  # fmt: skip
    source = {"type": "github", "url": "kavachbank/core.git", "ref": "main"}
    refused = _create(client, admin, source)
    assert (refused.status_code, refused.json()["error"]["code"]) == (400, "github_token_missing")

    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    made = _create(client, admin, source)
    assert made.status_code == 201
    assert made.json()["source"]["url"] == "https://github.com/kavachbank/core"
    assert TOKEN not in made.text
    for bad in ("core", "https://gitlab.com/a/b", "a/b/c", "a/..", "--upload-pack=x/y"):
        answer = _create(client, admin, {"type": "github", "url": bad})
        assert answer.json()["error"]["code"] == "github_repository_invalid", bad


def test_the_token_reaches_git_for_github_only_and_not_as_an_argument(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}

    def run(command: list[str], **options: Any) -> None:
        seen.update(command=command, env=options["env"])
        raise subprocess.CalledProcessError(128, command, stderr=b"fatal: could not read Username")

    monkeypatch.setattr("codekavach.server.jobs.workspace.subprocess.run", run)
    url = "https://github.com/kavachbank/core"
    with pytest.raises(workspace.IntakeError, match="refused the server's token"):
        workspace.clone_git(url, tmp_path / "into", token=SecretStr(TOKEN))
    basic = base64.b64encode(f"x-access-token:{TOKEN}".encode()).decode()
    assert seen["env"]["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraHeader"
    assert seen["env"]["GIT_CONFIG_VALUE_0"] == f"Authorization: Basic {basic}"
    assert TOKEN not in " ".join(seen["command"])
    assert basic not in " ".join(seen["command"])

    with pytest.raises(workspace.IntakeError, match="no credentials are sent"):
        workspace.clone_git(url, tmp_path / "into")
    assert "GIT_CONFIG_COUNT" not in seen["env"]
