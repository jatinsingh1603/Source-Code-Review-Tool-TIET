"""Protected content on the server: registered by people, applied to every scan of the project."""

import io
import zipfile
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient
from sqlalchemy import select

from codekavach.server.app import create_app
from codekavach.server.config import ServerConfig
from codekavach.server.db.models import Project
from tests.support.protected import COPY, OTHER, PRICING
from tests.support.server import ADMIN, ADMIN_PASSWORD

API = "/api/v1"
FILES = {"core/pricing.py": PRICING, "shop/orders.py": COPY, "desk/tickets.py": OTHER}


class Server:
    """A client signed in with each role, and one project from an uploaded archive."""

    def __init__(self, client: TestClient) -> None:
        self.client = client
        self.admin = self.login(ADMIN["username"], ADMIN["password"])
        for role in ("auditor", "developer", "viewer"):
            body = {"username": role, "password": ADMIN_PASSWORD, "role": role}
            body["must_change_password"] = False  # type: ignore[assignment]
            made = client.post(f"{API}/users", json=body, headers=self.admin)
            assert made.status_code == 201, made.text
        self.auditor = self.login("auditor", ADMIN_PASSWORD)
        self.developer = self.login("developer", ADMIN_PASSWORD)
        self.viewer = self.login("viewer", ADMIN_PASSWORD)
        self.project = self.new_project("shop")

    def login(self, username: str, password: str) -> dict[str, str]:
        body = {"username": username, "password": password}
        reply = self.client.post(f"{API}/auth/login", json=body)
        assert reply.status_code == 200, reply.text
        return {"Authorization": f"Bearer {reply.json()['token']}"}

    def new_project(self, name: str) -> str:
        body = {"name": name, "source": {"type": "upload"}}
        made = self.client.post(f"{API}/projects", json=body, headers=self.admin)
        assert made.status_code == 201, made.text
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, "w") as archive:
            for path, text in FILES.items():
                archive.writestr(path, text)
        project = str(made.json()["id"])
        sent = self.client.post(
            f"{API}/projects/{project}/upload",
            files={"file": ("code.zip", packed.getvalue(), "application/zip")},
            headers=self.admin,
        )
        assert sent.status_code == 200, sent.text
        return project

    def scan(self) -> dict[str, Any]:
        made = self.client.post(
            f"{API}/projects/{self.project}/scans",
            json={"privacy_level": "L3", "provider": "mock", "send": True},
            headers=self.admin,
        )
        assert made.status_code == 201, made.text
        scan_id = made.json()["id"]
        self.client.app.state.server.runner.wait(scan_id, timeout=300)  # type: ignore[attr-defined]
        scan: dict[str, Any] = self.client.get(f"{API}/scans/{scan_id}", headers=self.admin).json()
        assert scan["status"] == "completed", scan
        return scan

    def call(self, method: str, path: str = "", *, by: Any = None, json: Any = None) -> Any:
        return self.client.request(
            method,
            f"{API}/projects/{self.project}/protected{path}",
            headers=by or self.auditor,
            json=json,
        )


@pytest.fixture(scope="module")
def server(tmp_path_factory: pytest.TempPathFactory) -> Any:
    config = ServerConfig(
        data_dir=tmp_path_factory.mktemp("server"),
        ui_dir=None,
        workers=1,
        admin_password=ADMIN_PASSWORD,
        force_password_change=False,
        seed=False,
    )
    with TestClient(create_app(config)) as client:
        yield Server(client)


def test_registered_code_is_kept_back_in_scans_and_reviews(server: Server) -> None:
    # Another test may have scanned the shared project already: a project of its own has no scan.
    unscanned = server.new_project("unscanned")
    early = server.client.post(
        f"{API}/projects/{unscanned}/protected/code", json={"path": "core"}, headers=server.auditor
    )
    assert early.status_code == 409 and early.json()["error"]["code"] == "no_scan"
    assert server.call("DELETE").status_code == 200
    before = server.scan()
    assert before["payloads"] == 3

    for by in (server.viewer, server.developer):
        denied = server.call("POST", "/code", by=by, json={"path": "core"})
        assert denied.status_code == 403
    assert server.call("GET", by=server.viewer).status_code == 403
    made = server.call("POST", "/code", json={"path": "core", "label": "pricing engine"})
    assert made.status_code == 201, made.text
    assert (made.json()["functions"], made.json()["files"]) == (1, 1)
    listed = server.call("GET", by=server.developer).json()
    assert [entry["label"] for entry in listed["entries"]] == ["pricing engine"]
    found = server.call("GET", "/check").json()["matches"]
    assert [(row["path"], row["reason"]) for row in found] == [
        ("core/pricing.py", "registered"),
        ("shop/orders.py", "copy"),
    ]

    after = server.scan()
    assert after["payloads"] == 1 and after["findings_total"] == before["findings_total"]
    explained = server.client.get(
        f"{API}/policy/explain",
        params={"path": "shop/orders.py", "project_id": server.project},
        headers=server.auditor,
    ).json()
    assert explained["never_send"] and explained["decided_by"] == "protected_content"

    # A finding of the earlier scan may not be sent by the review of one finding either.
    findings = server.client.get(
        f"{API}/scans/{before['id']}/findings", params={"limit": 50}, headers=server.admin
    ).json()
    copied = next(item for item in findings if "shop/orders.py" in str(item))
    reply = server.client.post(
        f"{API}/findings/{copied['id']}/review", json={}, headers=server.admin
    )
    assert reply.status_code == 422 and reply.json()["error"]["code"] == "nothing_to_send"

    audit = server.client.get(f"{API}/audit", params={"limit": 200}, headers=server.admin).json()
    text = str(audit)
    assert "project.protect" in text and "pricing engine" not in text


def test_values_are_hashed_and_never_come_back(server: Server) -> None:
    short = server.call("POST", "/values", json={"values": "ACME 0012345\nab-1"})
    assert short.status_code == 400 and "line 2" in short.json()["error"]["message"]
    assert "ab-1" not in short.text and "0012345" not in short.text
    made = server.call("POST", "/values", json={"values": "ACME 0012345\n", "label": "numbers"})
    assert made.status_code == 201 and made.json()["values"] == 1
    data = server.client.app.state.server.config.data_dir  # type: ignore[attr-defined]
    for path in Path(data).rglob("*"):
        if path.is_file():
            raw = path.read_bytes()
            assert b"0012345" not in raw and b"acme0012345" not in raw, path
    assert server.call("DELETE", f"/{made.json()['id']}").status_code == 200
    assert server.call("DELETE", f"/{made.json()['id']}").status_code == 404


def test_a_changed_or_moved_document_stops_egress_until_it_is_removed(server: Server) -> None:
    server.scan()
    assert server.call("POST", "/code", json={"path": "core"}).status_code == 201
    state = server.client.app.state.server  # type: ignore[attr-defined]
    other = server.new_project("another")
    with state.db.transaction() as session:
        own = session.scalars(select(Project).where(Project.id == server.project)).one()
        document = own.protected_content
        assert document
        # The same document in another project: its key is another one, so it does not open.
        session.get(Project, other).protected_content = document
        own.protected_content = document.replace(b'"block"', b'"l4"', 1)
    headers = server.auditor
    moved = server.client.get(f"{API}/projects/{other}/protected", headers=headers)
    assert moved.status_code == 409
    reply = server.call("GET")
    assert reply.json()["error"]["code"] == "protected_content_unreadable"
    broken = server.scan()
    assert broken["payloads"] == 0 and broken["findings_total"] > 0
    assert server.call("DELETE").status_code == 200
    assert server.scan()["payloads"] == 3
