"""A server with one scanned project and an account per role, for team decisions (ADR-0047)."""

import io
import zipfile
from datetime import timedelta
from typing import Any

from fastapi.testclient import TestClient

from codekavach.server.db.models import utcnow
from tests.support.server import ADMIN, ADMIN_PASSWORD

API = "/api/v1"
CANARY = "Zq7VerandaMongoose"
APP = """import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)


def clean(value):
    out = []
    for char in value:
        out.append(char)
    return "".join(out)


@app.route("/a")
def a():
    cur = sqlite3.connect("x").cursor()
    name = clean(request.args["name"])
    cur.execute("SELECT * FROM t WHERE n = '" + name + "'")
    return "ok"


@app.route("/b")
def b():
    return subprocess.check_output("ls " + clean(request.args["name"]), shell=True)
"""


class Server:
    """A client signed in with each role, and one project with one scan."""

    def __init__(self, client: TestClient) -> None:
        self.client = client
        self.state = client.app.state.server  # type: ignore[attr-defined]
        self.by = {"admin": self.login(ADMIN["username"], ADMIN["password"])}
        for role in ("auditor", "developer", "viewer"):
            body: dict[str, Any] = {"username": role, "password": ADMIN_PASSWORD, "role": role}
            body["must_change_password"] = False
            assert self.call("POST", "/users", json=body).status_code == 201
            self.by[role] = self.login(role, ADMIN_PASSWORD)
        self.project = self.new_project()
        self.scan()

    def login(self, username: str, password: str) -> dict[str, str]:
        body = {"username": username, "password": password}
        reply = self.client.post(f"{API}/auth/login", json=body)
        assert reply.status_code == 200, reply.text
        return {"Authorization": f"Bearer {reply.json()['token']}"}

    def call(self, method: str, path: str, by: str = "admin", **options: Any) -> Any:
        return self.client.request(method, f"{API}{path}", headers=self.by[by], **options)

    def new_project(self) -> str:
        made = self.call("POST", "/projects", json={"name": "shop", "source": {"type": "upload"}})
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, "w") as archive:
            archive.writestr("app.py", APP)
        files = {"file": ("code.zip", packed.getvalue(), "application/zip")}
        project = str(made.json()["id"])
        assert self.call("POST", f"/projects/{project}/upload", files=files).status_code == 200
        return project

    def scan(self) -> dict[int, dict[str, Any]]:
        """Scan the project; its findings by their flaw type."""
        body = {"privacy_level": "L3", "provider": "mock", "send": True}
        made = self.call("POST", f"/projects/{self.project}/scans", json=body)
        self.scan_id = made.json()["id"]
        self.state.runner.wait(self.scan_id, timeout=300)
        scan = self.call("GET", f"/scans/{self.scan_id}").json()
        assert scan["status"] == "completed", scan
        return self.findings()

    def findings(self) -> dict[int, dict[str, Any]]:
        listed = self.call("GET", f"/findings?scan_id={self.scan_id}").json()["items"]
        return {int(item["cwe"].removeprefix("CWE-")): item for item in listed}

    def propose(self, finding: str, by: str = "developer", **changes: Any) -> Any:
        body = {
            "kind": "sanitiser",
            "reason": "framework_protects",
            "note": f"Looked at it with {CANARY}",
            "expires_on": (utcnow().date() + timedelta(days=30)).isoformat(),
            "function": "clean",
            "function_file": "app.py",
            **changes,
        }
        given = {key: value for key, value in body.items() if value is not None}
        return self.call("POST", f"/findings/{finding}/decisions", by, json=given)

    def answer(self, decision: str, what: str, by: str = "auditor", comment: str = "") -> Any:
        return self.call("POST", f"/decisions/{decision}/{what}", by, json={"comment": comment})
