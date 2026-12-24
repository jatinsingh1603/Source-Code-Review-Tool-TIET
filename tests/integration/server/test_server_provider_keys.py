"""A provider key saved on the server is the key its organisation's requests carry (#273, #290).

The model endpoint is a double behind the real egress transport (or, for the child process, a
server on this machine), so what is asserted is the header that would have left the server.
"""

import io
import json
import os
import subprocess
import sys
import textwrap
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.config import keys
from codekavach.privacy.egress.transport import Transport
from codekavach.server.app import create_app
from codekavach.server.config import ServerConfig
from codekavach.server.jobs.worker import run_worker
from tests.support.factories import make_verdict
from tests.support.server import ADMIN_PASSWORD

API = "/api/v1"
VERDICT = json.dumps(make_verdict().model_dump(mode="json", exclude={"schema_version"}))
OPERATOR_KEY = "synthetic-operator-key-0001"
ACME_KEY = "synthetic-acme-key-00000002"
GLOBEX_KEY = "synthetic-globex-key-000003"
Headers = dict[str, str]


class Endpoint:
    """Answers every wire format and records the credential and host of each request."""

    def __init__(self) -> None:
        self.seen: list[tuple[str, str]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        sent = request.headers.get("authorization") or request.headers.get("x-api-key") or ""
        self.seen.append((request.url.host, sent.removeprefix("Bearer ")))
        text = {"type": "output_text", "text": VERDICT}
        return httpx.Response(
            200,
            json={
                "status": "completed",
                "output": [{"type": "message", "content": [text]}],
                "usage": {"input_tokens": 10, "output_tokens": 5},
            },
        )

    def keys(self) -> set[str]:
        return {key for _host, key in self.seen}


@pytest.fixture
def endpoint(monkeypatch: pytest.MonkeyPatch) -> Endpoint:
    double = Endpoint()
    original = Transport.__init__

    def with_double(self: Transport, *args: Any, **kwargs: Any) -> None:
        kwargs["http_transport"] = httpx.MockTransport(double)
        kwargs["resolver"] = lambda _host: ["93.184.216.34"]
        original(self, *args, **kwargs)

    monkeypatch.setattr(Transport, "__init__", with_double)
    for name in ("OPENAI_API_KEY", "CODEKAVACH_AGENTROUTER_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    return double


def _config(data: Path, **changes: Any) -> ServerConfig:
    return ServerConfig(data_dir=data, ui_dir=None, workers=1, admin_password=ADMIN_PASSWORD,
                        force_password_change=False, seed=False,
                        login_attempts_per_minute=1000, **changes)  # fmt: skip


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    with TestClient(create_app(_config(tmp_path / "data"))) as test_client:
        yield test_client


def _admin(client: TestClient) -> Headers:
    body = {"username": "admin", "password": ADMIN_PASSWORD}
    token = client.post(f"{API}/auth/login", json=body).json()["token"]
    return {"Authorization": f"Bearer {token}"}


def _org(client: TestClient, admin: Headers, slug: str) -> Headers:
    made = client.post(f"{API}/orgs", json={"name": slug, "slug": slug}, headers=admin)
    assert made.status_code == 201, made.text
    return {**admin, "X-CodeKavach-Tenant": made.json()["id"]}


def _save(client: TestClient, by: Headers, provider: str, key: str, **more: str) -> Any:
    url = f"{API}/providers/{provider}/key"
    return client.put(url, json={"api_key": key, **more}, headers=by)


def _project(client: TestClient, by: Headers) -> str:
    code = """
    from flask import Flask, request

    app = Flask(__name__)


    @app.route("/run")
    def run_report():
        report_name = request.args.get("name")
        return str(eval(report_name))
    """
    body = {"name": "Reports", "source": {"type": "upload"}}
    project = client.post(f"{API}/projects", json=body, headers=by)
    assert project.status_code == 201, project.text
    bundle = io.BytesIO()
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.writestr("app.py", textwrap.dedent(code))
    files = {"file": ("reports.zip", bundle.getvalue(), "application/zip")}
    project_id = str(project.json()["id"])
    sent = client.post(f"{API}/projects/{project_id}/upload", files=files, headers=by)
    assert sent.status_code < 300, sent.text
    return project_id


def _start(client: TestClient, by: Headers, provider: str) -> str:
    started = client.post(
        f"{API}/projects/{_project(client, by)}/scans",
        json={"privacy_level": "L3", "provider": provider, "send": True},
        headers=by,
    )
    assert started.status_code == 201, started.text
    return str(started.json()["id"])


def _scan(client: TestClient, by: Headers, provider: str) -> dict[str, Any]:
    scan_id = _start(client, by, provider)
    client.app.state.server.runner.wait(scan_id, timeout=100)  # type: ignore[attr-defined]
    found: dict[str, Any] = client.get(f"{API}/scans/{scan_id}", headers=by).json()
    return found


def _provider(client: TestClient, by: Headers, name: str) -> dict[str, Any]:
    rows = client.get(f"{API}/providers", headers=by).json()
    return next((row for row in rows if row["id"] == name), {})


def _files_with(root: Path, *needles: str) -> list[str]:
    wanted = [needle.encode() for needle in needles]
    return [
        str(path.relative_to(root))
        for path in root.rglob("*")
        if path.is_file() and any(needle in path.read_bytes() for needle in wanted)
    ]


def test_scans_reviews_and_tests_carry_the_key_of_their_own_organisation(
    client: TestClient, endpoint: Endpoint, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    capfd: pytest.CaptureFixture[str],
) -> None:  # fmt: skip
    admin = _admin(client)
    acme, globex = _org(client, admin, "acme"), _org(client, admin, "globex")
    # The operator has a key of its own: no organisation with a sealed key may spend it.
    monkeypatch.setenv("CODEKAVACH_AGENTROUTER_API_KEY", OPERATOR_KEY)
    assert _save(client, acme, "agentrouter", ACME_KEY).status_code == 200
    assert _save(client, globex, "agentrouter", GLOBEX_KEY).status_code == 200

    done = _scan(client, acme, "agentrouter")
    assert done["status"] == "completed", done
    assert endpoint.keys() == {ACME_KEY}
    endpoint.seen.clear()

    found = client.get(f"{API}/scans/{done['id']}/findings", headers=acme).json()
    rows = found["items"] if isinstance(found, dict) else found
    chosen = next(row for row in rows if "eval" in json.dumps(row).lower())
    client.post(f"{API}/findings/{chosen['id']}/review", json={"model": "other"}, headers=acme)
    assert endpoint.keys() == {ACME_KEY}
    endpoint.seen.clear()

    tested = client.post(f"{API}/providers/agentrouter/test", headers=globex)
    assert tested.status_code == 200 and tested.json()["ok"], tested.text
    assert endpoint.keys() == {GLOBEX_KEY}
    endpoint.seen.clear()

    assert _scan(client, admin, "agentrouter")["status"] == "completed"
    assert endpoint.keys() == {OPERATOR_KEY}  # the default organisation saved no key

    # In memory only: not in the database, a workspace, a report, a probe or the log.
    kept = (ACME_KEY, GLOBEX_KEY, "memory:")
    assert _files_with(tmp_path / "data", *kept) == []
    out, err = capfd.readouterr()
    assert not any(key in out + err for key in kept)
    assert keys._held == {"withheld": None}  # nothing but the reference that never resolves


def test_only_an_operator_makes_a_preset_usable_with_the_key_of_the_server(
    client: TestClient, endpoint: Endpoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Naming a preset is a choice of recipient, so who may start a scan cannot make it (#242)."""
    admin = _admin(client)
    monkeypatch.setenv("OPENAI_API_KEY", OPERATOR_KEY)
    url = f"{API}/projects/{_project(client, admin)}/scans"
    for name in ("openai", "lmstudio", "agentrouter_codex", "nothing"):
        body = {"provider": name, "model": "m", "privacy_level": "L3", "send": True}
        refused = client.post(url, json=body, headers=admin)
        assert (refused.status_code, refused.json()["error"]["code"]) == (400, "provider_unknown")
    done = _scan(client, admin, "mock")
    found = client.get(f"{API}/scans/{done['id']}/findings", headers=admin).json()
    row = (found["items"] if isinstance(found, dict) else found)[0]
    review = {"provider": "openai", "model": "m"}
    refused = client.post(f"{API}/findings/{row['id']}/review", json=review, headers=admin)
    assert (refused.status_code, refused.json()["error"]["code"]) == (400, "provider_unknown")
    assert endpoint.seen == []

    chosen = {"default_provider": "openai", "default_model": "m"}
    assert client.put(f"{API}/settings", json=chosen, headers=admin).status_code == 200
    assert _scan(client, admin, "openai")["status"] == "completed"
    assert endpoint.keys() == {OPERATOR_KEY}


def test_a_saved_key_makes_a_provider_usable_and_deleting_it_ends_that(
    client: TestClient, endpoint: Endpoint
) -> None:
    admin = _admin(client)
    acme, globex = _org(client, admin, "acme"), _org(client, admin, "globex")
    assert _provider(client, acme, "openai") == {}
    needs_model = _save(client, acme, "openai", ACME_KEY)
    assert needs_model.json()["error"]["code"] == "model_required"
    saved = _save(client, acme, "openai", ACME_KEY, model="gpt-synthetic")
    assert saved.status_code == 200 and saved.json()["model"] == "gpt-synthetic"
    assert ACME_KEY not in saved.text

    row = _provider(client, acme, "openai")
    assert row["configured"] is True and row["sealed_key"] == "set"
    assert row["key_refs"] == [] and row["default_model"] == "gpt-synthetic"
    assert _provider(client, globex, "openai") == {}
    assert _provider(client, admin, "openai") == {}

    done = _scan(client, acme, "openai")
    assert done["status"] == "completed" and done["model"] == "gpt-synthetic", done
    assert set(endpoint.seen) == {("api.openai.com", ACME_KEY)}

    assert client.delete(f"{API}/providers/openai/key", headers=acme).status_code == 200
    endpoint.seen.clear()
    assert _provider(client, acme, "openai") == {}
    refused = client.post(f"{API}/providers/openai/test", headers=acme).json()
    assert refused["ok"] is False
    assert endpoint.seen == []


def test_the_model_saved_with_a_key_wins_over_the_servers_default(
    client: TestClient, endpoint: Endpoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The operator's default model belongs to the operator's key, not to one of a client."""
    admin = _admin(client)
    acme = _org(client, admin, "acme")
    monkeypatch.setenv("CODEKAVACH_AGENTROUTER_API_KEY", OPERATOR_KEY)
    chosen = {"default_provider": "agentrouter", "default_model": "model-of-the-server"}
    assert client.put(f"{API}/settings", json=chosen, headers=admin).status_code == 200
    assert _save(client, acme, "agentrouter", ACME_KEY, model="model-of-acme").status_code == 200
    assert _scan(client, acme, "agentrouter")["model"] == "model-of-acme"
    assert _scan(client, admin, "agentrouter")["model"] == "model-of-the-server"
    assert endpoint.keys() == {ACME_KEY, OPERATOR_KEY}


@pytest.mark.parametrize("inside", ["\r\n", "\t", "\0", " ", "\u20b9", "\u200b"])
def test_a_key_that_no_request_could_carry_is_refused(client: TestClient, inside: str) -> None:
    admin = _admin(client)
    refused = _save(client, admin, "agentrouter", f"{ACME_KEY}{inside}x")
    assert refused.status_code == 400 and refused.json()["error"]["code"] == "invalid_api_key"
    assert ACME_KEY not in refused.text
    assert client.get(f"{API}/providers/keys", headers=admin).json() == []


def test_a_key_that_no_longer_opens_is_missing_and_never_replaced_by_the_operators(
    client: TestClient, endpoint: Endpoint, monkeypatch: pytest.MonkeyPatch
) -> None:
    admin = _admin(client)
    monkeypatch.setenv("CODEKAVACH_AGENTROUTER_API_KEY", OPERATOR_KEY)
    assert _save(client, admin, "agentrouter", ACME_KEY).status_code == 200
    assert _provider(client, admin, "agentrouter")["configured"] is True
    monkeypatch.setenv("CODEKAVACH_SERVER_KEY", "ab" * 32)
    row = _provider(client, admin, "agentrouter")
    assert row["configured"] is False and row["sealed_key"] == "error"
    result = client.post(f"{API}/providers/agentrouter/test", headers=admin).json()
    assert result["ok"] is False, result
    assert endpoint.seen == []


def test_a_key_is_saved_only_for_a_provider_the_server_knows(client: TestClient) -> None:
    admin = _admin(client)
    targets = {
        row["id"]: row for row in client.get(f"{API}/providers/keys/targets", headers=admin).json()
    }
    assert {"agentrouter", "openai", "anthropic"} <= set(targets)
    assert not {"mock", "ollama", "lmstudio"} & set(targets)
    # The form offers names, not configuration ids.
    assert all(row["name"] != row["id"] for row in targets.values()), targets
    assert targets["agentrouter"]["default_model"] and not targets["openai"]["default_model"]
    for unknown in ("opnai", "mock", "ollama"):
        refused = _save(client, admin, unknown, ACME_KEY, model="m")
        assert refused.status_code == 400, refused.text
        assert refused.json()["error"]["code"] == "invalid_provider"
    assert client.get(f"{API}/providers/keys", headers=admin).json() == []


ENDPOINT = """
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        with open(sys.argv[1], "a", encoding="utf-8") as log:
            log.write(self.headers.get("Authorization", "none") + "\\n")
        choice = {"finish_reason": "stop", "message": {"content": sys.argv[2]}}
        body = json.dumps({"choices": [choice], "usage": {}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass

server = HTTPServer(("127.0.0.1", 0), Handler)
print(server.server_port, flush=True)
server.serve_forever()
"""


@pytest.fixture
def lab(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A model server in a process of its own, configured as the provider ``lab``."""
    log = tmp_path / "authorization.log"
    command = [sys.executable, "-c", ENDPOINT, str(log), VERDICT]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as process:
        try:
            assert process.stdout is not None
            port = int(process.stdout.readline())
            prefix = "CODEKAVACH_LLM__PROVIDERS__LAB__"
            monkeypatch.setenv(f"{prefix}KIND", "openai-compatible")
            monkeypatch.setenv(f"{prefix}BASE_URL", f"http://127.0.0.1:{port}/v1")
            monkeypatch.setenv(f"{prefix}MODEL", "lab-model")
            yield log
        finally:
            process.terminate()


@pytest.mark.parametrize("isolation", ["thread", "process"])
def test_a_queue_worker_uses_the_sealed_key_too(
    tmp_path: Path, lab: Path, isolation: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _config(tmp_path / "data", job_mode="queue", scan_isolation=isolation)
    app = create_app(config)
    double = Endpoint()
    with TestClient(app) as client:
        admin = _admin(client)
        assert _save(client, admin, "lab", ACME_KEY).status_code == 200
        scan_id = _start(client, admin, "lab")
        if isolation == "thread":  # sockets are blocked in this process: use the double
            original = Transport.__init__

            def with_double(self: Transport, *args: Any, **kwargs: Any) -> None:
                kwargs["http_transport"] = httpx.MockTransport(double)
                original(self, *args, **kwargs)

            monkeypatch.setattr(Transport, "__init__", with_double)
        assert run_worker(app.state.server, worker_id="w-keys", once=True) == 1
        body = client.get(f"{API}/scans/{scan_id}", headers=admin).json()
        assert body["status"] == "completed", body
    sent = (
        double.keys()
        if isolation == "thread"
        else {line.removeprefix("Bearer ") for line in lab.read_text("utf-8").splitlines()}
    )
    assert sent == {ACME_KEY}
    assert _files_with(tmp_path / "data", ACME_KEY, "memory:") == []
    assert ACME_KEY not in str(dict(os.environ))
