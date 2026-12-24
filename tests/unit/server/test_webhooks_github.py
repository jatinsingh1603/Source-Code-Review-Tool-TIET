"""``POST /webhooks/github``: the public route in front of the GitHub App."""

import hashlib
import hmac
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient
from sqlalchemy import select

from codekavach.config import Settings
from codekavach.server import audit
from codekavach.server.app import create_app
from codekavach.server.config import ServerConfig
from codekavach.server.db.models import AuditEvent, JobRow
from codekavach.server.github_app import AppAccess
from codekavach.server.middleware import MAX_JSON_BYTES, MAX_WEBHOOK_BYTES
from tests.support.github_fake import FakeGitHub

HOOK = "/api/v1/webhooks/github"
SECRET = "webhook-secret-of-the-test"  # pragma: allowlist secret
PREFIX = "CODEKAVACH_INTEGRATIONS__GITHUB__"


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    monkeypatch.setenv("TEST_APP_HOOK", SECRET)
    for name, value in (("ENABLED", "true"), ("APP_ID", "42"), ("INSTALLATION_ID", "9"),
                        ("APP_PRIVATE_KEY", "env:NOT_READ"),
                        ("WEBHOOK_SECRET", "env:TEST_APP_HOOK")):  # fmt: skip
        monkeypatch.setenv(PREFIX + name, value)
    app = create_app(
        ServerConfig(data_dir=tmp_path / "data", ui_dir=None, workers=1),
        github_signer=lambda _data: b"x",
        github_connect=lambda _token: FakeGitHub().client(),
    )
    yield TestClient(app)  # without its lifespan, so no worker takes a job
    app.state.server.close()


def post(client: TestClient, body: bytes, *, secret: str = SECRET, **headers: str) -> Any:
    signature = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    given = {"X-GitHub-Event": "ping", "X-GitHub-Delivery": "d1", "X-Hub-Signature-256": signature}
    return client.post(HOOK, content=body, headers={**given, **headers})


def events(client: TestClient) -> list[AuditEvent]:
    state = client.app.state.server  # type: ignore[attr-defined]
    audit.flush(state.db)
    with state.db.transaction() as session:
        found = list(session.scalars(select(AuditEvent)))
        session.expunge_all()
        return [event for event in found if event.action == "github.webhook"]


def jobs(client: TestClient) -> int:
    with client.app.state.server.db.transaction() as session:  # type: ignore[attr-defined]
        return len(list(session.scalars(select(JobRow))))


def test_a_signed_delivery_needs_no_account(client: TestClient) -> None:
    answer = post(client, b"{}")
    assert (answer.status_code, answer.json()) == (202, {"ok": True, "status": "ignored"})


def test_a_refusal_says_nothing_and_does_not_fill_the_audit_log(client: TestClient) -> None:
    push = b'{"installation": {"id": 9}, "action": "deleted"}'
    name = {"X-GitHub-Event": "installation"}
    answers = [post(client, push, secret="wrong", **name) for _ in range(15)]
    answers.append(client.post(HOOK, content=push, headers=name))
    assert {answer.status_code for answer in answers} == {401}
    assert {answer.json()["error"]["message"] for answer in answers} == {"refused"}
    assert jobs(client) == 0
    assert [event.outcome for event in events(client)] == ["denied"]  # the rest are counted
    assert post(client, push, **name).json()["status"] == "queued"


def test_a_body_over_the_limit_is_refused(client: TestClient) -> None:
    sent = 0

    def chunks() -> Iterator[bytes]:
        nonlocal sent
        for _ in range(20):
            sent += 1
            yield b"x" * 1024 * 1024

    assert client.post(HOOK, content=chunks()).status_code == 413
    # A push of thousands of commits is larger than any other body without a sign-in may be.
    push = b'{"padding": "' + b"x" * MAX_JSON_BYTES + b'"}'
    assert post(client, push).status_code == 202
    assert post(client, b"x" * (MAX_WEBHOOK_BYTES + 1)).status_code == 413


@pytest.mark.parametrize(
    ("body", "headers"),
    [
        (b"not json", {}),
        (b"[" * 200_000, {}),
        (b"\xff\xfe\x00", {}),
        (b"{}", {"X-GitHub-Delivery": ""}),
        (b"{}", {"X-GitHub-Delivery": "d" * 101}),
        (b"{}", {"X-GitHub-Event": "e" * 101}),
    ],
)
def test_a_signed_body_that_cannot_be_read_is_a_bad_request(
    client: TestClient, body: bytes, headers: dict[str, str]
) -> None:
    answer = post(client, body, **headers)
    assert (answer.status_code, answer.json()["error"]["code"]) == (400, "webhook_invalid")


def test_without_an_app_there_is_no_such_endpoint(tmp_path: Path) -> None:
    app = create_app(ServerConfig(data_dir=tmp_path / "data", ui_dir=None, workers=1))
    assert app.state.github_app is None
    assert post(TestClient(app), b"{}").status_code == 404
    assert post(TestClient(app), b"x" * (MAX_JSON_BYTES + 1)).status_code == 413
    app.state.server.close()


@pytest.mark.parametrize(
    ("api", "host"),
    [
        ("https://api.github.com/", "https://github.com"),
        ("https://ghe.example.org/api/v3", "https://ghe.example.org"),
        ("https://ghe.example.org:8443/api/v3/", "https://ghe.example.org:8443"),
    ],
)
def test_commits_come_from_the_server_the_operator_named(api: str, host: str) -> None:
    settings = Settings.model_validate({"integrations": {"github": {"api_url": api}}})
    assert AppAccess(settings, tokens=Any, connect=Any).host == host  # type: ignore[arg-type]


def test_an_app_that_is_switched_off_does_not_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name, value in (("APP_ID", "42"), ("INSTALLATION_ID", "9"),
                        ("APP_PRIVATE_KEY", "env:NOT_READ"),
                        ("WEBHOOK_SECRET", "env:NOT_READ")):  # fmt: skip
        monkeypatch.setenv(PREFIX + name, value)
    app = create_app(ServerConfig(data_dir=tmp_path / "data", ui_dir=None, workers=1))
    assert app.state.github_app is None
    app.state.server.close()
