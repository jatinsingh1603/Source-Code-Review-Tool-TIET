"""Limits against callers who mean harm: guesses, large bodies, floods of refusals and renders."""

import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient
from sqlalchemy import select

from codekavach.cli.serve import serve_command
from codekavach.server import audit
from codekavach.server.app import create_app
from codekavach.server.auth import passwords
from codekavach.server.auth.passwords import hash_password, verify_password
from codekavach.server.config import ServerConfig
from codekavach.server.db.models import AuditEvent
from codekavach.server.jobs.reports import MAX_PER_OWNER, ReportRunner, TooManyRendersError
from codekavach.server.middleware import MAX_JSON_BYTES, UPLOAD_PATH
from tests.support.server import ADMIN, ADMIN_PASSWORD
from tests.unit.server.test_route_permissions import _api_routes

API = "/api/v1"


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    config = ServerConfig(data_dir=tmp_path, ui_dir=None, workers=1, seed=False,
                          admin_password=ADMIN_PASSWORD, force_password_change=False,
                          login_attempts_per_minute=3)  # fmt: skip
    with TestClient(create_app(config)) as running:
        yield running


def _admin(client: TestClient) -> dict[str, str]:
    answer = client.post(f"{API}/auth/login", json=ADMIN)
    assert answer.status_code == 200, answer.text
    client.cookies.clear()
    return {"Authorization": f"Bearer {answer.json()['token']}"}


def _login(client: TestClient, name: str, password: str) -> int:
    answer = client.post(f"{API}/auth/login", json={"username": name, "password": password})
    return int(answer.status_code)


def test_wrong_guesses_elsewhere_do_not_block_the_administrator(client: TestClient) -> None:
    app = client.app
    with TestClient(app, client=("203.0.113.9", 1)) as attacker:
        codes = [_login(attacker, "admin", "wrong") for _ in range(5)]
        assert codes == [401, 401, 401, 429, 429]
        assert _login(attacker, "admin", ADMIN_PASSWORD) == 429  # not even with the right one
        assert _login(client, "admin", ADMIN_PASSWORD) == 200


def test_the_name_and_the_address_of_an_account_share_one_budget(client: TestClient) -> None:
    admin = _admin(client)
    # pragma: allowlist nextline secret
    body = {"username": "asha", "password": "asha-first-password", "role": "viewer",
            "email": "asha@example.org"}  # fmt: skip
    assert client.post(f"{API}/users", json=body, headers=admin).status_code == 201
    names = ["asha", "asha@example.org", "ASHA", "asha"]
    assert [_login(client, name, "wrong") for name in names] == [401, 401, 401, 429]


def test_a_session_does_not_serve_to_guess_its_password(client: TestClient) -> None:
    admin = _admin(client)
    codes = [
        client.post(
            f"{API}/me/password",
            # pragma: allowlist nextline secret
            json={"current_password": "wrong", "new_password": "another-long-one"},
            headers=admin,
        ).status_code
        for _ in range(4)
    ]
    assert codes == [400, 400, 400, 429]


def test_a_stored_hash_cannot_ask_for_unbounded_work(monkeypatch: pytest.MonkeyPatch) -> None:
    good = hash_password("a-long-password")
    _, n, r, p, salt, digest = good.split("$")
    assert verify_password("a-long-password", good)
    # A changed parameter gives another digest as well: what counts is that nothing is computed.
    monkeypatch.setattr(passwords, "_derive", lambda *_: pytest.fail("the work was done"))
    for costly in ((2**20, r, p), (n, 1024, p), (n, r, 10**6), (0, r, p), (-1, r, p)):
        stored = "$".join(("scrypt", *map(str, costly), salt, digest))
        assert verify_password("a-long-password", stored) is False


def test_only_the_upload_routes_take_a_large_body(client: TestClient) -> None:
    admin = _admin(client)
    large = b"{" + b" " * MAX_JSON_BYTES + b"}"
    json_type = {"content-type": "application/json"}
    refused = client.post(f"{API}/auth/login", content=large, headers=json_type)
    assert refused.status_code == 413
    assert refused.json()["error"]["code"] == "body_too_large" and refused.json()["request_id"]

    def chunks() -> Iterator[bytes]:
        for start in range(0, len(large), 65536):
            yield large[start : start + 65536]

    chunked = client.post(f"{API}/auth/login", content=chunks(), headers=json_type)
    assert chunked.status_code == 413
    project = client.post(f"{API}/projects", json={"name": "p", "source": {"type": "upload"}},
                          headers=admin).json()["id"]  # fmt: skip
    archive = {"file": ("src.zip", bytes(2 * MAX_JSON_BYTES), "application/zip")}
    url = f"{API}/projects/{project}/upload"
    read = client.post(url, files=archive, headers=admin)
    assert read.status_code == 400, read.text  # read, and found to be no archive
    # Nobody without an account makes the server store a file, and the answer says why.
    assert client.post(url, files=archive).status_code == 401
    bad = {"Authorization": "Bearer ck_invalid"}
    assert client.post(url, files=archive, headers=bad).status_code == 401
    # A long list of values to protect is read too: it is past the JSON limit on purpose.
    values = f"{API}/projects/{project}/protected/values"
    many = {"values": "\n".join(f"synthetic-account-{n:040d}" for n in range(30_000))}
    assert len(many["values"]) > MAX_JSON_BYTES
    assert client.post(values, json=many, headers=admin).status_code == 201
    assert client.post(values, json=many).status_code == 401


def test_the_large_limit_covers_exactly_the_routes_that_take_a_file(client: TestClient) -> None:
    taking = {
        path
        for path, route in _api_routes(client.app.routes)  # type: ignore[attr-defined]
        if any("UploadFile" in str(field.field_info.annotation) for field in route.dependant.body_params)  # noqa: E501
    }  # fmt: skip
    assert taking == {
        path
        for path, _route in _api_routes(client.app.routes)  # type: ignore[attr-defined]
        if UPLOAD_PATH.fullmatch(path)
    }
    assert len(taking) == 2


def test_an_unknown_path_answers_like_every_other_error(client: TestClient) -> None:
    answer = client.get("/api/nothing/here", headers={"X-Request-ID": "trace-1"})
    assert answer.status_code == 404
    assert answer.json()["request_id"] == "trace-1" == answer.headers["X-Request-ID"]


def test_refusals_are_counted_not_listed_one_by_one(client: TestClient) -> None:
    admin = _admin(client)
    state = client.app.state.server  # type: ignore[attr-defined]
    # pragma: allowlist nextline secret
    body = {"username": "vik", "password": "vik-first-password", "role": "viewer"}
    assert client.post(f"{API}/users", json=body, headers=admin).status_code == 201
    who = {key: body[key] for key in ("username", "password")}
    token = client.post(f"{API}/auth/login", json=who).json()["token"]
    headers = {"Authorization": f"Bearer {token}"}
    client.cookies.clear()
    for _ in range(40):
        assert client.put(f"{API}/settings", json={}, headers=headers).status_code == 403
    audit.flush(state.db)
    with state.db.transaction() as session:
        denied = session.scalars(select(AuditEvent).where(AuditEvent.outcome == "denied")).all()
    assert [(row.actor, row.action) for row in denied] == [("vik", f"PUT {API}/settings")]


def test_one_person_cannot_fill_the_queue_of_reports(tmp_path: Path) -> None:
    runner = ReportRunner()
    go = threading.Event()

    def work(_task: object) -> Path:
        assert go.wait(30)
        return tmp_path

    try:
        for index in range(MAX_PER_OWNER):
            runner.start(tmp_path / str(index), "pdf", work, "asha")
        with pytest.raises(TooManyRendersError):
            runner.start(tmp_path / "more", "pdf", work, "asha")
        runner.start(tmp_path / "0", "pdf", work, "asha")  # asking again for one of them
        theirs = runner.start(tmp_path / "other", "csv", work, "bela")
        go.set()
        assert runner.wait(tmp_path / "other", theirs, 30)
    finally:
        go.set()
        runner.shutdown()


@pytest.mark.allow_hosts(["127.0.0.1"])
def test_only_a_named_proxy_says_whom_a_request_stands_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The real server on a real socket: Uvicorn, not the test client, reads these headers."""
    import httpx  # noqa: PLC0415
    import uvicorn  # noqa: PLC0415

    served: dict[str, object] = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **options: served.update(options, app=app))
    seen = {}
    for listed in ("127.0.0.1", "192.0.2.0/24", ""):
        monkeypatch.setenv("CODEKAVACH_SERVER_TRUSTED_PROXIES", listed)
        monkeypatch.setenv("CODEKAVACH_ADMIN_PASSWORD", ADMIN_PASSWORD)
        monkeypatch.setenv("CODEKAVACH_SERVER_DATA_DIR", str(tmp_path / (listed[:5] or "none")))
        serve_command(port=8080)
        config = uvicorn.Config(served["app"], port=0, log_level="error",  # type: ignore[arg-type]
                                proxy_headers=bool(served["proxy_headers"]),
                                forwarded_allow_ips=served["forwarded_allow_ips"])  # type: ignore[arg-type]  # fmt: skip
        running = uvicorn.Server(config)
        thread = threading.Thread(target=running.run, daemon=True)
        thread.start()
        while not running.started:
            assert thread.is_alive(), "the server did not start"
            thread.join(0.02)
        port = running.servers[0].sockets[0].getsockname()[1]
        answer = httpx.post(f"http://127.0.0.1:{port}{API}/auth/login", json=ADMIN, headers={
            "X-Forwarded-For": "198.51.100.7", "X-Forwarded-Proto": "https"})  # fmt: skip
        assert answer.status_code == 200, answer.text
        state = served["app"].state.server  # type: ignore[attr-defined]
        audit.flush(state.db)
        with state.db.transaction() as session:
            client = session.scalars(
                select(AuditEvent.client).where(AuditEvent.action == "auth.login")
            ).one()
        seen[listed] = (client, "secure" in answer.headers["set-cookie"].lower())
        running.should_exit = True
        thread.join(30)
    assert seen == {
        "127.0.0.1": ("198.51.100.7", True),
        "192.0.2.0/24": ("127.0.0.1", False),
        "": ("127.0.0.1", False),
    }


@pytest.mark.parametrize("wrong", ["*", "proxy.internal", "10.0.0.0/99"])
def test_a_proxy_is_an_address_not_everybody(wrong: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CODEKAVACH_SERVER_TRUSTED_PROXIES", wrong)
    with pytest.raises(ValueError, match="CODEKAVACH_SERVER_TRUSTED_PROXIES"):
        ServerConfig()
