"""Browser sessions: an httponly session cookie, and a double-submit CSRF token on changes."""

import io
import zipfile
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.server.app import create_app
from codekavach.server.config import ServerConfig
from tests.support.server import ADMIN_PASSWORD

API = "/api/v1"


def test_cookie_session_needs_the_csrf_token_to_change_anything(tmp_path: Path) -> None:
    config = ServerConfig(
        data_dir=tmp_path, ui_dir=None, workers=1, seed=False, admin_password=ADMIN_PASSWORD,
        force_password_change=False,
        login_attempts_per_minute=100,
    )  # fmt: skip
    with TestClient(create_app(config)) as client:
        login = client.post(
            f"{API}/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD}
        )
        cookies = login.headers.get_list("set-cookie")
        session = next(c for c in cookies if c.startswith("ck_session="))
        assert "HttpOnly" in session and "samesite=lax" in session.lower()
        csrf_cookie = next(c for c in cookies if c.startswith("ck_csrf="))
        assert "HttpOnly" not in csrf_cookie
        csrf = client.cookies["ck_csrf"]

        me = client.get(f"{API}/auth/me")  # no Authorization header: the cookie signs in
        assert me.status_code == 200 and me.json()["username"] == "admin"
        assert me.headers["Cache-Control"] == "no-store"

        body = {"name": "via cookie", "source": {"type": "upload"}}
        refused = client.post(f"{API}/projects", json=body)
        assert refused.status_code == 403 and refused.json()["error"]["code"] == "csrf_failed"
        wrong = client.post(f"{API}/projects", json=body, headers={"X-CSRF-Token": "guess"})
        assert wrong.status_code == 403
        made = client.post(f"{API}/projects", json=body, headers={"X-CSRF-Token": csrf})
        assert made.status_code == 201, made.text

        out = client.post(f"{API}/auth/logout", headers={"X-CSRF-Token": csrf})
        assert out.status_code == 200
        assert "ck_session" not in client.cookies
        assert client.get(f"{API}/auth/me").status_code == 401


def _client(tmp_path: Path) -> TestClient:
    return TestClient(create_app(ServerConfig(
        data_dir=tmp_path, ui_dir=None, workers=1, seed=False, admin_password=ADMIN_PASSWORD,
        force_password_change=False, login_attempts_per_minute=100,
    )))  # fmt: skip


def _sign_in(client: TestClient, **more: Any) -> Any:
    body = {"username": "admin", "password": ADMIN_PASSWORD, "session": "cookie", **more}
    answer = client.post(f"{API}/auth/login", json=body)
    assert answer.status_code == 200, answer.text
    return answer


def test_a_browser_is_never_told_its_token(tmp_path: Path) -> None:
    with _client(tmp_path) as client:
        answer = _sign_in(client)
        token = client.cookies["ck_session"]
        assert "token" not in answer.json() and answer.json()["token_type"] == "cookie"
        assert token not in answer.text and token not in client.cookies["ck_csrf"]
        assert client.get(f"{API}/auth/me").json()["username"] == "admin"


def test_the_cookies_outlast_the_browser_only_when_asked(tmp_path: Path) -> None:
    with _client(tmp_path) as client:
        for remember, lifetime in ((False, None), (True, "max-age=43200")):
            cookies = _sign_in(client, remember=remember).headers.get_list("set-cookie")
            assert len(cookies) == 2
            for cookie in cookies:
                assert (
                    (lifetime in cookie.lower()) if lifetime else ("max-age" not in cookie.lower())
                )


def test_the_csrf_value_belongs_to_one_session(tmp_path: Path) -> None:
    """A pair of cookie and header that somebody else chose proves nothing."""
    with _client(tmp_path) as client:
        _sign_in(client)
        body = {"name": "forged", "source": {"type": "upload"}}
        forged = f"ck_session={client.cookies['ck_session']}; ck_csrf=chosen"
        client.cookies.clear()
        refused = client.post(f"{API}/projects", json=body,
                              headers={"Cookie": forged, "X-CSRF-Token": "chosen"})  # fmt: skip
        assert refused.status_code == 403 and refused.json()["error"]["code"] == "csrf_failed"


def test_a_session_from_before_the_upgrade_gets_the_new_csrf_value(tmp_path: Path) -> None:
    with _client(tmp_path) as client:
        _sign_in(client)
        token = client.cookies["ck_session"]
        client.cookies.clear()
        old = {"Cookie": f"ck_session={token}; ck_csrf=a-random-value"}
        renewed = client.get(f"{API}/auth/me", headers=old).cookies["ck_csrf"]
        body = {"name": "p", "source": {"type": "upload"}}
        made = client.post(f"{API}/projects", json=body, headers={
            "Cookie": f"ck_session={token}", "X-CSRF-Token": renewed})  # fmt: skip
        assert made.status_code == 201, made.text


def test_signing_in_again_ends_the_former_session_of_the_browser(tmp_path: Path) -> None:
    with _client(tmp_path) as client:
        _sign_in(client)
        former = client.cookies["ck_session"]
        _sign_in(client)
        assert client.cookies["ck_session"] != former
        client.cookies.clear()
        headers = {"Authorization": f"Bearer {former}"}
        assert client.get(f"{API}/auth/me", headers=headers).status_code == 401


def test_cookies_of_an_ended_session_are_taken_back(tmp_path: Path) -> None:
    with _client(tmp_path) as client:
        client.cookies.set("ck_session", "ck_ended")
        client.cookies.set("ck_csrf", "x")
        answer = client.get(f"{API}/auth/me")
        assert answer.status_code == 401
        cleared = " ".join(answer.headers.get_list("set-cookie")).lower()
        assert "ck_session=" in cleared and "ck_csrf=" in cleared and "max-age=0" in cleared


def test_an_upload_needs_the_cookie_and_the_header(tmp_path: Path) -> None:
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as made:
        made.writestr("app.py", "print(1)\n")
    files = {"file": ("src.zip", archive.getvalue(), "application/zip")}
    with _client(tmp_path) as client:
        _sign_in(client)
        csrf = {"X-CSRF-Token": client.cookies["ck_csrf"]}
        project = client.post(f"{API}/projects", json={"name": "p", "source": {"type": "upload"}},
                              headers=csrf).json()["id"]  # fmt: skip
        url = f"{API}/projects/{project}/upload"
        assert client.post(url, files=files).status_code == 403
        assert client.post(url, files=files, headers=csrf).status_code == 200


def test_the_api_limit_counts_a_cookie_session_as_one_caller(tmp_path: Path) -> None:
    config = ServerConfig(data_dir=tmp_path, ui_dir=None, workers=1, seed=False,
                          admin_password=ADMIN_PASSWORD, force_password_change=False,
                          api_requests_per_minute=6)  # fmt: skip
    app = create_app(config)
    with TestClient(app) as client:
        _sign_in(client)
        for number in range(6):
            with TestClient(app, client=(f"198.51.100.{number}", 1)) as elsewhere:
                elsewhere.cookies.update(client.cookies)
                assert elsewhere.get(f"{API}/auth/me").status_code == 200
        with TestClient(app, client=("198.51.100.99", 1)) as elsewhere:
            elsewhere.cookies.update(client.cookies)
            assert elsewhere.get(f"{API}/auth/me").status_code == 429


def test_cookies_are_secure_when_people_use_https(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with _client(tmp_path) as client:
        monkeypatch.setenv("CODEKAVACH_PUBLIC_URL", "https://kavach.example.edu")
        assert all("Secure" in c for c in _sign_in(client).headers.get_list("set-cookie"))
        monkeypatch.delenv("CODEKAVACH_PUBLIC_URL")
        client.cookies.clear()
        assert not any("Secure" in c for c in _sign_in(client).headers.get_list("set-cookie"))
