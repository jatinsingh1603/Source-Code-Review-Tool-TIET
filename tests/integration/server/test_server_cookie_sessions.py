"""Browser sessions: an httponly session cookie, and a double-submit CSRF token on changes."""

from pathlib import Path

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
