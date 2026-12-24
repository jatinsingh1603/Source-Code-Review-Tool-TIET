"""The OpenID Connect sign-in round trip against a fake issuer."""

from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.server.app import create_app
from codekavach.server.auth.oidc import OidcConfig, Provider
from codekavach.server.config import ServerConfig
from tests.unit.server.test_oidc import ISSUER, claims, fetch, token

API = "/api/v1"


def test_sign_in_links_the_identity_and_refuses_a_bad_state(tmp_path: Path) -> None:
    config = ServerConfig(
        data_dir=tmp_path, ui_dir=None, workers=1, seed=False,
        oidc=OidcConfig(ISSUER, "codekavach", "s3cret", ("example.org",),
                        public_url="http://testserver"),
    )  # fmt: skip
    app = create_app(config)
    nonces: list[str] = []

    def exchange(_provider: Provider, code: str, verifier: str, uri: str) -> Mapping[str, Any]:
        assert code == "the-code" and verifier and uri.endswith("/api/v1/auth/oidc/callback")
        return {"id_token": token(claims(nonce=nonces[-1], iat=None, exp=4_000_000_000))}

    app.state.oidc_fetch = fetch
    app.state.oidc_exchange = exchange
    with TestClient(app, follow_redirects=False) as client:
        assert client.get(f"{API}/auth/providers").json()["oidc"]["enabled"] is True
        start = client.get(f"{API}/auth/oidc/login")
        assert start.status_code == 302
        query = parse_qs(urlparse(start.headers["location"]).query)
        assert query["code_challenge_method"] == ["S256"] and "nonce" in query
        nonces.append(query["nonce"][0])
        wrong = client.get(f"{API}/auth/oidc/callback", params={"state": "x", "code": "the-code"})
        assert "sso_error=state" in wrong.headers["location"]

        start = client.get(f"{API}/auth/oidc/login")
        query = parse_qs(urlparse(start.headers["location"]).query)
        nonces.append(query["nonce"][0])
        done = client.get(
            f"{API}/auth/oidc/callback", params={"state": query["state"][0], "code": "the-code"}
        )
        assert urlparse(done.headers["location"]).path == "/", done.headers["location"]
        assert not urlparse(done.headers["location"]).fragment
        session_token = client.cookies["ck_session"]
        me = client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {session_token}"})
        assert me.status_code == 200 and me.json()["username"] == "asha@example.org"
        assert me.json()["role"] == "viewer"


def test_routes_answer_404_when_oidc_is_off(tmp_path: Path) -> None:
    config = ServerConfig(data_dir=tmp_path, ui_dir=None, workers=1, seed=False, oidc=None)
    with TestClient(create_app(config), follow_redirects=False) as client:
        assert client.get(f"{API}/auth/oidc/login").status_code == 404
        assert client.get(f"{API}/auth/providers").json()["oidc"]["enabled"] is False
