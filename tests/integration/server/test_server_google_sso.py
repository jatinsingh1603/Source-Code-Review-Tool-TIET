"""Google sign-in: off without configuration; the full flow with the token endpoint replaced."""

import base64
import json
import logging
import time
from collections.abc import Callable, Iterator, Mapping
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.server.app import create_app
from codekavach.server.auth import google
from codekavach.server.config import ServerConfig
from codekavach.server.middleware import ACCESS_LOGGER
from tests.support.server import ADMIN_PASSWORD

API = "/api/v1"
CLIENT_ID = "test-client.apps.googleusercontent.com"
BASE = "http://testserver"


def _config(tmp_path: Any, sso: google.GoogleSso | None, attempts: int = 1000) -> ServerConfig:
    return ServerConfig(
        # pragma: allowlist nextline secret
        data_dir=tmp_path, ui_dir=None, workers=1, admin_password=ADMIN_PASSWORD,
        force_password_change=False,
        login_attempts_per_minute=attempts, google=sso,
    )  # fmt: skip


def _sso(**changes: Any) -> google.GoogleSso:
    if not {"allowed_domains", "allowed_emails"} & set(changes):
        changes["allowed_domains"] = (google.ANYONE,)
    # pragma: allowlist nextline secret
    return google.GoogleSso(client_id=CLIENT_ID, client_secret="test-secret-value", **changes)


def _session_of(response: Any) -> str:
    """The session token of a completed sign-in, which only the httponly cookie carries."""
    cookies = response.headers.get_list("set-cookie")
    (cookie,) = [each for each in cookies if each.startswith("ck_session=")]
    assert "HttpOnly" in cookie and "max-age" not in cookie.lower()  # it ends with the browser
    return str(cookie.split(";")[0].partition("=")[2])


def _id_token(claims: Mapping[str, Any]) -> str:
    def part(value: Any) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

    return f"{part({'alg': 'RS256'})}.{part(claims)}.c2ln"


Flow = Callable[..., Any]


@pytest.fixture
def flow(tmp_path: Any) -> Iterator[Flow]:
    """``flow(sso, **claim changes)`` runs login and callback and returns the last response."""
    clients: list[TestClient] = []

    def run(
        sso: google.GoogleSso | None = None,
        *,
        state: str | None = None,
        attempts: int = 1000,
        **changes: Any,
    ) -> Any:
        app = create_app(_config(tmp_path, sso or _sso(), attempts))
        base = (sso.public_url if sso else "") or BASE
        client = TestClient(app, base_url=base, follow_redirects=False)
        client.__enter__()
        clients.append(client)
        start = client.get(f"{API}/auth/google/login")
        assert start.status_code == 302
        query = parse_qs(urlsplit(start.headers["location"]).query)
        seen: dict[str, str] = {}

        def exchange(
            config: google.GoogleSso, code: str, verifier: str, callback: str
        ) -> Mapping[str, Any]:
            seen.update(code=code, verifier=verifier, callback=callback)
            claims = {
                "iss": "https://accounts.google.com",
                "aud": config.client_id,
                "exp": int(time.time()) + 300,
                "nonce": query["nonce"][0],
                "email": "Asha@Example.edu",
                "email_verified": True,
                "name": "Asha Rao",
            }
            claims.update(changes)
            return {"id_token": _id_token(claims)}

        app.state.google_exchange = exchange
        response = client.get(
            f"{API}/auth/google/callback",
            params={"code": "the-code", "state": state or query["state"][0]},
        )
        cookie = start.cookies[google.STATE_COOKIE]

        def again() -> Any:
            client.cookies.set(google.STATE_COOKIE, cookie)
            return client.get(
                f"{API}/auth/google/callback",
                params={"code": "the-code", "state": state or query["state"][0]},
            )

        response.again = again
        response.client = client
        response.seen = seen
        response.query = query
        return response

    yield run
    for client in clients:
        client.__exit__(None, None, None)


def test_off_without_configuration(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (google.CLIENT_ID_ENV, google.CLIENT_SECRET_ENV):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(f"{name}_FILE", raising=False)
    config = ServerConfig(data_dir=tmp_path, ui_dir=None, workers=1)
    assert config.google is None
    with TestClient(create_app(config), follow_redirects=False) as client:
        assert client.get(f"{API}/auth/providers").json()["google"] == {"enabled": False}
        assert client.get(f"{API}/auth/google/login").status_code == 404
        assert client.get(f"{API}/auth/google/callback?code=x&state=y").status_code == 404


def test_settings_come_from_the_environment(tmp_path: Any) -> None:
    secret_file = tmp_path / "secret"
    secret_file.write_text("from-a-file\n", encoding="utf-8")
    env = {
        google.CLIENT_ID_ENV: CLIENT_ID,
        f"{google.CLIENT_SECRET_ENV}_FILE": str(secret_file),
        google.ALLOWED_DOMAINS_ENV: "Example.edu, thapar.edu",
        google.ALLOWED_EMAILS_ENV: "guest@gmail.com",
        google.DEFAULT_ROLE_ENV: "superuser",
        google.PUBLIC_URL_ENV: "https://kavach.example.edu/",
    }
    sso = google.from_env(env)
    assert sso is not None
    assert sso.client_secret == "from-a-file"  # pragma: allowlist secret
    assert sso.default_role == "viewer"
    assert sso.public_url == "https://kavach.example.edu"
    assert sso.allows("x@thapar.edu") and sso.allows("Guest@gmail.com")
    assert not sso.allows("other@gmail.com")
    assert "from-a-file" not in repr(sso)
    assert google.from_env({google.CLIENT_ID_ENV: CLIENT_ID}) is None


def test_the_start_up_line_says_who_may_sign_in_and_flags_an_open_server() -> None:
    restricted = _sso(allowed_domains=("thapar.edu",), allowed_emails=("guest@gmail.com",))
    assert restricted.describe() == "on for thapar.edu, guest@gmail.com (new accounts: viewer)"
    unrestricted = _sso().describe()
    assert "ANY verified Google account" in unrestricted
    assert google.ALLOWED_DOMAINS_ENV in unrestricted
    assert "test-secret-value" not in restricted.describe() + unrestricted


def test_login_redirects_to_google_with_state_nonce_and_pkce(tmp_path: Any) -> None:
    with TestClient(create_app(_config(tmp_path, _sso())), follow_redirects=False) as client:
        assert client.get(f"{API}/auth/providers").json()["google"] == {"enabled": True}
        response = client.get(f"{API}/auth/google/login")
    assert response.status_code == 302
    target = urlsplit(response.headers["location"])
    assert f"{target.scheme}://{target.netloc}{target.path}" == google.AUTH_URL
    query = {key: value[0] for key, value in parse_qs(target.query).items()}
    assert query["client_id"] == CLIENT_ID
    assert query["redirect_uri"] == f"{BASE}/api/v1/auth/google/callback"
    assert query["response_type"] == "code"
    assert query["scope"] == "openid email profile"
    assert query["code_challenge_method"] == "S256"
    assert query["prompt"] == "select_account"
    assert query["state"] and query["nonce"] and query["code_challenge"]
    cookie = response.headers["set-cookie"]
    assert "HttpOnly" in cookie and "samesite=lax" in cookie.lower()
    assert "test-secret-value" not in response.headers["location"]


def test_happy_path_creates_a_viewer_and_issues_a_session_token(flow: Flow) -> None:
    response = flow()
    assert response.status_code == 302
    location = response.headers["location"]
    assert location == f"{BASE}/", "the address carries nothing of the session"
    assert "?" not in location
    assert response.seen["callback"] == f"{BASE}/api/v1/auth/google/callback"
    assert response.seen["code"] == "the-code"
    token = _session_of(response)
    me = response.client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    body = me.json()
    assert body["username"] == "asha@example.edu"
    assert body["display_name"] == "Asha Rao"
    assert body["role"] == "viewer"
    # The account has no usable local password.
    login = response.client.post(
        f"{API}/auth/login", json={"username": "asha@example.edu", "password": ""}
    )
    assert login.status_code in {401, 422}


def test_public_url_and_default_role_are_used(flow: Flow) -> None:
    sso = _sso(public_url="https://kavach.example.edu", default_role="developer")
    response = flow(sso)
    assert response.query["redirect_uri"][0] == (
        "https://kavach.example.edu/api/v1/auth/google/callback"
    )
    assert response.headers["location"] == "https://kavach.example.edu/"
    assert all(
        "Secure" in c
        for c in response.headers.get_list("set-cookie")
        if c.startswith(("ck_session=", "ck_csrf="))
    )
    token = _session_of(response)
    me = response.client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.json()["role"] == "developer"


@pytest.mark.parametrize(
    ("changes", "code"),
    [
        ({"state": "forged"}, "state"),
        ({"aud": "someone-else.apps.googleusercontent.com"}, "token"),
        ({"iss": "https://evil.example"}, "token"),
        ({"nonce": "replayed"}, "token"),
        ({"exp": 1}, "token"),
        ({"email_verified": False}, "unverified"),
    ],
)
def test_failures_redirect_with_a_short_code(
    flow: Flow, changes: dict[str, Any], code: str
) -> None:
    response = flow(**changes)
    assert response.status_code == 302
    assert response.headers["location"] == f"{BASE}/login?sso_error={code}"


def test_an_empty_allow_list_refuses_a_stranger(flow: Flow) -> None:
    refused = flow(_sso(allowed_domains=()))
    assert refused.headers["location"] == f"{BASE}/login?sso_error=not_allowed"


def test_credentials_without_an_allow_list_leave_google_sign_in_off() -> None:
    env = {
        google.CLIENT_ID_ENV: CLIENT_ID,
        # pragma: allowlist nextline secret
        google.CLIENT_SECRET_ENV: "test-secret-value",
    }
    assert google.from_env(env) is None
    reason = google.off_reason(env)
    assert reason is not None and google.ALLOWED_DOMAINS_ENV in reason
    assert google.off_reason({}) is None  # not configured at all: nothing to say
    chosen = google.from_env({**env, google.ALLOWED_EMAILS_ENV: "asha@example.edu"})
    assert chosen is not None
    assert chosen.allows("Asha@Example.edu") and not chosen.allows("eve@example.edu")
    everyone = google.from_env({**env, google.ALLOWED_DOMAINS_ENV: "*"})
    assert everyone is not None and everyone.allows("stranger@gmail.com")


def test_disallowed_domain_is_refused_and_allowed_one_passes(flow: Flow) -> None:
    refused = flow(_sso(allowed_domains=("thapar.edu",)))
    assert refused.headers["location"] == f"{BASE}/login?sso_error=not_allowed"
    allowed = flow(_sso(allowed_domains=("example.edu",)), hd="example.edu")
    assert _session_of(allowed)


def test_a_personal_account_under_a_listed_domain_is_refused(flow: Flow) -> None:
    """Without ``hd`` nobody at the domain manages the account: its owner may have left."""
    personal = flow(_sso(allowed_domains=("example.edu",)))
    assert personal.headers["location"] == f"{BASE}/login?sso_error=not_allowed"
    named = flow(_sso(allowed_emails=("asha@example.edu",)))
    assert _session_of(named)
    gmail = _sso(allowed_domains=("gmail.com",))
    assert gmail.admits("asha@gmail.com", "") and not gmail.admits("asha@example.edu", "x.edu")


def test_callback_without_the_state_cookie_is_refused(tmp_path: Any) -> None:
    with TestClient(create_app(_config(tmp_path, _sso())), follow_redirects=False) as client:
        response = client.get(f"{API}/auth/google/callback?code=x&state=y")
    assert response.headers["location"] == f"{BASE}/login?sso_error=state"


def test_existing_user_keeps_their_role(flow: Flow, tmp_path: Any) -> None:
    first = flow()
    client = first.client
    admin = client.post(
        f"{API}/auth/login",
        json={"username": "admin", "password": ADMIN_PASSWORD},  # pragma: allowlist secret
    ).json()["token"]
    headers = {"Authorization": f"Bearer {admin}"}
    users = client.get(f"{API}/users", headers=headers).json()
    user_id = next(user["id"] for user in users if user["username"] == "asha@example.edu")
    assert (
        client.patch(f"{API}/users/{user_id}", json={"role": "auditor"}, headers=headers)
    ).status_code == 200
    second = flow()
    token = _session_of(second)
    me = second.client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.json()["role"] == "auditor"


def test_the_callback_query_is_kept_out_of_the_access_log(
    tmp_path: Any, caplog: pytest.LogCaptureFixture
) -> None:
    logger = logging.getLogger(ACCESS_LOGGER)
    with (
        TestClient(create_app(_config(tmp_path, _sso()))),
        caplog.at_level(logging.INFO, logger=ACCESS_LOGGER),
    ):
        logger.info(
            '%s - "%s %s HTTP/%s" %d',
            "127.0.0.1:1", "GET", f"{API}/auth/google/callback?state=st-123&code=4/one-time",
            "1.1", 302,
        )  # fmt: skip
    assert "one-time" not in caplog.text and "st-123" not in caplog.text
    assert f"{API}/auth/google/callback?[redacted]" in caplog.text


def _admin_headers(client: TestClient) -> dict[str, str]:
    login = client.post(f"{API}/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD})
    return {"Authorization": f"Bearer {login.json()['token']}"}


def test_a_local_account_in_another_case_is_reused_not_duplicated(
    flow: Flow, tmp_path: Any
) -> None:
    with TestClient(create_app(_config(tmp_path, _sso()))) as client:
        headers = _admin_headers(client)
        created = client.post(
            f"{API}/users",
            json={
                "username": "Asha@Example.edu",
                "password": "a-long-local-pass-1",  # pragma: allowlist secret
                "role": "developer",
            },
            headers=headers,
        )
        assert created.status_code in {200, 201}, created.text
    response = flow()
    token = _session_of(response)
    me = response.client.get(f"{API}/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.json()["username"] == "Asha@Example.edu"
    assert me.json()["role"] == "developer"
    users = response.client.get(f"{API}/users", headers=_admin_headers(response.client)).json()
    assert [u["username"] for u in users if u["username"].lower() == "asha@example.edu"] == [
        "Asha@Example.edu"
    ]


def test_failed_callbacks_are_rate_limited_per_client_and_successes_are_free(flow: Flow) -> None:
    failing = flow(attempts=2, aud="someone-else")
    assert failing.headers["location"].endswith("sso_error=token")
    assert failing.again().headers["location"].endswith("sso_error=token")
    assert failing.again().headers["location"] == f"{BASE}/login?sso_error=rate_limited"
    passing = flow(attempts=1)
    assert _session_of(passing)
    assert _session_of(passing.again())


def test_a_disabled_account_cannot_sign_in_with_google(flow: Flow) -> None:
    first = flow()
    headers = _admin_headers(first.client)
    users = first.client.get(f"{API}/users", headers=headers).json()
    user_id = next(user["id"] for user in users if user["username"] == "asha@example.edu")
    patched = first.client.patch(f"{API}/users/{user_id}", json={"active": False}, headers=headers)
    assert patched.status_code == 200
    assert flow().headers["location"] == f"{BASE}/login?sso_error=disabled"


def test_sign_ins_and_refusals_are_audited_without_the_code_or_tokens(flow: Flow) -> None:
    flow(email_verified=False)
    done = flow()
    token = _session_of(done)
    entries = done.client.get(f"{API}/audit", headers=_admin_headers(done.client)).json()
    text = json.dumps(entries)
    assert '"method": "google"' in text and "unverified" in text and "user.create" in text
    assert "the-code" not in text and token not in text and "test-secret-value" not in text


class _Answer:
    def __init__(self, status_code: int, body: Any) -> None:
        self.status_code = status_code
        self._body = body

    def json(self) -> Any:
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


def test_the_code_exchange_posts_the_verifier_and_reads_the_answer(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: dict[str, Any] = {}

    def post(url: str, **kwargs: Any) -> _Answer:
        sent.update(url=url, **kwargs)
        return _Answer(200, {"id_token": "a.b.c"})

    monkeypatch.setattr(httpx, "post", post)
    answer = google.exchange_code(_sso(), "the-code", "the-verifier", f"{BASE}/cb")
    assert answer == {"id_token": "a.b.c"}
    assert sent["url"] == "https://oauth2.googleapis.com/token"
    assert sent["timeout"] == google.TOKEN_TIMEOUT_SECONDS
    assert sent["data"] == {
        "grant_type": "authorization_code",
        "code": "the-code",
        "client_id": CLIENT_ID,
        "client_secret": "test-secret-value",  # pragma: allowlist secret
        "redirect_uri": f"{BASE}/cb",
        "code_verifier": "the-verifier",
    }


@pytest.mark.parametrize(
    "answer",
    [
        _Answer(400, {"error": "invalid_grant"}),
        _Answer(200, ["not", "an", "object"]),
        _Answer(200, ValueError("not JSON")),
        None,
    ],
)
def test_a_failed_code_exchange_is_one_short_error(
    monkeypatch: pytest.MonkeyPatch, answer: _Answer | None
) -> None:
    def post(url: str, **kwargs: Any) -> _Answer:
        if answer is None:
            raise httpx.ConnectError("no route")
        return answer

    monkeypatch.setattr(httpx, "post", post)
    with pytest.raises(google.SsoError) as caught:
        google.exchange_code(_sso(), "the-code", "the-verifier", f"{BASE}/cb")
    assert caught.value.code == "exchange"
    assert "test-secret-value" not in str(caught.value)
