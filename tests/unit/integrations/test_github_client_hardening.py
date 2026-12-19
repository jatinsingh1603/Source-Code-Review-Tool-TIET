"""GitHub client: entity tags, rate-limit codes, App tokens, SARIF caps (E34-01). No network."""

import json
import stat
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from codekavach.integrations.github.app_auth import InstallationTokens, app_jwt
from codekavach.integrations.github.checks import post_review
from codekavach.integrations.github.etag import EtagCache
from codekavach.integrations.github.findings import FindingView
from codekavach.integrations.github.sarif import MAX_GZIP_BYTES, cap_results, upload_sarif
from codekavach.integrations.github.transport import GitHubClient, GitHubError


def client(handler: Any, **kwargs: Any) -> GitHubClient:
    return GitHubClient(
        "tok", transport=httpx.MockTransport(handler), sleep=lambda _: None, **kwargs
    )


def test_a_repeated_read_is_conditional_and_304_reuses_the_body(tmp_path: Path) -> None:
    seen: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("if-none-match"))
        if request.headers.get("if-none-match") == '"v1"':
            return httpx.Response(304)
        return httpx.Response(200, json={"n": 1}, headers={"etag": '"v1"'})

    cache = EtagCache(tmp_path)
    gh = client(handler, etag_cache=cache)
    assert gh.get_json("/repos/o/r/issues/1") == {"n": 1}
    assert gh.get_json("/repos/o/r/issues/1") == {"n": 1}
    assert seen == [None, '"v1"']
    files = list((tmp_path / "github" / "etag").glob("*.json"))
    assert len(files) == 1
    assert stat.S_IMODE(files[0].stat().st_mode) == 0o600
    assert "tok" not in files[0].read_text(encoding="utf-8")


@pytest.mark.parametrize("status", [403, 429])
def test_a_persistent_rate_limit_raises_gh_rate_limited_after_five_attempts(status: int) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(status, json={"message": "SECRET BODY"}, headers={"retry-after": "1"})

    with pytest.raises(GitHubError) as raised:
        client(handler).get_json("/rate")
    assert raised.value.code == "gh_rate_limited"
    assert calls == 5
    assert "SECRET BODY" not in str(raised.value)


def _pem() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def test_an_installation_token_is_fetched_once_and_refreshed_before_expiry() -> None:
    now = [1_000_000.0]
    issued: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        issued.append(request.headers["authorization"])
        return httpx.Response(
            201, json={"token": f"ghs_{len(issued)}", "expires_at": "1970-01-12T14:13:20Z"}
        )

    tokens = InstallationTokens(
        "123",
        _pem(),
        9,
        client_factory=lambda jwt: GitHubClient(jwt, transport=httpx.MockTransport(handler)),
        clock=lambda: now[0],
    )
    assert tokens.token() == "ghs_1" and tokens.token() == "ghs_1"
    assert tokens.fetches == 1
    now[0] = 1_000_000.0 + 3600 - 200  # inside the refresh margin of the expiry
    assert tokens.token() == "ghs_2" and tokens.fetches == 2
    assert all(header.startswith("Bearer ") and header.count(".") == 2 for header in issued)
    assert "PRIVATE" not in repr(tokens)


def test_the_app_jwt_carries_the_app_id_and_a_short_lifetime() -> None:
    import base64  # noqa: PLC0415

    token = app_jwt("42", _pem(), now=1000.0)
    claims = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
    assert claims["iss"] == "42" and claims["exp"] - claims["iat"] <= 600
    with pytest.raises(GitHubError):
        app_jwt("42", b"not a key")


def sarif(results: int) -> dict[str, Any]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "x"}},
                "results": [{"ruleId": "r", "message": {"text": str(n)}} for n in range(results)],
            }
        ],
    }


def test_results_over_the_cap_are_cut_with_a_note() -> None:
    capped = cap_results(sarif(30_000), limit=25_000)
    run = capped["runs"][0]
    assert len(run["results"]) == 25_000
    assert (
        "5000 of 30000" in run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"]
    )
    assert cap_results(sarif(3)) == sarif(3)


def test_an_oversized_sarif_is_rejected_before_any_request(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("no request may be made")

    monkeypatch.setattr("codekavach.integrations.github.sarif.MAX_GZIP_BYTES", 10)
    with pytest.raises(GitHubError) as raised:
        upload_sarif(client(handler), "o/r", sarif(50), commit_sha="a" * 40, ref="refs/heads/main")
    assert raised.value.code == "gh_validation_failed"
    assert MAX_GZIP_BYTES == 10 * 1024 * 1024


def test_code_scanning_unavailable_is_its_own_code() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"message": "Advanced Security must be enabled"})

    with pytest.raises(GitHubError) as raised:
        upload_sarif(client(handler), "o/r", sarif(1), commit_sha="a" * 40, ref="refs/heads/main")
    assert raised.value.code == "gh_feature_unavailable"


def test_a_review_is_one_request_with_inert_text() -> None:
    bodies: list[Any] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        return httpx.Response(200, json={"id": 1})

    findings = [
        FindingView(
            fingerprint=f"f{n}",
            id=str(n),
            title=f"see @alice and #12 ![x](http://e/x.png) <b>{n}</b>",
            severity="high",
            path="a.py",
            start_line=n + 1,
            end_line=n + 1,
        )
        for n in range(3)
    ]
    answer = post_review(client(handler), "o/r", 7, "a" * 40, findings)
    assert answer["comments"] == 3 and len(bodies) == 1
    text = json.dumps(bodies[0]["comments"], ensure_ascii=False)
    assert "@alice" not in text and "<b>" not in text and "#12" not in text
