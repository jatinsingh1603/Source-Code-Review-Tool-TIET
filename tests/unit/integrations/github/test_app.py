"""The registration of the GitHub App, its signatures and its tokens."""

import hashlib
import hmac
import html
import json
import re
import stat
from pathlib import Path
from typing import Any

import httpx
import pytest

from codekavach.integrations.github.app import (
    EVENTS,
    READ,
    WRITE,
    exchange_manifest_code,
    main,
    manifest,
    registration_page,
    verify_webhook_signature,
)
from codekavach.integrations.github.app_auth import InstallationTokens
from codekavach.integrations.github.events import EVENTS as HANDLED
from codekavach.integrations.github.transport import GitHubClient, GitHubError

pytestmark = pytest.mark.unit
SECRET = "s3cret-of-the-webhook"  # pragma: allowlist secret
PEM = "a private key in PEM form"
BODY = b'{"zen": 1}'


def sign(body: bytes, secret: str = SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def test_only_the_signature_of_the_whole_body_is_accepted() -> None:
    assert verify_webhook_signature(BODY, sign(BODY), SECRET)
    for wrong in (None, "", "sha256=", sign(BODY)[:-1], sign(BODY + b" "), sign(BODY, "other"),
                  sign(BODY).removeprefix("sha256="), "sha256=\u00e9"):  # fmt: skip
        assert not verify_webhook_signature(BODY, wrong, SECRET)
    assert not verify_webhook_signature(BODY, sign(BODY, ""), "")  # no secret opens nothing


def test_the_signature_githubs_documentation_gives_as_an_example() -> None:
    expected = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"
    assert verify_webhook_signature(b"Hello, World!", expected, "It's a Secret to Everybody")


def test_the_app_asks_for_what_it_uses_and_no_more() -> None:
    document = manifest("https://review.example.com/")
    assert document["hook_attributes"]["url"] == (
        "https://review.example.com/api/v1/webhooks/github"
    )
    assert document["public"] is False
    assert document["default_permissions"] == {
        "contents": "read", "metadata": "read", "checks": "write", "pull_requests": "write",
    }  # fmt: skip
    assert "contents" not in WRITE and set(READ.values()) == {"read"}
    # Installation events come to every App without being asked for.
    assert set(EVENTS) == set(HANDLED) - {"installation", "installation_repositories"}
    with pytest.raises(ValueError, match="https"):
        manifest("http://review.example.com")


def test_the_page_sends_the_manifest_and_escapes_what_it_holds() -> None:
    document = manifest("https://review.example.com", name='"><script>x</script>')
    page = registration_page(document, organisation="example")
    assert 'action="https://github.com/organizations/example/settings/apps/new"' in page
    assert "<script>" not in page
    (value,) = re.findall(r'name="manifest" value="([^"]*)"', page)
    assert json.loads(html.unescape(value)) == document
    assert '"https://github.com/settings/apps/new"' in registration_page(document)
    with pytest.raises(ValueError, match="organisation"):
        registration_page(document, organisation="a/b")


def github(answer: dict[str, Any], seen: list[str]) -> GitHubClient:
    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(f"{request.method} {request.url.path}")
        return httpx.Response(201, json=answer)

    return GitHubClient(None, transport=httpx.MockTransport(handler))


CREATED = {"id": 42, "slug": "review", "pem": PEM, "webhook_secret": SECRET}


def test_the_code_is_exchanged_and_the_secrets_land_in_private_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    seen: list[str] = []
    run = ["exchange", "0123456789abcdef", "--into", str(tmp_path / "app")]
    assert main(run, lambda _url: github(CREATED, seen)) == 0
    assert seen == ["POST /app-manifests/0123456789abcdef/conversions"]
    said = capsys.readouterr().out
    assert "app_id = 42" in said and PEM not in said and SECRET not in said
    for name, content in (("github-app.pem", PEM), ("github-webhook-secret", SECRET)):
        path = tmp_path / "app" / name
        assert path.read_text(encoding="utf-8") == content
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert str(path) in said
    # The files of another App are not replaced.
    assert main(run, lambda _url: github({**CREATED, "pem": "another"}, seen)) == 2
    assert (tmp_path / "app" / "github-app.pem").read_text(encoding="utf-8") == PEM


def test_a_wrong_code_or_answer_is_refused() -> None:
    seen: list[str] = []
    with pytest.raises(GitHubError):
        exchange_manifest_code("../app", github(CREATED, seen))
    assert seen == []
    for gone in ("id", "pem", "webhook_secret"):
        with pytest.raises(GitHubError, match="lacks") as refused:
            exchange_manifest_code("0123456789abcdef", github({**CREATED, gone: None}, seen))
        assert SECRET not in str(refused.value)
    assert PEM not in repr(exchange_manifest_code("0123456789abcdef", github(CREATED, seen)))


def test_the_manifest_command_prints_the_page(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["manifest", "--server", "https://r.example.com", "--organisation", "o"]) == 0
    assert "organizations/o/settings/apps/new" in capsys.readouterr().out
    assert main(["manifest", "--server", "http://r.example.com"]) == 2


def test_a_token_is_for_one_repository_and_signed_elsewhere_if_wanted() -> None:
    asked: list[dict[str, Any] | None] = []
    signed: list[bytes] = []

    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(json.loads(request.content) if request.content else None)
        return httpx.Response(
            201, json={"token": f"ghs_{len(asked)}", "expires_at": "2099-01-01T00:00:00Z"}
        )

    def signer(data: bytes) -> bytes:
        signed.append(data)
        return b"signature"

    tokens = InstallationTokens(
        "42", signer, 9,
        client_factory=lambda jwt: GitHubClient(jwt, transport=httpx.MockTransport(handler)),
    )  # fmt: skip
    one = tokens.token(repositories=["r"], permissions=READ)
    assert tokens.token(repositories=["r"], permissions=READ) == one
    assert tokens.token(repositories=["r"], permissions=WRITE) != one
    assert tokens.token(repositories=["other"], permissions=READ) != one
    tokens.token()
    assert asked == [
        {"repositories": ["r"], "permissions": READ},
        {"repositories": ["r"], "permissions": WRITE},
        {"repositories": ["other"], "permissions": READ},
        None,
    ]
    assert len(signed) == 4
