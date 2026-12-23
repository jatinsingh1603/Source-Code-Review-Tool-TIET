"""``codekavach serve`` must not print an operator-chosen admin password (it lands in logs)."""

from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("uvicorn")

import uvicorn

from codekavach.cli.serve import serve_command
from codekavach.server.config import ADMIN_PASSWORD_ENV, DEFAULT_ADMIN_PASSWORD


def _banner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> str:
    def fake_run(app: Any, *_args: Any, **_kwargs: Any) -> None:
        # Uvicorn would close the server state when the app's lifespan ends; without this the
        # database connections stay open until garbage collection, which Python 3.13 reports.
        app.state.server.close()

    monkeypatch.setattr(uvicorn, "run", fake_run)
    serve_command(data_dir=tmp_path / "data", ui_dir=None, workers=1)
    captured = capsys.readouterr()
    return captured.out + captured.err


def test_chosen_password_is_not_printed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    chosen = "s3cret-Operator-Choice-71"
    monkeypatch.setenv(ADMIN_PASSWORD_ENV, chosen)
    out = _banner(tmp_path, monkeypatch, capsys)
    assert chosen not in out
    assert ADMIN_PASSWORD_ENV in out


def test_default_password_is_printed_as_a_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv(ADMIN_PASSWORD_ENV, raising=False)
    out = _banner(tmp_path, monkeypatch, capsys)
    assert f"admin / {DEFAULT_ADMIN_PASSWORD}" in out
    assert "change it" in out


def test_google_sign_in_is_announced_without_its_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("CODEKAVACH_GOOGLE_CLIENT_ID", raising=False)
    assert "Google sign-in" not in _banner(tmp_path / "off", monkeypatch, capsys)
    monkeypatch.setenv("CODEKAVACH_GOOGLE_CLIENT_ID", "banner.apps.googleusercontent.com")
    # pragma: allowlist nextline secret
    monkeypatch.setenv("CODEKAVACH_GOOGLE_CLIENT_SECRET", "banner-client-secret-value")
    monkeypatch.delenv("CODEKAVACH_GOOGLE_ALLOWED_DOMAINS", raising=False)
    monkeypatch.delenv("CODEKAVACH_GOOGLE_ALLOWED_EMAILS", raising=False)
    closed = _banner(tmp_path / "closed", monkeypatch, capsys)
    assert "Google sign-in: OFF: nobody is allowed yet" in closed
    monkeypatch.setenv("CODEKAVACH_GOOGLE_ALLOWED_DOMAINS", "*")
    out = _banner(tmp_path / "on", monkeypatch, capsys)
    assert "Google sign-in: on for ANY verified Google account" in out
    assert "banner-client-secret-value" not in closed
    assert "banner-client-secret-value" not in out


def test_openid_connect_without_an_allow_list_is_announced_as_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("CODEKAVACH_OIDC_ISSUER", "https://id.example.test")
    monkeypatch.setenv("CODEKAVACH_OIDC_CLIENT_ID", "codekavach")
    # pragma: allowlist nextline secret
    monkeypatch.setenv("CODEKAVACH_OIDC_CLIENT_SECRET", "banner-issuer-secret-value")
    monkeypatch.delenv("CODEKAVACH_OIDC_ALLOWED_DOMAINS", raising=False)
    closed = _banner(tmp_path / "closed", monkeypatch, capsys)
    assert "OpenID Connect sign-in: OFF: nobody is allowed yet" in closed
    monkeypatch.setenv("CODEKAVACH_OIDC_ALLOWED_DOMAINS", "example.org")
    out = _banner(tmp_path / "on", monkeypatch, capsys)
    assert "OpenID Connect sign-in: on for example.org at https://id.example.test" in out
    assert "banner-issuer-secret-value" not in closed + out
