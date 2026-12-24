"""What ``codekavach scan`` says when an optional detector the settings ask for is missing."""

from collections.abc import Callable
from pathlib import Path

import pytest

from codekavach.privacy.detect import build
from codekavach.privacy.detect.secrets.adapters import GitleaksEngine
from tests.support.cli import CliResult

Cli = Callable[..., CliResult]
DETECT = "CODEKAVACH_PRIVACY__DETECT__"
VAULT = {
    "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE": "passphrase",
    "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE": "env:CK_TEST_VAULT_PASSPHRASE",
    "CK_TEST_VAULT_PASSPHRASE": "synthetic-passphrase-for-this-test",
}
SOURCE = """import sqlite3


def find(db: sqlite3.Connection, name: str) -> list[object]:
    return db.execute("SELECT * FROM t WHERE n = '" + name + "'").fetchall()
"""


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    absent = GitleaksEngine(environ={"PATH": str(tmp_path / "empty")})
    monkeypatch.setattr(build, "external_engine", lambda name: absent)
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(SOURCE, encoding="utf-8")
    return root


def scan(cli: Cli, repo: Path, **env: str) -> CliResult:
    asked = {f"{DETECT}EXTERNAL": '["gitleaks"]', **VAULT, **env}
    return cli(["scan", str(repo), "--profile", "offline"], env=asked)


def test_a_missing_engine_is_named_with_the_command_that_shows_more(cli: Cli, repo: Path) -> None:
    result = scan(cli, repo)
    assert result.exit_code == 0
    assert "warning[detector_unavailable]" in result.stderr
    assert "gitleaks" in result.stderr and "not installed" in result.stderr
    assert "codekavach doctor --category privacy" in result.stderr
    assert "not_prepared" not in result.stderr


def test_a_missing_engine_that_is_required_leaves_every_candidate_unsent(
    cli: Cli, repo: Path
) -> None:
    result = scan(cli, repo, **{f"{DETECT}EXTERNAL_REQUIRED": "true"})
    assert "warning[not_prepared]" in result.stderr
    assert "privacy_detector_unavailable" in result.stderr
