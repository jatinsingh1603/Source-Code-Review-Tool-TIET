"""An interrupted scan goes on under the salt of its first attempt, which only the vault gives."""

from pathlib import Path
from typing import Any

import pytest

from codekavach.config import Settings
from codekavach.core.pipeline.context import RunContext
from codekavach.llm.stages import LlmReviewStage
from codekavach.privacy.egress.ledger import open_reader
from codekavach.privacy.vault_admin import VaultAdmin
from codekavach.report.render.stage import ReportStage
from tests.support.cli import CliResult, run_cli
from tests.support.context_scan import PASSPHRASE_VARIABLE, write_project

SOURCE = """\
def balance(cursor, account_holder):
    cursor.execute("SELECT x FROM t WHERE id = " + account_holder)
"""
CONFIG = f"""\
[llm]
default_provider = "mock"
enabled = {{enabled}}
[privacy.vault]
key_source = "passphrase"
passphrase = "env:{PASSPHRASE_VARIABLE}"
"""
PASSPHRASE = "synthetic passphrase for tests only"


@pytest.fixture
def project(tmp_path: Path) -> Path:
    configure(tmp_path, enabled=True)
    return write_project(tmp_path, {"app/view.py": SOURCE})


def configure(tmp_path: Path, *, enabled: bool) -> None:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    text = CONFIG.format(enabled=str(enabled).lower())
    (home / "config.toml").write_text(text, encoding="utf-8")


def scan(project: Path, *options: str, passphrase: str = PASSPHRASE) -> CliResult:
    return run_cli(
        ["scan", str(project), "--no-input", "--json", "--fail-on", "none", *options],
        env={PASSPHRASE_VARIABLE: passphrase},
        home=project.parent / "home",
    )


def interrupted(project: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    """Cancel a scan when the model is about to be asked, after the payloads were made."""

    def cancel(_self: Any, ctx: RunContext) -> None:
        ctx.cancellation.cancel()
        ctx.cancellation.raise_if_cancelled()

    with monkeypatch.context() as patch:
        patch.setattr(LlmReviewStage, "run", cancel)
        result = scan(project)
    assert result.exit_code == 130, result.stderr
    data = result.json["data"]
    assert data["resumable"] is True
    return str(data["scan_id"])


def names(project: Path) -> set[tuple[str, str, str]]:
    """The stored mappings; the same name twice under two pseudonyms would show here."""
    from codekavach.privacy.vault.salt import vault_path  # noqa: PLC0415
    from codekavach.privacy.vault.store import connect  # noqa: PLC0415

    connection = connect(vault_path(project / ".codekavach"))
    try:
        return set(connection.execute("SELECT scan_id, pseudonym, original_index FROM records"))
    finally:
        connection.close()


def test_a_resumed_scan_gives_the_same_pseudonyms(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_id = interrupted(project, monkeypatch)
    before = names(project)
    assert before
    resumed = scan(project, "--resume", scan_id)
    assert resumed.exit_code == 0, resumed.stderr
    assert resumed.json["data"]["scan_id"] == scan_id
    assert resumed.json["data"]["egress"]["recorded"] >= 1
    assert names(project) == before
    settings = Settings.model_validate(
        {"privacy": {"vault": {"key_source": "passphrase", "passphrase": "env:P"}}}
    )
    ledger = open_reader(project / ".codekavach", settings=settings, env={"P": PASSPHRASE})
    (record, *_) = ledger.records(scan_id)
    payload = ledger.payload_text(record.payload_hash)
    assert payload is not None and "account_holder" not in payload.expose()


def test_a_scan_is_resumed_after_the_key_was_rotated(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_id = interrupted(project, monkeypatch)
    settings = Settings.model_validate(
        {"privacy": {"vault": {"key_source": "passphrase", "passphrase": "env:P"}}}
    )
    renewed = "another synthetic passphrase"
    admin = VaultAdmin(settings, env={"P": PASSPHRASE})
    admin.rotate(project / ".codekavach", new_passphrase=lambda: renewed)
    refused = scan(project, "--resume", scan_id)  # the old passphrase opens nothing any more
    assert [error["code"] for error in refused.json["errors"]] == ["resume_salt_unavailable"]
    resumed = scan(project, "--resume", scan_id, passphrase=renewed)
    assert resumed.exit_code == 0, resumed.stderr


def test_a_scan_is_not_resumed_under_the_salt_of_another_vault(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    scan_id = interrupted(project, monkeypatch)
    VaultAdmin().destroy(project / ".codekavach")
    without = scan(project, "--resume", scan_id)
    assert [error["code"] for error in without.json["errors"]] == ["resume_salt_unavailable"]
    assert scan(project).exit_code == 0  # makes a new vault
    with_new = scan(project, "--resume", scan_id)
    assert [error["code"] for error in with_new.json["errors"]] == ["resume_salt_changed"]


def test_a_scan_without_a_model_is_resumed_without_a_vault(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    configure(project.parent, enabled=False)

    def cancel(_self: Any, ctx: RunContext) -> None:
        ctx.cancellation.cancel()
        ctx.cancellation.raise_if_cancelled()

    with monkeypatch.context() as patch:
        patch.setattr(ReportStage, "run", cancel)
        first = scan(project)
    assert first.exit_code == 130, first.stderr
    resumed = scan(project, "--resume")
    assert resumed.exit_code == 0, resumed.stderr
    assert resumed.json["data"]["scan_id"] == first.json["data"]["scan_id"]
    assert not (project / ".codekavach" / "vault").exists()
