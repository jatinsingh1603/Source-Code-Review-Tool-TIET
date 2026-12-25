"""Where the server keeps its two root keys (``codekavach.server.key_custody``)."""

import logging
import os
import re
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from codekavach.server import key_custody
from codekavach.server.config import (
    REQUIRE_EXTERNAL_KEYS_ENV,
    RLS_ENV,
    VAULT_PASSPHRASE_ENV,
    ServerConfig,
)
from codekavach.server.db.secrets import SERVER_KEY_ENV
from codekavach.server.state import ServerState

ROOT = Path(__file__).resolve().parents[3]
KEY = "5a" * 32  # pragma: allowlist secret
PHRASE = "a-phrase-of-the-operator"  # pragma: allowlist secret


@pytest.fixture(autouse=True)
def _no_keys_given(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (VAULT_PASSPHRASE_ENV, SERVER_KEY_ENV):
        monkeypatch.setenv(name, "")  # restored afterwards; the server sets the first one
        monkeypatch.delenv(f"{name}_FILE", raising=False)
    monkeypatch.delenv(REQUIRE_EXTERNAL_KEYS_ENV, raising=False)


def _config(tmp_path: Path) -> ServerConfig:
    return ServerConfig(data_dir=tmp_path / "data", ui_dir=None, workers=1, seed=False)


def _outside(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, folder: str = "secrets") -> None:
    (tmp_path / folder).mkdir(parents=True, exist_ok=True)
    for variable, value in ((VAULT_PASSPHRASE_ENV, PHRASE), (SERVER_KEY_ENV, KEY)):
        path = tmp_path / folder / variable.lower()
        path.write_text(f"{value}\n", encoding="utf-8")
        monkeypatch.setenv(f"{variable}_FILE", str(path))


def test_the_operators_files_are_used_and_nothing_is_written_beside_the_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _outside(tmp_path, monkeypatch)
    monkeypatch.setenv(REQUIRE_EXTERNAL_KEYS_ENV, "1")
    config = _config(tmp_path)
    state = ServerState(config)
    try:
        assert state.server_key() == bytes.fromhex(KEY)
        assert os.environ[VAULT_PASSPHRASE_ENV] == PHRASE
        assert state.passphrase_origin == "passphrase (the operator's file)"
        assert key_custody.beside_data(config) == []
        written = {path.name for path in config.data_dir.rglob("*") if path.is_file()}
        assert not written & {"vault.passphrase", "server.key"}
        assert PHRASE not in repr(key_custody.vault_passphrase(config))
    finally:
        state.close()


def test_a_server_told_nothing_starts_with_its_own_keys_and_warns(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    config = _config(tmp_path)
    with caplog.at_level(logging.WARNING):
        state = ServerState(config)
    try:
        said = caplog.text + "".join(capsys.readouterr())
        assert "server_keys_beside_data" in said
        assert (config.data_dir / "vault.passphrase").is_file()
        places = key_custody.beside_data(config)
        assert [place.source for place in places] == ["generated", "generated"]
        assert "CODEKAVACH_SERVER_KEY_FILE" in key_custody.remedy(places)
        assert os.environ[VAULT_PASSPHRASE_ENV] not in said
    finally:
        state.close()


def test_the_strict_setting_refuses_to_start_and_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(REQUIRE_EXTERNAL_KEYS_ENV, "1")
    config = _config(tmp_path)
    with pytest.raises(key_custody.KeyCustodyError, match="vault passphrase and the server key"):
        ServerState(config)
    assert not config.data_dir.exists()
    monkeypatch.setenv(VAULT_PASSPHRASE_ENV, PHRASE)
    with pytest.raises(key_custody.KeyCustodyError, match="but the server key would"):
        ServerState(config)
    _outside(tmp_path, monkeypatch, folder="data/keys")  # a file, but in the directory it protects
    with pytest.raises(key_custody.KeyCustodyError):
        ServerState(config)


def test_a_generated_key_that_was_left_behind_still_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = _config(tmp_path)
    ServerState(config).close()
    _outside(tmp_path, monkeypatch)
    assert [place.label for place in key_custody.beside_data(config)] == ["vault passphrase"]
    (config.data_dir / "vault.passphrase").unlink()
    assert key_custody.beside_data(config) == []


@pytest.mark.parametrize("content", [None, "", " \n"])
def test_an_unusable_file_stops_the_server_instead_of_making_another_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, content: str | None
) -> None:
    path = tmp_path / "key"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    monkeypatch.setenv(f"{SERVER_KEY_ENV}_FILE", str(path))
    config = _config(tmp_path)
    with pytest.raises(key_custody.KeyCustodyError, match="CODEKAVACH_SERVER_KEY_FILE names"):
        ServerState(config)
    assert not config.data_dir.exists()


@pytest.mark.parametrize("name", [REQUIRE_EXTERNAL_KEYS_ENV, RLS_ENV])
def test_a_protection_never_stays_off_because_of_its_spelling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    def on() -> bool:
        config = _config(tmp_path)
        return config.require_external_keys or config.row_level_security

    for value in ("1", "true", "True", "YES", "on", " 1 "):
        monkeypatch.setenv(name, value)
        assert on(), value
    for value in ("", "0", "false", "Off"):
        monkeypatch.setenv(name, value)
        assert not on(), value
    monkeypatch.setenv(name, "enabled")
    with pytest.raises(ValueError, match=f"{name} must be 1 or 0"):
        on()


def test_a_passphrase_in_the_environment_is_used_as_it_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Vaults of earlier releases were sealed with the variable's value, spaces and all."""
    monkeypatch.setenv(VAULT_PASSPHRASE_ENV, f" {PHRASE} ")
    ServerState(_config(tmp_path)).close()
    assert os.environ[VAULT_PASSPHRASE_ENV] == f" {PHRASE} "


@pytest.mark.parametrize("in_a_file", [True, False])
def test_a_server_key_of_another_form_is_refused_without_repeating_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, in_a_file: bool
) -> None:
    if in_a_file:
        (tmp_path / "key").write_text("not-a-key\n", encoding="utf-8")
        monkeypatch.setenv(f"{SERVER_KEY_ENV}_FILE", str(tmp_path / "key"))
    else:
        monkeypatch.setenv(SERVER_KEY_ENV, "not-a-key")
    config = _config(tmp_path)
    with pytest.raises(key_custody.KeyCustodyError, match="64 hexadecimal") as caught:
        ServerState(config)
    assert (f"{SERVER_KEY_ENV}_FILE" in str(caught.value)) is in_a_file
    assert "not-a-key" not in str(caught.value)
    assert not config.data_dir.exists()


def test_the_documented_backup_keeps_the_keys_out_of_the_data_archive(tmp_path: Path) -> None:
    tar = shutil.which("tar")
    if tar is None:
        pytest.skip("no tar on this machine")
    guide = (ROOT / "docs" / "guide" / "deploy.md").read_text(encoding="utf-8")
    (excluded,) = re.findall(r"codekavach-data\.tgz (--exclude=.+) -C /data \.", guide)
    data = tmp_path / "data"
    (data / "scans" / "s1").mkdir(parents=True)
    keys = {"vault.passphrase", "server.key", "report-signing.key", "download.key",
            "initial-admin-password"}  # fmt: skip
    for name in (*keys, "server.db", "scans/s1/mappings.vault"):
        (data / name).write_text("x", encoding="utf-8")
    archive = tmp_path / "backup.tgz"
    options = [option.replace("'", "") for option in excluded.split()]
    subprocess.run([tar, "czf", str(archive), *options, "-C", str(data), "."], check=True)
    with tarfile.open(archive) as made:
        names = {Path(name).name for name in made.getnames()}
    assert not names & keys
    assert {"server.db", "mappings.vault"} <= names
