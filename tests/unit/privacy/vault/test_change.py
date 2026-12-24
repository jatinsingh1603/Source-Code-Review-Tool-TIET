"""A vault change that is interrupted leaves the old key or the new one, for all of the state.

Each interruption is a process that ends without running any handler, at every step in turn.
"""

import importlib
import json
import os
import subprocess
import sys
from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest

from codekavach.core.models.canonical import sha256_hex
from codekavach.core.models.egress import TokenCounts
from codekavach.core.models.enums import EgressOutcome, PrivacyLevel
from codekavach.core.models.text import SanitisedText
from codekavach.core.store.layout import StateLayout
from codekavach.privacy.egress.ledger import (
    EgressDraft,
    LedgerKeyError,
    LedgerLockedError,
    LedgerReader,
    open_reader,
    open_writer,
)
from codekavach.privacy.vault import change
from codekavach.privacy.vault.change import Change, ChangePendingError, VaultBusyError
from codekavach.privacy.vault.errors import VaultError, VaultKeyError
from codekavach.privacy.vault.keys import KeySource
from codekavach.privacy.vault.salt import vault_path
from codekavach.privacy.vault.store import Vault
from codekavach.privacy.vault_admin import SamePassphraseError, VaultAdmin
from tests.support import vault_change as child
from tests.support.factories import FIXED_NOW, SCAN_ID
from tests.unit.privacy.vault.test_lifecycle import NAMES, batch

ROOT = Path(__file__).resolve().parents[4]
TEXT = "def fn_1(param_1):\n    return param_1\n"
BEFORE = ["preparing", "key-stored", "vault-copied", "ledger-copied"]
AFTER = ["committed", "vault-replaced", "ledger-replaced", "keys-retired", "before-clear"]
DESTROYING = ["destroying", "shredded", "key-forgotten", "files-removed", "before-clear"]


@pytest.fixture
def state(tmp_path: Path) -> Path:
    return tmp_path / "state"


@pytest.fixture
def keyring_file(tmp_path: Path) -> Iterator[Path]:
    keyring = importlib.import_module("keyring")
    previous = keyring.get_keyring()
    path = tmp_path / "keyring.json"
    child.use_keyring_file(path)
    try:
        yield path
    finally:
        keyring.set_keyring(previous)


def draft(number: int = 1) -> EgressDraft:
    return EgressDraft(
        timestamp=FIXED_NOW + timedelta(seconds=number),
        scan_id=SCAN_ID,
        candidate_id=None,
        provider="mock",
        model="mock-1",
        task="triage",
        level=PrivacyLevel.L3,
        payload_hash=sha256_hex(TEXT),
        token_counts=TokenCounts(prompt=9),
        outcome=EgressOutcome.SENT,
    )


def build(state: Path, source: str) -> None:
    """A vault with six mappings and a salt, and a ledger with one payload, under ``source``."""
    StateLayout(state).ensure()
    config = child.settings(source)
    with Vault(vault_path(state), source, settings=config, env=child.ENV) as vault:
        for number in range(2):
            vault.put(batch(f"scan_{number}", *NAMES))
        vault.salt()
    ledger = open_writer(state, key_source=source, settings=config, env=child.ENV)
    ledger.append(draft(), SanitisedText(TEXT))


def payload(reader: LedgerReader) -> str | None:
    found = reader.payload_text(sha256_hex(TEXT))
    return None if found is None else found.expose()


def opens(state: Path, source: str, name: str = "CK_TEST_OLD") -> None:
    """Every mapping and the payload can be read with this key source, and both can be written."""
    config = child.settings(source, name)
    with Vault(vault_path(state), source, settings=config, env=child.ENV, create=False) as vault:
        for number in range(2):
            for pseudonym, original in NAMES:
                assert vault.lookup(pseudonym, scan_id=f"scan_{number}") == original
        vault.put(batch("scan_later", ("fn_9", "later_name")))
        assert vault.lookup("fn_9", scan_id="scan_later") == "later_name"
    writer = open_writer(state, key_source=source, settings=config, env=child.ENV)
    writer.append(draft(2), SanitisedText(TEXT))
    reader = open_reader(state, settings=config, env=child.ENV)
    assert payload(reader) == TEXT
    report = reader.verify_chain()
    assert (report.ok, report.seal, report.entries) == (True, "keyed", 2)


def interrupt(state: Path, keyring_file: Path, action: str, target: str, step: str) -> None:
    done = subprocess.run(
        [sys.executable, "-m", "tests.support.vault_change", str(state), str(keyring_file),
         action, target, step],
        cwd=ROOT, capture_output=True, text=True, timeout=120, check=False,
    )  # fmt: skip
    assert done.returncode == child.KILLED, done.stderr[-2000:]


def assert_tidy(state: Path, keyring_file: Path, source: str) -> None:
    left = {path.name for path in (state / "vault").iterdir()}
    assert left <= {"vault.db", "vault.db.lock", "vault.db-wal", "vault.db-shm"}
    assert not (state / "ledger" / "header.json.rotating").exists()
    held = sorted(name.split("/")[1].split("-")[0] for name in child.entries(keyring_file))
    assert held == (["ledger", "vault"] if source == "keyring" else [])


CASES = [
    *(("keyring", "keyring", step) for step in BEFORE + AFTER),
    *(("passphrase", "passphrase", step) for step in BEFORE + AFTER),
    *(("keyring", "passphrase", step) for step in ("ledger-copied", "committed", "vault-replaced")),
    *(("passphrase", "keyring", step) for step in ("ledger-copied", "committed", "vault-replaced")),
]


@pytest.mark.parametrize(("old", "new", "step"), CASES)
def test_a_killed_rotation_leaves_one_key_for_vault_and_ledger(
    state: Path, keyring_file: Path, old: str, new: str, step: str
) -> None:
    build(state, old)
    interrupt(state, keyring_file, "rotate", new, step)
    if step in BEFORE:
        opens(state, old)
        assert_tidy(state, keyring_file, old)
    else:
        opens(state, new, "CK_TEST_NEW")
        assert_tidy(state, keyring_file, new)
        if new == "passphrase":  # the old passphrase opens neither
            with pytest.raises(VaultKeyError):
                Vault(vault_path(state), new, settings=child.settings(new), env=child.ENV)


def test_the_ledger_finishes_a_rotation_too(state: Path, keyring_file: Path) -> None:
    build(state, "passphrase")
    interrupt(state, keyring_file, "rotate", "passphrase", "vault-replaced")
    config = child.settings("passphrase", "CK_TEST_NEW")
    reader = open_reader(state, settings=config, env=child.ENV)  # before anything opens the vault
    assert payload(reader) == TEXT
    assert not change.journal_path(vault_path(state)).exists()
    opens_again = child.settings("passphrase")
    with pytest.raises(LedgerKeyError):
        open_reader(state, settings=opens_again, env=child.ENV).payload_text(sha256_hex(TEXT))


@pytest.mark.parametrize(
    ("first", "second", "key"),
    [
        ("committed", "vault-replaced", "CK_TEST_NEW"),
        ("vault-replaced", "ledger-replaced", "CK_TEST_NEW"),
        ("ledger-copied", "undo-copies", "CK_TEST_OLD"),
    ],
)
def test_the_repair_can_be_interrupted_as_well(
    state: Path, keyring_file: Path, first: str, second: str, key: str
) -> None:
    build(state, "passphrase")
    interrupt(state, keyring_file, "rotate", "passphrase", first)
    interrupt(state, keyring_file, "settle", "-", second)
    opens(state, "passphrase", key)
    assert_tidy(state, keyring_file, "passphrase")


@pytest.mark.parametrize("step", DESTROYING)
def test_a_killed_destruction_is_finished_by_the_next_use(
    state: Path, keyring_file: Path, step: str
) -> None:
    build(state, "keyring")
    interrupt(state, keyring_file, "destroy", "-", step)
    assert VaultAdmin(child.settings("keyring")).info(state).exists is False
    assert not vault_path(state).exists()
    assert not change.journal_path(vault_path(state)).exists()
    assert [name.split("/")[1][:6] for name in child.entries(keyring_file)] == ["ledger"]
    reader = open_reader(state, settings=child.settings("keyring"))
    assert payload(reader) == TEXT  # the record of what was sent stays
    with Vault(vault_path(state), KeySource.KEYRING) as vault:  # and a new vault can be made
        assert vault.lookup("fn_1") is None


def test_a_journal_of_another_vault_does_not_destroy_this_one(
    state: Path, keyring_file: Path
) -> None:
    build(state, "keyring")
    change.write_change(vault_path(state), Change("destroying", "0" * 16))
    opens(state, "keyring")


@pytest.mark.parametrize(
    "text",
    [
        "", "[]", '{"v": 2}', '{"v": 1, "state": "other", "vault_id": "0123456789abcdef"}',
        '{"v": 1, "state": "committed", "vault_id": "x"}',
        '{"v": 1, "state": "committed", "vault_id": "0123456789abcdef", '
        '"retired": [["keyring", "somebody-elses-entry"]]}',
    ],
)  # fmt: skip
def test_an_unreadable_journal_stops_everything_and_guesses_nothing(
    state: Path, keyring_file: Path, text: str
) -> None:
    build(state, "keyring")
    change.journal_path(vault_path(state)).write_text(text)
    before = child.entries(keyring_file)
    with pytest.raises(VaultError, match="journal"):
        Vault(vault_path(state), KeySource.KEYRING)
    with pytest.raises(LedgerKeyError, match="journal"):
        open_reader(state)
    assert child.entries(keyring_file) == before


@pytest.mark.skipif(os.name == "nt", reason="POSIX locks")
def test_an_open_vault_is_neither_rotated_nor_destroyed(
    state: Path, keyring_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(change, "ALONE_SECONDS", 0.05)
    build(state, "keyring")
    admin = VaultAdmin(child.settings("keyring"))
    with Vault(vault_path(state), KeySource.KEYRING) as vault:
        assert vault.lookup("fn_1") == "alpha_name"
        for action in (admin.rotate, admin.destroy):
            with pytest.raises(VaultBusyError):
                action(state)
        vault.put(batch("scan_later", ("fn_8", "still_here")))
    assert_tidy(state, keyring_file, "keyring")
    assert admin.rotate(state).entries == 7


def test_a_vault_encrypted_again_behind_its_back_is_not_written(
    state: Path, keyring_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The second line of defence, for a file system without locks."""

    def unsupported(_descriptor: int, *, shared: bool) -> bool:
        raise OSError("no locks here")

    monkeypatch.setattr(change, "_try_lock", unsupported)
    build(state, "keyring")
    admin = VaultAdmin(child.settings("keyring"))
    with Vault(vault_path(state), KeySource.KEYRING) as vault:
        admin.rotate(state)
        with pytest.raises(VaultError, match="open it again"):
            vault.put(batch("scan_later", ("fn_8", "sealed_with_the_old_key")))
        admin.destroy(state)
        with pytest.raises(VaultError, match="removed"):
            vault.put(batch("scan_later", ("fn_8", "sealed_with_the_old_key")))
    assert not vault_path(state).exists()


def test_the_new_passphrase_is_not_taken_from_the_settings(state: Path, keyring_file: Path) -> None:
    build(state, "passphrase")
    admin = VaultAdmin(child.settings("passphrase"), env=child.ENV)
    with pytest.raises(SamePassphraseError):
        admin.rotate(state, new_passphrase=lambda: child.OLD)
    result = admin.rotate(state, new_passphrase=lambda: child.NEW)
    assert (result.entries, result.key_backend, result.ledger_moved) == (6, "passphrase", True)
    with pytest.raises(VaultKeyError):
        admin.counts(state)
    opens(state, "passphrase", "CK_TEST_NEW")


def test_a_ledger_that_does_not_open_stops_the_rotation(state: Path, keyring_file: Path) -> None:
    build(state, "keyring")
    kept = {name: key for name, key in child.entries(keyring_file).items() if "ledger" not in name}
    keyring_file.write_text(json.dumps(kept))
    admin = VaultAdmin(child.settings("keyring"))
    with pytest.raises(LedgerLockedError):
        admin.rotate(state)
    assert child.entries(keyring_file) == kept
    assert admin.counts(state) == {"identifiers": 6, "terms": 0}


def test_a_failure_after_the_decision_says_so_and_is_finished_later(
    state: Path, keyring_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    build(state, "passphrase")
    admin = VaultAdmin(child.settings("passphrase"), env=child.ENV)

    def full(step: str) -> None:
        if step == "vault-replaced":
            raise OSError("disk full")

    monkeypatch.setattr(change, "reached", full)
    with pytest.raises(ChangePendingError):
        admin.rotate(state, new_passphrase=lambda: child.NEW)
    monkeypatch.undo()
    opens(state, "passphrase", "CK_TEST_NEW")


def test_metadata_of_a_vault_and_of_none(state: Path, keyring_file: Path) -> None:
    admin = VaultAdmin(child.settings("passphrase"), env=child.ENV)
    assert admin.info(state).exists is False
    build(state, "passphrase")
    info = admin.info(state)
    assert (info.exists, info.key_backend, info.entries, info.scans) == (True, "passphrase", 6, 2)
    assert info.kdf_params == {"n": 32768, "r": 8, "p": 1}
    assert info.created_at is not None and info.rotated_at is None
    assert info.size_bytes == vault_path(state).stat().st_size
    assert admin.needs_passphrase(state) is False
    assert VaultAdmin().needs_passphrase(state) is True
