"""A state directory of an earlier version keeps working (E39-01, docs/UPGRADING.md).

``tests/fixtures/state/state-before-egress-3.tar.gz`` was written by commit 2bc8e44a, the last one
whose ledger entries have schema version 2: one scan of ``app.py`` with the provider ``mock``, the
vault and the ledger under a passphrase. The stage cache was left out. Nothing in it was edited.
"""

import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.core.models.egress import EgressRecord
from codekavach.core.store.db import init_db
from codekavach.core.store.layout import StateLayout
from codekavach.core.store.migrate import current_revision, head_revision
from codekavach.core.store.repositories import open_scan_lookup
from codekavach.privacy.vault.info import vault_info

ARCHIVE = (
    Path(__file__).resolve().parents[1] / "fixtures" / "state" / "state-before-egress-3.tar.gz"
)
SCAN = "scan_01MAM14PRB0RRD368SD39QG88B"
VAULT = {
    "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE": "passphrase",
    "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE": "env:UPGRADE_FIXTURE_PASSPHRASE",
    "UPGRADE_FIXTURE_PASSPHRASE": "a passphrase of the upgrade test",
}


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "program"
    root.mkdir()
    with tarfile.open(ARCHIVE) as archive:
        archive.extractall(root, filter="data")
    return root


def _run(project: Path, *arguments: str) -> str:
    environment = {k: v for k, v in os.environ.items() if not k.startswith("CODEKAVACH_")}
    environment |= {**VAULT, "CODEKAVACH_HOME": str(project.parent / "home")}
    done = subprocess.run(
        [sys.executable, "-m", "codekavach", *arguments],
        cwd=project, env=environment, capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert done.returncode == 0, done.stdout + done.stderr
    return done.stdout


def _versions(project: Path) -> list[int]:
    chain = project / ".codekavach" / "ledger" / "chain.ndjson"
    lines = chain.read_text(encoding="utf-8").splitlines()
    return [json.loads(line)["schema_version"] for line in lines]


def test_the_database_and_its_documents_are_read(project: Path) -> None:
    layout = StateLayout(project / ".codekavach")
    engine = init_db(layout)
    try:
        assert current_revision(engine) == head_revision()
    finally:
        engine.dispose()
    lookup = open_scan_lookup(layout.root)
    scan = lookup.get(SCAN)
    assert scan is not None
    assert scan.status == "completed"
    findings = lookup.findings(SCAN) or ()
    assert {f.locations[0].start_line for f in findings} == {6, 7}


def test_the_vault_still_opens_with_its_passphrase(project: Path) -> None:
    settings = Settings.model_validate(
        {
            "privacy": {
                "vault": {
                    "key_source": "passphrase",
                    "passphrase": "env:UPGRADE_FIXTURE_PASSPHRASE",
                }
            }
        }
    )
    info = vault_info(project / ".codekavach", settings=settings, env=VAULT)
    assert (info.key_source, info.scan_count, info.key_available) == ("passphrase", 1, True)
    assert info.record_count > 0


def test_old_ledger_entries_stay_as_they_are_and_new_ones_follow(project: Path) -> None:
    chain = project / ".codekavach" / "ledger" / "chain.ndjson"
    before = chain.read_bytes()
    assert set(_versions(project)) == {2}
    assert "chain intact: 4 records" in _run(project, "privacy", "ledger", "verify")
    _run(project, "scan", ".", "--provider", "mock", "--fail-on", "none")
    assert chain.read_bytes().startswith(before)
    after = _versions(project)
    assert after[:4] == [2] * 4
    assert set(after[4:]) == {EgressRecord.SCHEMA_VERSION}
    assert "chain intact" in _run(project, "privacy", "ledger", "verify")


def test_an_older_version_does_not_open_a_newer_database(project: Path) -> None:
    """What the rollback section says: go back to the copy, not to the newer files."""
    layout = StateLayout(project / ".codekavach")
    copy = project / "copy.db"
    shutil.copy(layout.db_path, copy)
    import sqlite3  # noqa: PLC0415

    with sqlite3.connect(layout.db_path) as connection:
        connection.execute("UPDATE alembic_version SET version_num = '9999_later'")
    connection.close()
    from codekavach.core.store.migrate import DatabaseTooNewError  # noqa: PLC0415

    with pytest.raises(DatabaseTooNewError):
        init_db(layout)
    shutil.copy(copy, layout.db_path)
    init_db(layout).dispose()
