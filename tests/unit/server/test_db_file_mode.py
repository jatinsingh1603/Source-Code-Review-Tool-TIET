"""The server database is owner-only on its own, not only through its 0o700 directory."""

import os
import stat
from pathlib import Path

import pytest

from codekavach.server.db.engine import Database

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")


def _open_to_others(path: Path) -> bool:
    return bool(path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO))


def test_a_new_server_database_and_its_wal_files_are_owner_only(tmp_path: Path) -> None:
    path = tmp_path / "server.db"
    previous = os.umask(0o022)
    try:
        database = Database(path)
    finally:
        os.umask(previous)
    try:
        files = [p for p in tmp_path.iterdir() if p.name.startswith("server.db")]
        assert path in files
        assert not [p.name for p in files if _open_to_others(p)]
    finally:
        database.dispose()


def test_an_existing_world_readable_database_is_tightened(tmp_path: Path) -> None:
    path = tmp_path / "server.db"
    path.touch()
    path.chmod(0o644)
    Database(path).dispose()
    assert not _open_to_others(path)
