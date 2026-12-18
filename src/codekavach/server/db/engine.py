"""The server's SQLAlchemy engine and session factory (SQLite, WAL mode).

Owning epic: E32.

One engine per server process. SQLite is opened with ``check_same_thread=False`` because request
handlers and scan workers run in different threads; every unit of work opens its own session.
Datetimes are stored naive by SQLite, so ``as_utc`` restores the time zone on the way out.

The file holds users, token hashes, projects and findings, so it is created owner-only (``0o600``)
before SQLite opens it, and an existing file (and its ``-wal`` and ``-shm`` companions) is brought
back to that mode: it must not depend on the ``0o700`` data directory for its protection.
"""

import os
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from codekavach.server.db.models import ServerBase

DB_FILE_MODE = 0o600


def _pragmas(connection: Any, _record: Any) -> None:
    cursor = connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.execute("PRAGMA busy_timeout=10000")
    cursor.close()


def _private(path: Path) -> None:
    if os.name == "nt":  # POSIX modes do not describe Windows ACLs
        return
    for each in (path, path.with_name(f"{path.name}-wal"), path.with_name(f"{path.name}-shm")):
        if each.exists():
            each.chmod(DB_FILE_MODE)


class Database:
    """The engine plus a session factory."""

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        os.close(os.open(path, os.O_RDWR | os.O_CREAT, DB_FILE_MODE))
        _private(path)
        self.engine: Engine = create_engine(
            f"sqlite+pysqlite:///{path}",
            connect_args={"check_same_thread": False, "timeout": 30},
            hide_parameters=True,
        )
        event.listen(self.engine, "connect", _pragmas)
        ServerBase.metadata.create_all(self.engine)
        _private(path)  # the first connection created the -wal and -shm files
        self._factory = sessionmaker(self.engine, expire_on_commit=False)

    def session(self) -> Session:
        """A new session (the caller closes it)."""
        return self._factory()

    @contextmanager
    def transaction(self) -> Iterator[Session]:
        """A session that commits on success and rolls back on error."""
        session = self._factory()
        try:
            yield session
            session.commit()
        except BaseException:
            session.rollback()
            raise
        finally:
            session.close()

    def dispose(self) -> None:
        """Close every pooled connection."""
        self.engine.dispose()


def as_utc(value: datetime | None) -> datetime | None:
    """``value`` with UTC attached when SQLite returned it naive."""
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)
