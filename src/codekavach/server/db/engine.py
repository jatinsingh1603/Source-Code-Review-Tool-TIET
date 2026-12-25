"""The server's SQLAlchemy engine and session factory (SQLite in WAL mode, or PostgreSQL).

Owning epic: E32.

One engine per server process. SQLite is opened with ``check_same_thread=False`` because request
handlers and scan workers run in different threads; every unit of work opens its own session.
Datetimes are stored naive by SQLite, so ``as_utc`` restores the time zone on the way out.

The file holds users, token hashes, projects and findings, so it is created owner-only (``0o600``)
before SQLite opens it, and an existing file (and its ``-wal`` and ``-shm`` companions) is brought
back to that mode: it must not depend on the ``0o700`` data directory for its protection.
"""

import os
import ssl  # noqa: TID251 - a context for the operator's own database, not an LLM endpoint
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import URL, Engine, create_engine, event, inspect, make_url, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session, sessionmaker

from codekavach.server.db.models import ServerBase

DB_FILE_MODE = 0o600


class DatabaseSettingError(ValueError):
    """The server database URL cannot be used; the message never repeats it."""


def _pragmas(connection: Any, _record: Any) -> None:
    cursor = connection.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.execute("PRAGMA busy_timeout=10000")
    cursor.close()


def upgrade_schema(engine: Engine) -> list[str]:
    """Add columns that newer models have and an older database file lacks; return what was added.

    The server has no migration tool: tables are created by ``create_all``, which never alters an
    existing table. Every column added since the first release is nullable, so adding it in place
    is safe, and an older row reads as belonging to the default tenant.
    """
    added: list[str] = []
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    with engine.begin() as connection:
        for table in ServerBase.metadata.sorted_tables:
            if table.name not in existing_tables:
                continue
            present = {column["name"] for column in inspector.get_columns(table.name)}
            for column in table.columns:
                if column.name in present or not column.nullable:
                    continue
                kind = column.type.compile(dialect=engine.dialect)
                connection.execute(
                    text(f'ALTER TABLE "{table.name}" ADD COLUMN "{column.name}" {kind}')
                )
                added.append(f"{table.name}.{column.name}")
                for index in table.indexes:
                    if column.name in {each.name for each in index.columns}:
                        index.create(connection, checkfirst=True)
    return added


def _private(path: Path) -> None:
    if os.name == "nt":  # POSIX modes do not describe Windows ACLs
        return
    for each in (path, path.with_name(f"{path.name}-wal"), path.with_name(f"{path.name}-shm")):
        if each.exists():
            each.chmod(DB_FILE_MODE)


SUPPORTED_SCHEMES = ("sqlite+pysqlite", "postgresql+pg8000", "postgresql+psycopg")
SSL_MODES = ("disable", "prefer", "require", "verify-full")


def _tls(url: URL) -> tuple[URL, dict[str, Any]]:
    """``url`` without ``sslmode`` and ``sslrootcert``, and what they mean to the pg8000 driver.

    psycopg reads the two itself; pg8000 takes a context instead. They mean the same here as in
    PostgreSQL's own clients: without ``verify-full`` nobody checks who answers.

    Raises:
        DatabaseSettingError: an unknown ``sslmode``, or a file that holds no certificate.
    """
    if url.drivername != "postgresql+pg8000":
        return url, {}
    mode, root = url.query.get("sslmode"), url.query.get("sslrootcert")
    url = url.difference_update_query(["sslmode", "sslrootcert"])
    if mode is None and root is None:
        return url, {}
    if mode not in SSL_MODES or (root is not None and mode != "verify-full"):
        raise DatabaseSettingError(
            f"sslmode in the server database URL must be one of {', '.join(SSL_MODES)}, and "
            "sslrootcert goes with verify-full"
        )
    context: Any = {"disable": False, "prefer": None, "require": True}.get(mode)
    if mode == "verify-full":
        try:
            context = ssl.create_default_context(cafile=str(root) if root else None)
        except OSError as error:
            raise DatabaseSettingError("sslrootcert names no readable certificate file") from error
    return url, {"ssl_context": context}


def server_engine(url: str) -> Engine:
    """An engine for a SQLite or PostgreSQL URL (``SUPPORTED_SCHEMES``; parameters hidden).

    Raises:
        DatabaseSettingError: any other scheme, or an ``sslmode`` it cannot honour.
    """
    scheme = url.split("://", 1)[0]
    if scheme not in SUPPORTED_SCHEMES:
        raise DatabaseSettingError(
            f"the server database URL must start with {' or '.join(SUPPORTED_SCHEMES)}"
        )
    if scheme.startswith("postgresql"):
        address, arguments = _tls(make_url(url))
        return create_engine(
            address, connect_args=arguments, pool_pre_ping=True, pool_size=10, max_overflow=20,
            hide_parameters=True,
        )  # fmt: skip
    engine = create_engine(
        url, connect_args={"check_same_thread": False, "timeout": 30}, hide_parameters=True
    )
    event.listen(engine, "connect", _pragmas)
    return engine


class Database:
    """The engine plus a session factory."""

    def __init__(self, path: Path, *, url: str | None = None) -> None:
        if url is not None:
            self.engine: Engine = server_engine(url)
            upgrade_schema(self.engine)
            ServerBase.metadata.create_all(self.engine)
            self._factory = sessionmaker(self.engine, expire_on_commit=False)
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        os.close(os.open(path, os.O_RDWR | os.O_CREAT, DB_FILE_MODE))
        _private(path)
        self.engine = create_engine(
            f"sqlite+pysqlite:///{path}",
            connect_args={"check_same_thread": False, "timeout": 30},
            hide_parameters=True,
        )
        event.listen(self.engine, "connect", _pragmas)
        upgrade_schema(self.engine)  # before create_all, so new indexes find their columns
        ServerBase.metadata.create_all(self.engine)
        _private(path)  # the first connection created the -wal and -shm files
        self._factory = sessionmaker(self.engine, expire_on_commit=False)

    @property
    def sessions(self) -> "sessionmaker[Session]":
        """The session factory, for the hooks that every session gets."""
        return self._factory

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


def sqlstate(error: DBAPIError) -> str | None:
    """The SQLSTATE of a PostgreSQL error, from either driver; ``None`` for SQLite."""
    original = error.orig
    code = getattr(original, "sqlstate", None)  # psycopg
    if code is None and original is not None and original.args:
        fields = original.args[0]
        code = fields.get("C") if isinstance(fields, dict) else None  # pg8000
    return str(code) if code else None


def as_utc(value: datetime | None) -> datetime | None:
    """``value`` with UTC attached when SQLite returned it naive."""
    if value is None:
        return None
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)
