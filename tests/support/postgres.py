"""An empty PostgreSQL database for a test, when the machine offers one.

Set ``CODEKAVACH_TEST_POSTGRES_URL`` to ``postgresql+pg8000://role:password@host/database`` of an
ordinary role with ``CREATEDB`` (a superuser is exempt from row-level security, so the server
refuses it). Each caller gets a database of its own, dropped afterwards.
"""

import os
import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Final

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

URL_ENV: Final = "CODEKAVACH_TEST_POSTGRES_URL"


def database_marks() -> list[pytest.MarkDecorator]:
    """Marks for a module that uses ``fresh_database``: sockets to the offered server only."""
    host = make_url(os.environ[URL_ENV]).host if os.environ.get(URL_ENV) else None
    return [pytest.mark.allow_hosts([host])] if host else []


@contextmanager
def fresh_database() -> Iterator[str | None]:
    """The URL of a new database, or ``None`` when no server is offered."""
    offered = os.environ.get(URL_ENV)
    if not offered:
        yield None
        return
    name = f"ck_test_{secrets.token_hex(6)}"
    engine = create_engine(offered, isolation_level="AUTOCOMMIT")
    try:
        with engine.connect() as connection:
            connection.execute(text(f"CREATE DATABASE {name}"))
        yield make_url(offered).set(database=name).render_as_string(hide_password=False)
        with engine.connect() as connection:
            connection.execute(text(f"DROP DATABASE {name} WITH (FORCE)"))
    finally:
        engine.dispose()
