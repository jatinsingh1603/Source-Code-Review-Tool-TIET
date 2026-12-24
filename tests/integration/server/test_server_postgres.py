"""Row-level security on a real PostgreSQL server (``tests.support.postgres``: how to offer one).

The whole authorisation matrix runs there too: ``pytest tests/security/test_server_authz.py`` with
the same variable set.
"""

from collections.abc import Iterator
from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select, text

from codekavach.server import audit
from codekavach.server.app import create_app
from codekavach.server.auth.dependencies import Principal
from codekavach.server.config import ServerConfig
from codekavach.server.db.models import AuditEvent, Project
from codekavach.server.db.tenancy import DEFAULT_TENANT, bootstrap_tenant
from tests.support.postgres import URL_ENV, database_marks, fresh_database
from tests.support.server import ADMIN_PASSWORD

pytestmark = database_marks()


@pytest.fixture
def url() -> Iterator[str]:
    with fresh_database() as offered:
        if offered is None:
            pytest.skip(f"no PostgreSQL server is offered in {URL_ENV}")
        yield offered


class _Request:
    """As much of a request as the session hook reads."""

    def __init__(self, tenant: str) -> None:
        self.state = type("State", (), {"principal": Principal("u", "u", "admin", "t", tenant)})()


def _config(data: Path, url: str) -> ServerConfig:
    return ServerConfig(data_dir=data, ui_dir=None, workers=1, seed=False, database_url=url,
                        admin_password=ADMIN_PASSWORD, force_password_change=False,
                        row_level_security=True)  # fmt: skip


def test_a_query_that_forgot_its_tenant_still_returns_the_tenants_own_rows(
    tmp_path: Path, url: str
) -> None:
    for start in ("first", "second"):  # the policies of the first start are there at the second
        with TestClient(create_app(_config(tmp_path, url))) as client:
            state = client.app.state.server  # type: ignore[attr-defined]
            with state.db.transaction() as session:
                bootstrap_tenant(session, name="Acme", slug="acme", tenant_id="tenant_acme")
                for tenant in (None, "tenant_acme"):
                    name = f"{start}-{tenant}"
                    session.add(Project(id=name, name=name, source_type="upload",
                                        tenant_id=tenant))  # fmt: skip
            seen = {}
            for tenant in (DEFAULT_TENANT, "tenant_acme"):
                with state.db.transaction() as session:
                    session.info["request"] = _Request(tenant)
                    seen[tenant] = {row.name for row in session.scalars(select(Project))}
                    session.commit()
                    assert {row.name for row in session.scalars(select(Project))} == seen[tenant]
            assert f"{start}-None" in seen[DEFAULT_TENANT]
            assert f"{start}-tenant_acme" in seen["tenant_acme"]
            assert not seen[DEFAULT_TENANT] & seen["tenant_acme"]
            with state.db.transaction() as session:  # no request: a worker sees every row
                total = session.scalar(select(func.count()).select_from(Project))
            assert total == len(seen[DEFAULT_TENANT]) + len(seen["tenant_acme"])


def test_the_audit_chain_is_checked_whole_and_shown_in_part(tmp_path: Path, url: str) -> None:
    with TestClient(create_app(_config(tmp_path, url))) as client:
        state = client.app.state.server  # type: ignore[attr-defined]
        with state.db.transaction() as session:
            bootstrap_tenant(session, name="Acme", slug="acme", tenant_id="tenant_acme")
        login = client.post(
            "/api/v1/auth/login", json={"username": "admin", "password": ADMIN_PASSWORD}
        )
        audit.record(state.db, actor="x", action="test", tenant_id="tenant_acme")
        audit.flush(state.db)
        headers = {"Authorization": f"Bearer {login.json()['token']}"}
        answer = client.get("/api/v1/audit", headers=headers).json()
        with state.db.transaction() as session:
            total = session.scalar(select(func.count()).select_from(AuditEvent))
        assert answer["chain_intact"] is True
        assert (answer["checked"], answer["total"]) == (total, total - 1)


def test_the_policies_hold_for_the_role_that_owns_the_tables(tmp_path: Path, url: str) -> None:
    with TestClient(create_app(_config(tmp_path, url))) as client:
        state = client.app.state.server  # type: ignore[attr-defined]
        with state.db.transaction() as session:
            session.add(Project(id="p", name="p", source_type="upload", tenant_id=None))
    engine = create_engine(url)
    with engine.begin() as connection:
        connection.execute(text("SELECT set_config('codekavach.tenant_id', 'tenant_x', true)"))
        assert connection.scalar(text("SELECT count(*) FROM projects")) == 0
    engine.dispose()
