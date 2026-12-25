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
from codekavach.server.db.models import (
    AuditEvent,
    FindingEvent,
    FindingRow,
    Project,
    ProviderCheck,
    ProviderConfig,
    ScanRow,
    TeamDecisionRow,
)
from codekavach.server.db.secrets import store_provider_key
from codekavach.server.db.tenancy import DEFAULT_TENANT, bootstrap_tenant
from tests.support.decisions_server import Server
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


def test_the_history_and_the_keys_of_another_organisation_stay_hidden(
    tmp_path: Path, url: str
) -> None:
    """A finding's history names no tenant, and these tables had no policy."""
    with TestClient(create_app(_config(tmp_path, url))) as client:
        state = client.app.state.server  # type: ignore[attr-defined]
        with state.db.transaction() as session:
            acme = bootstrap_tenant(session, name="Acme", slug="acme", tenant_id="tenant_acme")
            session.add(Project(id="p", name="p", source_type="upload", tenant_id=acme.id))
            session.flush()
            session.add(ScanRow(id="s", project_id="p", tenant_id=acme.id, status="completed"))
            session.flush()
            session.add(FindingRow(id="f", scan_id="s", tenant_id=acme.id, title="t",
                                   severity="high", data={}))  # fmt: skip
            session.flush()
            session.add(FindingEvent(finding_id="f", actor="a", action="comment", comment="c"))
            store_provider_key(session, tenant=acme, provider_id="openai", api_key="sk-acme-key",
                               server_key=state.server_key())  # fmt: skip
            session.add(ProviderCheck(id="c", tenant_id=acme.id, provider_id="openai",
                                      kind="health", ledger_id="l"))  # fmt: skip
        for tenant, rows in (("tenant_acme", 1), (DEFAULT_TENANT, 0)):
            with state.db.transaction() as session:
                session.info["request"] = _Request(tenant)
                for model in (FindingEvent, ProviderConfig, ProviderCheck):
                    count = session.scalar(select(func.count()).select_from(model))
                    assert count == rows, (tenant, model.__name__)


def test_a_value_the_database_refuses_is_the_callers_mistake(tmp_path: Path, url: str) -> None:
    """SQLite takes a NUL character and a number of any size; PostgreSQL does not."""
    with TestClient(create_app(_config(tmp_path, url)), raise_server_exceptions=False) as client:
        body = {"username": "admin", "password": ADMIN_PASSWORD}
        token = client.post("/api/v1/auth/login", json=body).json()["token"]
        client.headers["Authorization"] = f"Bearer {token}"
        client.cookies.clear()
        source = {"type": "upload"}
        for answer in (
            client.post("/api/v1/projects", json={"name": "a\0b", "source": source}),
            client.post("/api/v1/auth/login", json={"username": "a\0b", "password": "x"}),
            client.get("/api/v1/projects/%00"),
            client.get("/api/v1/audit", params={"actor": "a\0b"}),
        ):
            assert (answer.status_code, answer.json()["error"]["code"]) == (400, "value_refused")
        assert client.get("/api/v1/audit", params={"offset": 10**30}).status_code == 200
        assert client.get("/api/v1/projects").json() == []


def test_a_refusal_at_a_long_address_is_in_the_audit_log(tmp_path: Path, url: str) -> None:
    """The address did not fit the column, so PostgreSQL refused the event and it was lost."""
    with TestClient(create_app(_config(tmp_path, url))) as client:
        state = client.app.state.server  # type: ignore[attr-defined]
        body = {"username": "admin", "password": ADMIN_PASSWORD}
        token = client.post("/api/v1/auth/login", json=body).json()["token"]
        admin = {"Authorization": f"Bearer {token}"}
        client.cookies.clear()
        eve = {"username": "eve", "password": "eve-password-1", "must_change_password": False}
        assert client.post("/api/v1/users", json=eve, headers=admin).status_code == 201
        login = client.post("/api/v1/auth/login",
                            json={"username": "eve", "password": "eve-password-1"})  # fmt: skip
        client.cookies.clear()
        path = f"/api/v1/projects/prj_{'0' * 20}/members/usr_{'0' * 20}"
        viewer = {"Authorization": f"Bearer {login.json()['token']}"}
        assert client.delete(path, headers=viewer).status_code == 403
        audit.flush(state.db)
        (event,) = client.get("/api/v1/audit", params={"actor": "eve", "outcome": "denied"},
                              headers=admin).json()["events"]  # fmt: skip
        assert event["detail"]["in_full"] == {"action": f"DELETE {path}"}
        assert f"DELETE {path}".startswith(event["action"])
        assert client.get("/api/v1/audit", headers=admin).json()["chain_intact"] is True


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


def test_a_team_decision_works_and_stays_in_its_organisation(tmp_path: Path, url: str) -> None:
    with TestClient(create_app(_config(tmp_path, url))) as client:
        server = Server(client)
        made = server.propose(server.findings()[89]["id"])
        assert made.status_code == 201, made.text
        approved = server.answer(made.json()["id"], "approve")
        assert (approved.status_code, approved.json()["state"]) == (200, "approved")
        assert server.scan()[89]["gate_mode"] == "comment"
        with server.state.db.transaction() as session:
            bootstrap_tenant(session, name="Acme", slug="acme", tenant_id="tenant_acme")
        seen = {}
        for tenant in (DEFAULT_TENANT, "tenant_acme"):
            with server.state.db.transaction() as session:
                session.info["request"] = _Request(tenant)
                seen[tenant] = len(session.scalars(select(TeamDecisionRow)).all())
        assert seen == {DEFAULT_TENANT: 1, "tenant_acme": 0}
