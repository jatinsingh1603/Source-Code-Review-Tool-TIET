"""Tenancy, sealed provider keys, the audit chain with tenants, retention and schema upgrade."""

import sqlite3
import time
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import event, select, text

from codekavach.server import audit
from codekavach.server.db.engine import Database, server_engine, upgrade_schema
from codekavach.server.db.models import AuditEvent, Project, ProviderConfig, ServerBase, utcnow
from codekavach.server.db.secrets import (
    SealError,
    describe,
    load_server_key,
    open_provider_key,
    open_sealed,
    parse_server_key,
    seal,
    store_provider_key,
    tenant_data_key,
)
from codekavach.server.db.tenancy import (
    DEFAULT_TENANT,
    TENANT_TABLES,
    RowLevelSecurityError,
    TenantId,
    TenantMismatchError,
    TenantScope,
    bind_requests,
    bootstrap_tenant,
    enable_row_level_security,
    ensure_default_tenant,
    require_same_tenant,
    retention_sweep,
    rls_statements,
    scoped,
)

KEY = bytes(range(32))


@pytest.fixture
def db(tmp_path: Path) -> Database:
    return Database(tmp_path / "server.db")


def test_seal_opens_only_with_the_same_key_and_binding() -> None:
    sealed = seal(KEY, b"sk-test-123", binding="provider-key:t1:anthropic")
    assert b"sk-test-123" not in sealed
    assert open_sealed(KEY, sealed, binding="provider-key:t1:anthropic") == b"sk-test-123"
    with pytest.raises(SealError):
        open_sealed(KEY, sealed, binding="provider-key:t2:anthropic")
    with pytest.raises(SealError):
        open_sealed(bytes(32), sealed, binding="provider-key:t1:anthropic")
    with pytest.raises(SealError):
        open_sealed(KEY, sealed[:-1] + bytes([sealed[-1] ^ 1]), binding="provider-key:t1:anthropic")


def test_server_key_parsing_and_sources(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(SealError):
        parse_server_key("abc")
    monkeypatch.setenv("CODEKAVACH_SERVER_KEY", KEY.hex())
    assert load_server_key() == KEY
    monkeypatch.delenv("CODEKAVACH_SERVER_KEY")
    with pytest.raises(SealError):
        load_server_key()
    assert load_server_key(lambda name: "11" * 32) == bytes([0x11] * 32)


def test_provider_key_is_sealed_per_tenant(db: Database) -> None:
    with db.transaction() as session:
        first = bootstrap_tenant(session, name="Acme", slug="acme")
        second = bootstrap_tenant(session, name="Globex", slug="globex")
        row = store_provider_key(
            session, tenant=first, provider_id="anthropic", api_key="sk-acme-1", server_key=KEY
        )
        assert row.sealed_key is not None and b"sk-acme-1" not in row.sealed_key
        assert first.data_key is not None and second.data_key is None
        assert (
            open_provider_key(session, tenant=first, provider_id="anthropic", server_key=KEY)
            == "sk-acme-1"
        )
        assert (
            open_provider_key(session, tenant=second, provider_id="anthropic", server_key=KEY)
            is None
        )
        public = describe(row)
        assert public["key_stored"] is True and "sk-acme" not in str(public)
        # A sealed value copied into the other tenant does not open there.
        copy = ProviderConfig(
            id="pcf_copy", tenant_id=second.id, provider_id="anthropic", sealed_key=row.sealed_key
        )
        session.add(copy)
        session.flush()
        with pytest.raises(SealError):
            open_provider_key(session, tenant=second, provider_id="anthropic", server_key=KEY)
        # The data keys differ and are stored only wrapped.
        assert tenant_data_key(session, first, KEY) != tenant_data_key(session, second, KEY)
        store_provider_key(
            session, tenant=first, provider_id="anthropic", api_key="sk-acme-2", server_key=KEY
        )
        assert (
            open_provider_key(session, tenant=first, provider_id="anthropic", server_key=KEY)
            == "sk-acme-2"
        )


def test_tenant_custody_and_key_reference_rules(db: Database) -> None:
    with db.transaction() as session:
        with pytest.raises(ValueError, match="custody"):
            bootstrap_tenant(session, name="X", slug="x", custody="cloud")
        with pytest.raises(ValueError, match="reference"):
            bootstrap_tenant(session, name="X", slug="x", vault_key_ref="raw-key-material")
        tenant = bootstrap_tenant(
            session, name="X", slug="x", custody="tenant_passphrase", vault_key_ref="env:X_KEY"
        )
        assert bootstrap_tenant(session, name="Other", slug="x").id == tenant.id
        assert ensure_default_tenant(session).id == DEFAULT_TENANT


def test_scoped_queries_and_same_tenant_checks(db: Database) -> None:
    with db.transaction() as session:
        session.add_all(
            [
                Project(id="p_old", name="old", source_type="path"),
                Project(id="p_default", name="d", source_type="path", tenant_id=DEFAULT_TENANT),
                Project(id="p_acme", name="a", source_type="path", tenant_id="t_acme"),
            ]
        )
    default = TenantScope(DEFAULT_TENANT, "u1", "admin")
    acme = TenantScope(TenantId("t_acme"), "u2", "viewer")
    with db.transaction() as session:
        seen = {p.id for p in session.scalars(scoped(select(Project), Project, default))}
        assert seen == {"p_old", "p_default"}
        seen = {p.id for p in session.scalars(scoped(select(Project), Project, acme))}
        assert seen == {"p_acme"}
        require_same_tenant(session.get(Project, "p_old"), default)
        with pytest.raises(TenantMismatchError):
            require_same_tenant(session.get(Project, "p_acme"), default)


def test_audit_chain_covers_the_tenant_and_old_events_still_verify(db: Database) -> None:
    audit.record(db, actor="admin", action="before.tenancy")
    audit.record(db, actor="admin", action="tenant.create", tenant_id="t_acme")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        with db.transaction() as session:
            if len(session.scalars(select(AuditEvent)).all()) == 2:
                break
        time.sleep(0.05)
    with db.transaction() as session:
        assert audit.verify_audit_chain(session) == (True, 2)
        event = session.scalars(select(AuditEvent).where(AuditEvent.tenant_id == "t_acme")).one()
        event.tenant_id = "t_other"  # moving an event to another tenant breaks the chain
    with db.transaction() as session:
        assert audit.verify_audit_chain(session)[0] is False


def test_retention_sweep_keeps_the_rest_of_the_chain_verifiable(db: Database) -> None:
    for index in range(4):
        audit.record(db, actor="admin", action=f"act.{index}")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        with db.transaction() as session:
            if len(session.scalars(select(AuditEvent)).all()) == 4:
                break
        time.sleep(0.05)
    with db.transaction() as session:
        rows = session.scalars(select(AuditEvent).order_by(AuditEvent.id)).all()
        for row in rows[:2]:
            row.at = utcnow() - timedelta(days=400)
    with db.transaction() as session:
        removed = retention_sweep(session, days=365)
    assert removed["audit_events"] == 2
    with db.transaction() as session:
        assert audit.verify_audit_chain(session) == (True, 2)
    with db.transaction() as session, pytest.raises(ValueError):
        retention_sweep(session, days=0)


def test_an_older_database_file_gains_the_tenant_columns(tmp_path: Path) -> None:
    path = tmp_path / "server.db"
    Database(path).dispose()
    with sqlite3.connect(path) as connection:  # make it look like a file from before tenancy
        for (name,) in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='index' AND sql LIKE '%tenant_id%' "
            "AND tbl_name='projects'"
        ).fetchall():
            connection.execute(f'DROP INDEX "{name}"')
        connection.execute("ALTER TABLE projects DROP COLUMN tenant_id")
        connection.execute(
            "INSERT INTO projects (id, name, description, source_type, created_at, updated_at) "
            "VALUES ('p1', 'kept', '', 'path', '2026-01-01 00:00:00', '2026-01-01 00:00:00')"
        )
    database = Database(path)
    with database.transaction() as session:
        project = session.get(Project, "p1")
        assert project is not None and project.name == "kept" and project.tenant_id is None
    assert upgrade_schema(database.engine) == []  # nothing left to add
    with sqlite3.connect(path) as connection:
        indexes = {row[1] for row in connection.execute("PRAGMA index_list(projects)")}
    assert any("tenant_id" in name for name in indexes)


def test_engine_schemes_and_row_level_security(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="postgresql"):
        server_engine("mysql://x")
    engine = server_engine(f"sqlite+pysqlite:///{tmp_path / 'a.db'}")
    with pytest.raises(RowLevelSecurityError, match="PostgreSQL"):  # never a silent no-op
        enable_row_level_security(engine)
    statements = rls_statements()
    for table in TENANT_TABLES:
        assert f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY" in statements  # the owner too
        # A second start replaces the policy: CREATE POLICY alone fails when it exists.
        drop = statements.index(f"DROP POLICY IF EXISTS tenant_isolation_{table} ON {table}")
        assert statements[drop + 1].startswith(f"CREATE POLICY tenant_isolation_{table} ON {table}")


def test_every_table_with_a_tenant_has_a_policy() -> None:
    scoped = {
        table.name
        for table in ServerBase.metadata.sorted_tables
        if "tenant_id" in table.columns and table.columns["tenant_id"].nullable
    }
    assert scoped == set(TENANT_TABLES)


def test_each_transaction_of_a_request_names_its_tenant_to_the_database(tmp_path: Path) -> None:
    """The policies read ``codekavach.tenant_id``; nothing ever set it."""
    calls: list[tuple[Any, ...]] = []

    def set_config(*arguments: Any) -> str:
        calls.append(arguments)
        return str(arguments[1])

    db = Database(tmp_path / "rls.db")
    event.listen(db.engine, "connect", lambda connection, _record: connection.create_function(
        "set_config", 3, set_config))  # fmt: skip
    db.engine.dispose()  # the pooled connection was opened before the function existed
    bind_requests(db.sessions)
    with db.transaction() as session:  # a worker, the audit writer
        session.execute(text("SELECT 1"))
    assert calls == []
    principal = SimpleNamespace(tenant_id="tenant_acme")
    with db.transaction() as session:
        session.info["request"] = SimpleNamespace(state=SimpleNamespace(principal=principal))
        session.execute(text("SELECT 1"))
        session.commit()  # starting a scan commits half-way: the setting ended with it
        session.execute(text("SELECT 1"))
    assert calls == [("codekavach.tenant_id", "tenant_acme", 1)] * 2
    db.dispose()
