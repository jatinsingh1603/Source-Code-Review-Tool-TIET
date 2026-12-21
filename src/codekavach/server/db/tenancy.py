"""Tenant scoping of every server read and write (E32-01).

Owning epic: E32.

A ``TenantScope`` names the tenant, the acting user and that user's role in it. ``scoped`` adds the
tenant condition to a query on any tenant-scoped table, and ``require_same_tenant`` refuses a row
fetched by identifier that belongs to another tenant, so a guessed identifier never crosses a
tenant boundary. Rows written before tenancy existed have no tenant; they belong to the default
tenant (``DEFAULT_TENANT``), the one every server creates on first start.

This is the application-level defence and it is always on. PostgreSQL row-level security
(``enable_row_level_security``) is an optional second layer for a hosted deployment, never the
only one.
"""

import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Final, NewType

from sqlalchemy import Engine, Select, delete, or_, select, text
from sqlalchemy.orm import Session

from codekavach.server.db.models import (
    AuditEvent,
    FindingRow,
    JobRow,
    Membership,
    Project,
    ReportArtefact,
    ScanRow,
    SettingRow,
    Tenant,
    utcnow,
)

ANCHOR_KEY: Final = "audit_anchor"  # the same key as ``codekavach.server.audit.ANCHOR_KEY``

TenantId = NewType("TenantId", str)
DEFAULT_TENANT: Final = TenantId("tenant_default")
DEFAULT_SLUG: Final = "default"
CUSTODY: Final = ("operator", "tenant_passphrase", "external_kms")
TENANT_TABLES: Final = ("projects", "scans", "findings", "audit_events", "report_artefacts", "jobs")
"""Every table with a ``tenant_id`` column, in the order row-level security is enabled."""


class TenantMismatchError(PermissionError):
    """A row of another tenant was asked for; the caller answers 404, never 403."""


@dataclass(frozen=True, slots=True)
class TenantScope:
    """Who is acting, in which tenant, with which role."""

    tenant_id: TenantId
    actor_id: str
    role: str


def scoped(stmt: Select[Any], model: Any, scope: TenantScope) -> Select[Any]:
    """``stmt`` restricted to ``scope``'s tenant; rows without a tenant count as the default."""
    column = model.tenant_id
    if scope.tenant_id == DEFAULT_TENANT:
        return stmt.where(or_(column == scope.tenant_id, column.is_(None)))
    return stmt.where(column == scope.tenant_id)


def tenant_of(row: Any) -> TenantId:
    """The tenant of ``row``: its own, or the default when it predates tenancy."""
    return TenantId(row.tenant_id) if getattr(row, "tenant_id", None) else DEFAULT_TENANT


def request_tenant(session: Session) -> TenantId | None:
    """The tenant of the request this session serves, or ``None`` outside a request."""
    request = session.info.get("request")
    principal = getattr(getattr(request, "state", None), "principal", None)
    tenant = getattr(principal, "tenant_id", None)
    return TenantId(tenant) if tenant else None


def visible(session: Session, row: Any) -> bool:
    """Whether ``row`` may be shown to the request this session serves."""
    tenant = request_tenant(session)
    return tenant is None or tenant_of(row) == tenant


def where_visible(session: Session, stmt: Select[Any], model: Any) -> Select[Any]:
    """``stmt`` restricted to the request's tenant (unchanged outside a request)."""
    tenant = request_tenant(session)
    if tenant is None:
        return stmt
    column = model.tenant_id
    if tenant == DEFAULT_TENANT:
        return stmt.where(or_(column == tenant, column.is_(None)))
    return stmt.where(column == tenant)


def require_same_tenant(row: Any, scope: TenantScope) -> None:
    """Raise ``TenantMismatchError`` unless ``row`` belongs to ``scope``'s tenant."""
    if tenant_of(row) != scope.tenant_id:
        raise TenantMismatchError("the resource belongs to another tenant")


def bootstrap_tenant(
    session: Session,
    *,
    name: str,
    slug: str,
    tenant_id: str | None = None,
    custody: str = "operator",
    vault_key_ref: str | None = None,
) -> Tenant:
    """The tenant with ``slug``, created when missing. ``vault_key_ref`` is a reference only.

    Raises:
        ValueError: an unknown custody, or a key reference that is not ``env:``, ``file:`` or
            ``keyring:`` (key material is refused, never stored).
    """
    if custody not in CUSTODY:
        raise ValueError(f"vault key custody must be one of {', '.join(CUSTODY)}")
    if vault_key_ref is not None and not vault_key_ref.startswith(("env:", "file:", "keyring:")):
        raise ValueError("vault_key_ref must be an env:, file: or keyring: reference")
    found = session.scalars(select(Tenant).where(Tenant.slug == slug)).first()
    if found is not None:
        return found
    tenant = Tenant(
        id=tenant_id or f"tenant_{secrets.token_hex(8)}",
        name=name,
        slug=slug,
        vault_key_custody=custody,
        vault_key_ref=vault_key_ref,
    )
    session.add(tenant)
    session.flush()
    return tenant


def ensure_default_tenant(session: Session) -> Tenant:
    """The default tenant, created on first start."""
    return bootstrap_tenant(session, name="Default", slug=DEFAULT_SLUG, tenant_id=DEFAULT_TENANT)


def add_member(session: Session, tenant: TenantId, user_id: str, role: str) -> Membership:
    """Give ``user_id`` ``role`` in ``tenant`` (replacing an earlier role there)."""
    found = session.get(Membership, (tenant, user_id))
    if found is not None:
        found.role = role
        return found
    membership = Membership(tenant_id=tenant, user_id=user_id, role=role)
    session.add(membership)
    return membership


def scope_for(session: Session, user_id: str, role: str, tenant: str | None = None) -> TenantScope:
    """The scope of ``user_id``: the requested tenant if they are a member, else the default.

    A user who is a member of no tenant acts in the default tenant with their account role, which
    is how a single-tenant server behaves.
    """
    if tenant is not None and tenant != DEFAULT_TENANT:
        membership = session.get(Membership, (tenant, user_id))
        if membership is None:
            raise TenantMismatchError("the user is not a member of that tenant")
        return TenantScope(TenantId(tenant), user_id, membership.role)
    membership = session.get(Membership, (DEFAULT_TENANT, user_id))
    return TenantScope(DEFAULT_TENANT, user_id, membership.role if membership else role)


def retention_sweep(session: Session, *, now: datetime | None = None, days: int) -> dict[str, int]:
    """Delete audit events and report artefact records older than ``days``; return the counts.

    The audit log is a hash chain, so the sweep removes only a prefix of it (every event up to the
    newest one older than the cutoff) and records the ``prev_hash`` of the oldest kept event as the
    chain's anchor; ``verify_audit_chain`` starts from that anchor, so the rest still verifies.
    """
    if days < 1:
        raise ValueError("retention must be at least one day")
    cutoff = (now or utcnow()) - timedelta(days=days)
    last_old = session.scalar(
        select(AuditEvent.id).where(AuditEvent.at < cutoff).order_by(AuditEvent.id.desc()).limit(1)
    )
    audit_removed = 0
    if last_old is not None:
        first_kept = session.scalars(
            select(AuditEvent).where(AuditEvent.id > last_old).order_by(AuditEvent.id).limit(1)
        ).first()
        anchor = first_kept.prev_hash if first_kept is not None else None
        result = session.execute(delete(AuditEvent).where(AuditEvent.id <= last_old))
        audit_removed = int(getattr(result, "rowcount", 0) or 0)
        if anchor is not None:
            row = session.get(SettingRow, ANCHOR_KEY)
            if row is None:
                session.add(SettingRow(key=ANCHOR_KEY, value={"prev_hash": anchor}))
            else:
                row.value = {"prev_hash": anchor}
    reports = session.execute(delete(ReportArtefact).where(ReportArtefact.created_at < cutoff))
    return {
        "audit_events": audit_removed,
        "report_artefacts": int(getattr(reports, "rowcount", 0) or 0),
    }


def rls_statements(tables: tuple[str, ...] = TENANT_TABLES) -> list[str]:
    """The PostgreSQL statements that enable row-level security on every tenant table."""
    statements = []
    for table in tables:
        statements.append(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        statements.append(
            f"CREATE POLICY tenant_isolation_{table} ON {table} USING "
            "(tenant_id = current_setting('codekavach.tenant_id', true))"
        )
    return statements


def enable_row_level_security(engine: Engine) -> bool:
    """Enable row-level security on PostgreSQL; a no-op (``False``) on any other database."""
    if engine.dialect.name != "postgresql":
        return False
    with engine.begin() as connection:
        for statement in rls_statements():
            connection.execute(text(statement))
    return True


def set_session_tenant(session: Session, scope: TenantScope) -> None:
    """``SET LOCAL codekavach.tenant_id`` on PostgreSQL, for row-level security; else nothing."""
    bind = session.get_bind()
    if bind.dialect.name == "postgresql":
        session.execute(
            text("SELECT set_config('codekavach.tenant_id', :t, true)"), {"t": scope.tenant_id}
        )


__all__ = [
    "DEFAULT_TENANT",
    "FindingRow",
    "JobRow",
    "Project",
    "ScanRow",
    "TenantId",
    "TenantMismatchError",
    "TenantScope",
]
