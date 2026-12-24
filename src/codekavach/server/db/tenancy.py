"""Tenant scoping of every server read and write (E32-01).

Owning epic: E32.

A ``TenantScope`` names the tenant, the acting user and that user's role in it. ``scoped`` adds the
tenant condition to a query on any tenant-scoped table, and ``require_same_tenant`` refuses a row
fetched by identifier that belongs to another tenant, so a guessed identifier never crosses a
tenant boundary. A membership is the only source of a role: an account without one acts nowhere,
and an account that belongs to another organisation only never acts in the default one. Rows
written before tenancy existed have no tenant; they belong to the default tenant
(``DEFAULT_TENANT``), the one every server creates on first start.

Inside an organisation a project may be ``restricted``: its rows are then shown to its members, and
to administrators and auditors, and answer 404 to everyone else. ``visible`` and ``where_visible``
apply both rules, so whatever is read through them keeps to both.

This is the application-level defence and it is always on. PostgreSQL row-level security
(``enable_row_level_security``) is an optional second layer for a hosted deployment, never the
only one.
"""

import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Final, NewType

from sqlalchemy import Connection, Engine, Select, delete, event, false, or_, select, text
from sqlalchemy.orm import Session, sessionmaker

from codekavach.server.db.models import (
    AuditEvent,
    FindingRow,
    JobRow,
    Membership,
    Project,
    ProjectMember,
    ReportArtefact,
    ScanRow,
    SettingRow,
    Tenant,
    User,
    utcnow,
)

ANCHOR_KEY: Final = "audit_anchor"  # the same key as ``codekavach.server.audit.ANCHOR_KEY``
ADOPTED_KEY: Final = "memberships_adopted"
_RANK: Final = ("viewer", "developer", "auditor", "admin")  # least privileged first

TenantId = NewType("TenantId", str)
DEFAULT_TENANT: Final = TenantId("tenant_default")
DEFAULT_SLUG: Final = "default"
CUSTODY: Final = ("operator", "tenant_passphrase", "external_kms")
TENANT_TABLES: Final = (
    "projects",
    "scans",
    "findings",
    "audit_events",
    "report_artefacts",
    "jobs",
    "notices",
    "team_decisions",
    "provider_configs",
    "provider_checks",
    "policies",
)
"""Every table with a ``tenant_id`` column but ``memberships``: an account may have several, and
sign-in and the operator read those of other organisations. In the order row-level security is
enabled."""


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
    """The tenant of the request this session serves, or ``None`` outside a request.

    Raises:
        TenantMismatchError: the session serves a request with no authenticated caller. Such a
            request must not read tenant rows through these helpers, so it fails closed.
    """
    request = session.info.get("request")
    if request is None:
        return None
    tenant = getattr(getattr(request.state, "principal", None), "tenant_id", None)
    if not tenant:
        raise TenantMismatchError("the request has no authenticated caller")
    return TenantId(tenant)


SEES_EVERY_PROJECT: Final = frozenset({"admin", "auditor"})
"""The roles that see the restricted projects of their organisation without being a member."""


def _hidden_projects(session: Session) -> Select[Any] | None:
    """The restricted projects the caller is no member of; ``None`` when the caller sees all."""
    principal = getattr(session.info["request"].state, "principal", None)
    if getattr(principal, "role", None) in SEES_EVERY_PROJECT:
        return None
    mine = select(ProjectMember.project_id).where(
        ProjectMember.user_id == getattr(principal, "user_id", "")
    )
    return select(Project.id).where(Project.restricted.is_(True), Project.id.not_in(mine))


def _project_of(session: Session, row: Any) -> str | None:
    if isinstance(row, Project):
        return row.id
    scan = session.get(ScanRow, row.scan_id) if hasattr(row, "scan_id") else row
    return getattr(scan, "project_id", None)


def may_see(session: Session, project: Project, user_id: str, role: str) -> bool:
    """Whether a member of the project's organisation with ``role`` there may see ``project``."""
    return (
        not project.restricted
        or role in SEES_EVERY_PROJECT
        or session.get(ProjectMember, (project.id, user_id)) is not None
    )


def visible(session: Session, row: Any) -> bool:
    """Whether ``row`` may be shown to the request this session serves."""
    tenant = request_tenant(session)
    if tenant is None:
        return True
    if tenant_of(row) != tenant:
        return False
    hidden, project_id = _hidden_projects(session), _project_of(session, row)
    return (
        hidden is None
        or project_id is None
        or session.scalar(hidden.where(Project.id == project_id)) is None
    )


def where_visible(session: Session, stmt: Select[Any], model: Any) -> Select[Any]:
    """``stmt`` restricted to what the request may see (unchanged outside a request)."""
    tenant = request_tenant(session)
    if tenant is None:
        return stmt
    hidden = _hidden_projects(session)
    if hidden is not None:
        if model is Project:
            stmt = stmt.where(Project.id.not_in(hidden))
        elif hasattr(model, "project_id"):
            stmt = stmt.where(model.project_id.not_in(hidden))
        elif hasattr(model, "scan_id"):
            unseen = select(ScanRow.id).where(ScanRow.project_id.in_(hidden))
            stmt = stmt.where(model.scan_id.not_in(unseen))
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
    vault_key_id: str | None = None,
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
        vault_key_id=vault_key_id,
    )
    session.add(tenant)
    session.flush()
    return tenant


def ensure_default_tenant(session: Session) -> Tenant:
    """The default tenant, created on first start."""
    return bootstrap_tenant(session, name="Default", slug=DEFAULT_SLUG, tenant_id=DEFAULT_TENANT)


def add_member(session: Session, tenant: TenantId, user_id: str, role: str) -> Membership:
    """Give ``user_id`` ``role`` in ``tenant`` (replacing an earlier role there).

    ``User.role`` always repeats the role in the default tenant, so the two never disagree.
    """
    if tenant == DEFAULT_TENANT:
        user = session.get(User, user_id)
        if user is not None:
            user.role = role
    found = session.get(Membership, (tenant, user_id))
    if found is not None:
        found.role = role
        return found
    membership = Membership(tenant_id=tenant, user_id=user_id, role=role)
    session.add(membership)
    return membership


def drop_member(session: Session, membership: Membership) -> None:
    """End ``membership``, and with it that of the organisation's restricted projects.

    Leaving the default tenant also takes the account's role there.
    """
    theirs = or_(
        Project.tenant_id == membership.tenant_id,
        Project.tenant_id.is_(None) if membership.tenant_id == DEFAULT_TENANT else false(),
    )
    session.execute(
        delete(ProjectMember).where(
            ProjectMember.user_id == membership.user_id,
            ProjectMember.project_id.in_(select(Project.id).where(theirs)),
        )
    )
    if membership.tenant_id == DEFAULT_TENANT:
        user = session.get(User, membership.user_id)
        if user is not None:
            user.role = _RANK[0]
    session.delete(membership)


def memberships_of(session: Session, user_id: str) -> list[Membership]:
    """The memberships of an account, the default tenant's first, then the oldest first."""
    rows = session.scalars(select(Membership).where(Membership.user_id == user_id)).all()
    return sorted(rows, key=lambda m: (m.tenant_id != DEFAULT_TENANT, m.created_at, m.tenant_id))


def scope_for(session: Session, user_id: str, tenant: str | None = None) -> TenantScope:
    """The scope of ``user_id`` in ``tenant``, or in their own tenant when none is named.

    Their own tenant is the default one when they belong to it, else the one they joined first.

    Raises:
        TenantMismatchError: not a member of ``tenant``, or a member of no tenant at all.
    """
    if tenant is not None:
        membership = session.get(Membership, (tenant, user_id))
    else:
        membership = next(iter(memberships_of(session, user_id)), None)
    if membership is None:
        raise TenantMismatchError("the user is not a member of that tenant")
    return TenantScope(TenantId(membership.tenant_id), user_id, membership.role)


def adopt_accounts(session: Session) -> int:
    """Once per database: write down the memberships that older releases only implied.

    Before ADR-0014 an account without a membership acted in the default tenant with its account
    role. Each account that belongs to no tenant is therefore placed there with that role. An
    account that belongs to another tenant only is not: that implied access was the escalation the
    decision ends. Where an account's role and its default membership disagree (a role change used
    to write one of the two), the lower one holds. If that would leave the default tenant without
    an active administrator, the accounts that administered it so far keep doing so.

    Returns the number of memberships written; 0 when the database was adopted before.
    """
    if session.get(SettingRow, ADOPTED_KEY) is not None:
        return 0
    joined: dict[str, dict[str, str]] = {}
    for row in session.scalars(select(Membership)):
        joined.setdefault(row.user_id, {})[row.tenant_id] = row.role
    users = session.scalars(select(User)).all()
    roles: dict[str, str] = {}
    for user in users:
        own = joined.get(user.id, {})
        if DEFAULT_TENANT in own:
            pair = [role for role in (own[DEFAULT_TENANT], user.role) if role in _RANK]
            roles[user.id] = min(pair, key=_RANK.index) if pair else _RANK[0]
        elif not own:
            roles[user.id] = user.role
    if not any(user.active and roles.get(user.id) == "admin" for user in users):
        for user in users:
            before = joined.get(user.id, {}).get(DEFAULT_TENANT, user.role)
            if user.active and before == "admin":
                roles[user.id] = "admin"
    for user_id, role in roles.items():
        add_member(session, DEFAULT_TENANT, user_id, role)
    session.add(SettingRow(key=ADOPTED_KEY, value={"accounts": len(roles)}))
    session.flush()
    return len(roles)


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


class RowLevelSecurityError(ValueError):
    """Row-level security was asked for, and this database would not enforce it."""


def rls_statements(tables: tuple[str, ...] = TENANT_TABLES) -> list[str]:
    """The PostgreSQL statements that put row-level security on every tenant table.

    ``FORCE``: the server owns its tables, and an owner is exempt otherwise. A session that serves
    no organisation (a worker, the audit writer, the start-up) sets no tenant and sees every row;
    each request's session does (``bind_requests``). A row without a tenant is the default one's.
    """
    setting = "nullif(current_setting('codekavach.tenant_id', true), '')"
    owner = f"coalesce(tenant_id, '{DEFAULT_TENANT}')"
    statements = []
    for table in tables:
        statements += [
            f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY",
            f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY",
            f"DROP POLICY IF EXISTS tenant_isolation_{table} ON {table}",
            f"CREATE POLICY tenant_isolation_{table} ON {table} USING "
            f"({setting} IS NULL OR {owner} = {setting})",
        ]
    # The history of a finding names no organisation. It shows with its finding, whose own policy
    # applies inside this one.
    shown = "SELECT 1 FROM findings WHERE findings.id = finding_events.finding_id"
    return [
        *statements,
        "ALTER TABLE finding_events ENABLE ROW LEVEL SECURITY",
        "ALTER TABLE finding_events FORCE ROW LEVEL SECURITY",
        "DROP POLICY IF EXISTS tenant_isolation_finding_events ON finding_events",
        "CREATE POLICY tenant_isolation_finding_events ON finding_events USING "
        f"({setting} IS NULL OR EXISTS ({shown}))",
    ]


def enable_row_level_security(engine: Engine) -> None:
    """Put the policies on the tenant tables, replacing those of an earlier start.

    Raises:
        RowLevelSecurityError: the database is not PostgreSQL, or the server connects as a role
            that PostgreSQL exempts from every policy. The setting would then protect nothing.
    """
    if engine.dialect.name != "postgresql":
        raise RowLevelSecurityError("row-level security needs a PostgreSQL database")
    with engine.begin() as connection:
        exempt = connection.scalar(
            text("SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user")
        )
        if exempt:
            raise RowLevelSecurityError(
                "PostgreSQL applies no row-level security to a superuser or a role with "
                "BYPASSRLS; connect as an ordinary role that owns the server's tables"
            )
        # Several server processes may start at once: one changes the policies at a time.
        connection.execute(text("SELECT pg_advisory_xact_lock(hashtext('codekavach.rls'))"))
        for statement in rls_statements():
            connection.execute(text(statement))


def bind_requests(sessions: "sessionmaker[Session]") -> None:
    """Name the acting tenant at the start of each transaction that serves a request.

    ``set_config(..., true)`` lasts until the transaction ends, so a pooled connection never
    carries one request's tenant into another.
    """

    def _begin(session: Session, _transaction: Any, connection: Connection) -> None:
        request = session.info.get("request")
        principal = getattr(getattr(request, "state", None), "principal", None)
        if principal is not None:
            connection.execute(
                text("SELECT set_config('codekavach.tenant_id', :tenant, true)"),
                {"tenant": principal.tenant_id},
            )

    event.listen(sessions, "after_begin", _begin)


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
