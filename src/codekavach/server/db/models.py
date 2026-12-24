"""Tables of the REST API server: users, tokens, projects, scans, triage state, settings, audit.

Owning epic: E32.

The server keeps its own SQLite database (``<data_dir>/server.db``) on a declarative base of its
own, so the CLI's local store and its Alembic chain are untouched; the tables are created with
``metadata.create_all`` at start-up. Findings are stored as the JSON of the core ``Finding`` model
plus the columns the list view filters on; triage state (status, assignee, history) is the
server's own. No table holds a provider key, a vault mapping or ledger payload text: payloads stay
encrypted in the scan's ledger and are decrypted only on an authorised read.
"""

from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    """The current time in UTC (naive values are never stored)."""
    return datetime.now(UTC)


class ServerBase(DeclarativeBase):
    """Declarative base of the server tables."""

    type_annotation_map: dict[Any, Any] = {dict[str, Any]: JSON, list[Any]: JSON}  # noqa: RUF012


def column_width(model: type[ServerBase], name: str) -> int:
    """How many characters the text column ``name`` holds; PostgreSQL refuses a longer value."""
    width = getattr(model.__table__.columns[name].type, "length", None)
    if not isinstance(width, int):
        raise TypeError(f"{name} has no width")
    return width


class User(ServerBase):
    """A local account."""

    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    full_name: Mapped[str] = mapped_column(String(128), default="")
    email: Mapped[str] = mapped_column(String(256), default="")
    role: Mapped[str] = mapped_column(String(16))
    password_hash: Mapped[str] = mapped_column(String(256))
    # Somebody else chose the password (first start, an administrator, a reset), so the user must
    # choose their own. Nullable, so an older database gains the column in place: NULL means no.
    must_change_password: Mapped[bool | None] = mapped_column(default=False)
    active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_login: Mapped[datetime | None] = mapped_column(default=None)


class SessionToken(ServerBase):
    """An opaque bearer token; only its SHA-256 is stored."""

    __tablename__ = "session_tokens"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime]
    revoked: Mapped[bool] = mapped_column(default=False)
    # Opened by single sign-on; NULL (an older row) means no.
    single_sign_on: Mapped[bool | None] = mapped_column(default=False)


class Project(ServerBase):
    """A code base the server scans."""

    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    description: Mapped[str] = mapped_column(Text, default="")
    tenant_id: Mapped[str | None] = mapped_column(String(40), default=None, index=True)
    source_type: Mapped[str] = mapped_column(String(16))
    source_path: Mapped[str | None] = mapped_column(Text, default=None)
    source_url: Mapped[str | None] = mapped_column(Text, default=None)
    source_ref: Mapped[str | None] = mapped_column(String(256), default=None)
    upload_name: Mapped[str | None] = mapped_column(String(256), default=None)
    created_by: Mapped[str | None] = mapped_column(String(40), default=None)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)
    # Registered code and values as keyed hashes (``codekavach.server.protected``).
    protected_content: Mapped[bytes | None] = mapped_column(
        LargeBinary, default=None, deferred=True
    )
    # Shown to its members, administrators and auditors only; NULL (an older row) means no.
    restricted: Mapped[bool | None] = mapped_column(default=False)


class ProjectMember(ServerBase):
    """A user who may see one restricted project; what they may do there is their role's."""

    __tablename__ = "project_members"

    project_id: Mapped[str] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class ScanRow(ServerBase):
    """One scan job and its outcome."""

    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    tenant_id: Mapped[str | None] = mapped_column(String(40), default=None, index=True)
    status: Mapped[str] = mapped_column(String(16), default="queued")
    stage: Mapped[str | None] = mapped_column(String(64), default=None)
    progress: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(default=None)
    finished_at: Mapped[datetime | None] = mapped_column(default=None)
    privacy_level: Mapped[str] = mapped_column(String(4), default="L2")
    provider: Mapped[str] = mapped_column(String(64), default="mock")
    model: Mapped[str | None] = mapped_column(String(128), default=None)
    send: Mapped[bool] = mapped_column(default=False)
    rules: Mapped[list[Any]] = mapped_column(default=list)
    counts: Mapped[dict[str, Any]] = mapped_column(default=dict)
    files: Mapped[int] = mapped_column(Integer, default=0)
    lines: Mapped[int] = mapped_column(Integer, default=0)
    languages: Mapped[list[Any]] = mapped_column(default=list)
    error: Mapped[str | None] = mapped_column(Text, default=None)
    core_scan_id: Mapped[str | None] = mapped_column(String(64), default=None)
    # The branch that was scanned (null: unknown), so that a scan is compared with its own branch.
    git_branch: Mapped[str | None] = mapped_column(String(255), default=None)
    # A diff scan names its base, one of the two; both are null when the whole project was scanned.
    base_scan_id: Mapped[str | None] = mapped_column(String(40), default=None)
    base_ref: Mapped[str | None] = mapped_column(String(255), default=None)
    workspace: Mapped[str | None] = mapped_column(Text, default=None)
    state_dir: Mapped[str | None] = mapped_column(Text, default=None)
    privacy: Mapped[dict[str, Any]] = mapped_column(default=dict)
    created_by: Mapped[str | None] = mapped_column(String(40), default=None)
    triage_updated_at: Mapped[datetime | None] = mapped_column(default=None)

    __table_args__ = (Index("ix_scans_project", "project_id"),)

    @property
    def is_diff(self) -> bool:
        """Whether only the files that differ from a base were scanned."""
        return self.base_scan_id is not None or self.base_ref is not None


class FindingRow(ServerBase):
    """One finding of one scan, with its server-side triage state."""

    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    tenant_id: Mapped[str | None] = mapped_column(String(40), default=None, index=True)
    title: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(16))
    severity_rank: Mapped[int] = mapped_column(Integer, default=0)
    confidence: Mapped[str] = mapped_column(String(16), default="medium")
    cwe: Mapped[str] = mapped_column(String(128), default="")
    path: Mapped[str] = mapped_column(Text, default="")
    line: Mapped[int] = mapped_column(Integer, default=0)
    rule_id: Mapped[str] = mapped_column(String(128), default="")
    engine: Mapped[str] = mapped_column(String(64), default="")
    fingerprint: Mapped[str] = mapped_column(String(128), default="")
    status: Mapped[str] = mapped_column(String(24), default="open")
    assignee: Mapped[str | None] = mapped_column(String(64), default=None)
    # An accepted risk, or a false positive that a second person approved, that ends: past this day
    # the finding opens again (expire_dismissals).
    risk_expires_on: Mapped[date | None] = mapped_column(default=None)
    data: Mapped[dict[str, Any]] = mapped_column(default=dict)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)

    __table_args__ = (Index("ix_findings_scan", "scan_id"),)


class FindingEvent(ServerBase):
    """A triage change or comment on a finding (append-only)."""

    __tablename__ = "finding_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_id: Mapped[str] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"))
    at: Mapped[datetime] = mapped_column(default=utcnow)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(32))
    from_status: Mapped[str | None] = mapped_column(String(24), default=None)
    to_status: Mapped[str | None] = mapped_column(String(24), default=None)
    assignee: Mapped[str | None] = mapped_column(String(64), default=None)
    comment: Mapped[str | None] = mapped_column(Text, default=None)
    # Why a finding was dismissed, from the closed list of ``DismissalReason``.
    reason: Mapped[str | None] = mapped_column(String(32), default=None)


class TeamDecisionRow(ServerBase):
    """What a reviewer proposed about findings and another person answered (ADR-0047).

    Only an ``approved`` one that has not ended reaches a scan, as a ``TeamDecision``. ``note`` and
    ``answer`` are what the two wrote; they stay in this table and the history of the finding.
    """

    __tablename__ = "team_decisions"

    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    tenant_id: Mapped[str | None] = mapped_column(String(40), default=None, index=True)
    # The finding it was proposed at, which may be gone, and the rule that reported that one.
    finding_id: Mapped[str] = mapped_column(String(64))
    finding_rule: Mapped[str] = mapped_column(String(256), default="")
    kind: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(String(32))
    note: Mapped[str] = mapped_column(Text, default="")
    cwe: Mapped[int] = mapped_column(Integer)
    fingerprint: Mapped[str | None] = mapped_column(String(128), default=None)
    rule: Mapped[str | None] = mapped_column(String(256), default=None)
    path: Mapped[str | None] = mapped_column(Text, default=None)
    function: Mapped[str | None] = mapped_column(String(256), default=None)
    function_file: Mapped[str | None] = mapped_column(Text, default=None)
    state: Mapped[str] = mapped_column(String(16), default="proposed")
    author_id: Mapped[str] = mapped_column(String(40))
    author: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    decided_by: Mapped[str | None] = mapped_column(String(64), default=None)
    decided_at: Mapped[datetime | None] = mapped_column(default=None)
    answer: Mapped[str | None] = mapped_column(Text, default=None)
    expires_on: Mapped[date]
    # How many findings it made one step milder, over all scans, and when it last did.
    hits: Mapped[int] = mapped_column(Integer, default=0)
    last_hit_at: Mapped[datetime | None] = mapped_column(default=None)

    __table_args__ = (Index("ix_team_decisions_project", "project_id", "state"),)


class NoticeRow(ServerBase):
    """Something a scan has to tell its organisation (``server.notices``); one per event."""

    __tablename__ = "notices"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    tenant_id: Mapped[str | None] = mapped_column(String(40), default=None, index=True)
    event: Mapped[str] = mapped_column(String(32))
    count: Mapped[int] = mapped_column(Integer, default=1)
    at: Mapped[datetime] = mapped_column(default=utcnow)

    __table_args__ = (Index("ux_notices_scan_event", "scan_id", "event", unique=True),)


class SettingRow(ServerBase):
    """A server setting (JSON value)."""

    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict[str, Any]] = mapped_column(default=dict)


class AuditEvent(ServerBase):
    """A security-relevant action, allowed or denied, hash-chained to the previous one."""

    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    at: Mapped[datetime] = mapped_column(default=utcnow)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64))
    resource: Mapped[str] = mapped_column(String(128), default="")
    outcome: Mapped[str] = mapped_column(String(16), default="allowed")
    client: Mapped[str] = mapped_column(String(64), default="")
    detail: Mapped[dict[str, Any]] = mapped_column(default=dict)
    tenant_id: Mapped[str | None] = mapped_column(String(40), default=None, index=True)
    prev_hash: Mapped[str] = mapped_column(String(64), default="")
    entry_hash: Mapped[str] = mapped_column(String(64), default="")


class ApiToken(ServerBase):
    """A named personal API token; only its SHA-256 is stored, the plaintext is shown once."""

    __tablename__ = "api_tokens"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(128))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    prefix: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(default=None)
    last_used_at: Mapped[datetime | None] = mapped_column(default=None)
    revoked: Mapped[bool] = mapped_column(default=False)


class SavedView(ServerBase):
    """A user's named set of findings filters."""

    __tablename__ = "saved_views"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(128))
    filters: Mapped[dict[str, Any]] = mapped_column(default=dict)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class UserPreference(ServerBase):
    """Per-user stored preferences (display and notification choices); never a secret."""

    __tablename__ = "user_preferences"

    user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    value: Mapped[dict[str, Any]] = mapped_column(default=dict)


# --- tenancy, sealed provider keys and retention (E32-01) ------------------------------------


class Tenant(ServerBase):
    """An organisation whose projects, scans and findings are kept apart from every other.

    ``vault_key_custody`` says who holds the key of its scans' vaults (``server.vault_access``).
    ``vault_key_ref`` is a secret reference (``env:``, ``file:``, ``keyring:``), never key
    material; ``vault_key_id`` names a key in the key-management service. ``data_key`` is the
    tenant's data key sealed by the server key, used for its provider keys.
    """

    __tablename__ = "tenants"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    slug: Mapped[str] = mapped_column(String(64), unique=True)
    vault_key_custody: Mapped[str] = mapped_column(String(24), default="operator")
    vault_key_ref: Mapped[str | None] = mapped_column(String(256), default=None)
    vault_key_id: Mapped[str | None] = mapped_column(String(128), default=None)
    data_key: Mapped[bytes | None] = mapped_column(LargeBinary, default=None)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class Membership(ServerBase):
    """A user's role inside one tenant."""

    __tablename__ = "memberships"

    tenant_id: Mapped[str] = mapped_column(
        ForeignKey("tenants.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[str] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    role: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class OidcIdentity(ServerBase):
    """A single sign-on identity (issuer and subject) linked to a local account."""

    __tablename__ = "oidc_identities"

    issuer: Mapped[str] = mapped_column(String(256), primary_key=True)
    subject: Mapped[str] = mapped_column(String(256), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class ProviderConfig(ServerBase):
    """A tenant's provider key, sealed with the tenant's data key (AES-256-GCM)."""

    __tablename__ = "provider_configs"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"))
    provider_id: Mapped[str] = mapped_column(String(64))
    sealed_key: Mapped[bytes | None] = mapped_column(LargeBinary, default=None)
    key_fingerprint: Mapped[str | None] = mapped_column(String(16), default=None)
    options: Mapped[dict[str, Any]] = mapped_column(default=dict)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)

    __table_args__ = (UniqueConstraint("tenant_id", "provider_id", name="uq_provider_tenant"),)


class ProviderCheck(ServerBase):
    """One health check or conformance run of a provider: reason codes and counts only."""

    __tablename__ = "provider_checks"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    provider_id: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(16))  # health or conformance
    ok: Mapped[bool] = mapped_column(Boolean, default=False)
    result: Mapped[dict[str, Any]] = mapped_column(default=dict)
    ledger_id: Mapped[str] = mapped_column(String(64))  # the scan id of its ledger entries
    actor: Mapped[str] = mapped_column(String(128), default="")
    at: Mapped[datetime] = mapped_column(default=utcnow)


class PolicyRow(ServerBase):
    """A named privacy or scan policy of a tenant (the configuration overrides it applies)."""

    __tablename__ = "policies"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(128))
    body: Mapped[dict[str, Any]] = mapped_column(default=dict)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class ReportArtefact(ServerBase):
    """A report file written for a scan: where it is and its SHA-256."""

    __tablename__ = "report_artefacts"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    tenant_id: Mapped[str | None] = mapped_column(String(40), default=None, index=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))
    format: Mapped[str] = mapped_column(String(16))
    path: Mapped[str] = mapped_column(Text)
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class JobRow(ServerBase):
    """A background job (a scan, a report, a sync) and its state."""

    __tablename__ = "jobs"

    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    tenant_id: Mapped[str | None] = mapped_column(String(40), default=None, index=True)
    kind: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)
    payload: Mapped[dict[str, Any]] = mapped_column(default=dict)
    scan_id: Mapped[str | None] = mapped_column(String(40), default=None, index=True)
    priority: Mapped[int | None] = mapped_column(Integer, default=0)
    attempts: Mapped[int | None] = mapped_column(Integer, default=0)
    max_attempts: Mapped[int | None] = mapped_column(Integer, default=3)
    lease_owner: Mapped[str | None] = mapped_column(String(64), default=None)
    lease_expires_at: Mapped[datetime | None] = mapped_column(default=None)
    cancel_requested: Mapped[bool | None] = mapped_column(default=False)
    error_code: Mapped[str | None] = mapped_column(String(48), default=None)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(default=None)
    finished_at: Mapped[datetime | None] = mapped_column(default=None)
