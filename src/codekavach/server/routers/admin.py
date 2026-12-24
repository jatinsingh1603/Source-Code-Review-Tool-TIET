"""Routes for administration: role change and revocation, API tokens, vault and retention status.

Owning epic: E32.

Every route needs ``users:admin`` and every change is audited. An administrator reads and changes
the organisation they act in; creating organisations and the retention sweep act on the whole
server and need ``settings:write``, which only the default organisation's administrators hold
(ADR-0014). ``/vault`` reports the metadata of each scan's mapping vault through
``codekavach.privacy.vault.info.vault_info`` with the key probe off: the header, row counts and
file times, never a mapping (I3). ``/retention`` reports what the server stores and the configured
vault retention; ``/retention/sweep`` deletes audit events and report records older than it.
``/orgs`` manages tenants and their members, and
``/providers/{id}/key`` stores a provider key sealed with the tenant's data key (never
returned).
"""

import importlib
import re
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from codekavach.core.log import get_logger
from codekavach.server import audit
from codekavach.server.accounts import (
    account_json,
    is_operator,
    may_change,
    member_account,
    owned_account,
    owned_ids,
    set_role,
)
from codekavach.server.auth.dependencies import (
    Principal,
    SessionDep,
    StateDep,
    client_of,
    require,
)
from codekavach.server.auth.tokens import revoke_user_tokens
from codekavach.server.db.engine import as_utc
from codekavach.server.db.models import (
    ApiToken,
    Membership,
    Project,
    ProviderConfig,
    ScanRow,
    Tenant,
    User,
)
from codekavach.server.db.secrets import describe, store_provider_key
from codekavach.server.db.tenancy import (
    TenantId,
    add_member,
    bootstrap_tenant,
    drop_member,
    ensure_default_tenant,
    visible,
    where_visible,
)
from codekavach.server.errors import ApiError, not_found
from codekavach.server.key_refs import OPERATOR_REF, KeyRefNotAllowedError
from codekavach.server.provider_keys import key_targets, load_server_settings
from codekavach.server.providers import NAMES as PROVIDER_NAMES
from codekavach.server.rbac import Permission
from codekavach.server.results import ScanPaths, load_scan_settings
from codekavach.server.routers.platform import server_settings
from codekavach.server.schemas import (
    MemberBody,
    ProviderKeyBody,
    RoleBody,
    TenantCreate,
    VaultDestroyBody,
    VaultKeyBody,
)
from codekavach.server.vault_access import (
    CustodyError,
    check_custody,
    key_origin,
    locked,
    new_passphrase,
    passphrase_required,
    passphrase_wrong,
    unlocked,
)

_log = get_logger("codekavach.server.admin")

router = APIRouter(tags=["admin"])
AdminDep = Depends(require(Permission.users_admin))
OperatorDep = Depends(require(Permission.settings_write))


def token_json(row: ApiToken, username: str | None = None) -> dict[str, Any]:
    """The public JSON of a personal token (never its hash or value)."""
    return {
        "id": row.id,
        "name": row.name,
        "prefix": row.prefix,
        "user_id": row.user_id,
        "username": username,
        "created_at": as_utc(row.created_at),
        "expires_at": as_utc(row.expires_at),
        "last_used_at": as_utc(row.last_used_at),
        "revoked": row.revoked,
    }


@router.put("/users/{user_id}/role")
def change_role(
    user_id: str,
    body: RoleBody,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = AdminDep,
) -> dict[str, Any]:
    """Give a member another role; a changed role revokes the sessions of an account of ours."""
    user = member_account(session, principal, user_id)
    if user.id == principal.user_id and body.role != "admin":
        raise ApiError(409, "self_lockout", "you cannot demote your own account")
    previous = set_role(session, principal, user, body.role)
    changed = previous != body.role and may_change(session, principal, user.id)
    revoked = revoke_user_tokens(session, user.id) if changed else 0
    audit.record(state.db, actor=principal.username, action="user.role", resource=user.id,
                 client=client_of(request), detail={"from": previous, "to": body.role})  # fmt: skip
    session.flush()
    return {**account_json(session, user, principal), "tokens_revoked": revoked}


@router.post("/users/{user_id}/revoke")
def revoke_user(
    user_id: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    disable: bool = True,
    principal: Principal = AdminDep,
) -> dict[str, Any]:
    """Revoke a user's access: every session and token, and (by default) the account itself."""
    user = owned_account(session, principal, user_id)
    if user.id == principal.user_id:
        raise ApiError(409, "self_lockout", "you cannot revoke your own access")
    revoked = revoke_user_tokens(session, user.id)
    if disable:
        user.active = False
    audit.record(state.db, actor=principal.username, action="user.revoke", resource=user.id,
                 client=client_of(request),
                 detail={"tokens": revoked, "disabled": disable})  # fmt: skip
    return {**account_json(session, user, principal), "tokens_revoked": revoked}


@router.get("/tokens")
def list_tokens(
    session: SessionDep, include_revoked: bool = False, principal: Principal = AdminDep
) -> list[dict[str, Any]]:
    """The personal API tokens of the accounts the caller may change (metadata only)."""
    names = {user.id: user.username for user in session.scalars(select(User))}
    query = select(ApiToken).order_by(ApiToken.created_at.desc())
    accounts = owned_ids(session, principal)
    if accounts is not None:
        query = query.where(ApiToken.user_id.in_(accounts))
    if not include_revoked:
        query = query.where(ApiToken.revoked.is_(False))
    return [token_json(row, names.get(row.user_id)) for row in session.scalars(query)]


@router.delete("/tokens/{token_id}")
def revoke_any_token(
    token_id: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = AdminDep,
) -> dict[str, Any]:
    """Revoke a personal token of an account the caller may change."""
    row = session.get(ApiToken, token_id)
    if row is None or not may_change(session, principal, row.user_id):
        raise not_found("token")
    row.revoked = True
    audit.record(state.db, actor=principal.username, action="token.revoke", resource=token_id,
                 client=client_of(request), detail={"user_id": row.user_id})  # fmt: skip
    return {"ok": True}


@router.get("/vault")
def vault_status(
    state: StateDep, session: SessionDep, principal: Principal = AdminDep
) -> dict[str, Any]:
    """Metadata of each scan's mapping vault: no key is probed and no mapping is read (I3)."""
    # Loaded by name, as the CLI loads the vault back end: the server imports nothing of the
    # vault package statically (the MappingRecord contract), and ``vault_info`` reads only the
    # header, row counts and file times, never a record (I3).
    info_module = importlib.import_module("codekavach.privacy.vault.info")
    vault_error = importlib.import_module("codekavach.privacy.vault.errors").VaultError
    vault_info = info_module.vault_info

    settings = server_settings(state)
    vaults: list[dict[str, Any]] = []
    query = where_visible(session, select(ScanRow).order_by(ScanRow.created_at.desc()), ScanRow)
    for scan in session.scalars(query):
        if not scan.workspace:
            continue
        state_dir = ScanPaths(Path(scan.workspace)).state_dir
        if not state_dir.is_dir():
            continue
        try:
            info = vault_info(state_dir, settings=settings, probe=False)
        except vault_error:
            continue
        except Exception as error:  # noqa: BLE001 - one unreadable vault is a row, not a 500
            vaults.append({"scan_id": scan.id, "error": type(error).__name__})
            continue
        try:
            size = info.path.stat().st_size
        except OSError:
            size = None
        vaults.append(
            {
                "scan_id": scan.id,
                "project_id": scan.project_id,
                "format_version": info.format_version,
                "key_source": info.key_source,
                "records": info.record_count,
                "created_at": info.created_at,
                "last_write_at": info.last_write_at,
                "rotated_at": info.rotated_at,
                "rotations": info.rotation_count,
                "size_bytes": size,
            }
        )
    tenant = session.get(Tenant, principal.tenant_id)
    return {
        "vaults": vaults,
        "count": len(vaults),
        "records": sum(int(item.get("records") or 0) for item in vaults),
        "retention_days": settings.privacy.vault.retention_days,
        "key_source": key_origin(tenant, state.passphrase_origin),
        "note": "metadata only: the server never returns or logs a vault mapping",
    }


def _tree_size(path: Path) -> int:
    total = 0
    for item in path.rglob("*"):
        try:
            if item.is_file() and not item.is_symlink():
                total += item.stat().st_size
        except OSError:
            continue
    return total


@router.get("/retention")
def retention(
    state: StateDep, session: SessionDep, principal: Principal = AdminDep
) -> dict[str, Any]:
    """What the server keeps on disk for the caller's organisation, and for how long."""
    settings = server_settings(state)
    own = list(session.scalars(where_visible(session, select(ScanRow), ScanRow)))
    projects = session.scalars(where_visible(session, select(Project), Project))
    created = [scan.created_at for scan in own]
    config = state.config
    # The database file is shared by every organisation, so its size is the operator's to know.
    database = config.db_path if principal.operator and config.db_path.is_file() else None
    return {
        "scans": len(own),
        "oldest_scan_at": as_utc(min(created, default=None)),
        "newest_scan_at": as_utc(max(created, default=None)),
        "scans_bytes": sum(_tree_size(Path(scan.workspace)) for scan in own if scan.workspace),
        "uploads_bytes": sum(_tree_size(config.uploads_dir / row.id) for row in projects),
        "database_bytes": database.stat().st_size if database is not None else None,
        "vault_retention_days": settings.privacy.vault.retention_days,
        "ledger_payloads": "kept with each scan until the scan is deleted",
        "audit_retention_days": state.config.audit_retention_days,
        "cached_answer_retention_days": settings.llm.cache_ttl_days,
        "automatic_purge": (
            "audit events, report records and cached model answers, at every server start"
        ),
        "how_to_purge": "DELETE /api/v1/scans/{id} removes a scan's workspace, vault and ledger",
    }


def _vault_scan(session: Session, scan_id: str) -> tuple[ScanRow, ScanPaths]:
    scan = session.get(ScanRow, scan_id)
    if scan is None or not visible(session, scan) or not scan.workspace:
        raise not_found("scan")
    return scan, ScanPaths(Path(scan.workspace))


def _vault_admin(settings: Any = None) -> Any:
    """The vault's administrative interface, by name: it may not be imported here (I3)."""
    return importlib.import_module("codekavach.privacy.vault_admin").VaultAdmin(settings)


# What a vault that could not be changed answers, by the name of the error; the text of an error
# is not repeated.
_VAULT_REFUSALS: dict[str, tuple[str, str, str | None]] = {
    "DestroyRefusedError": (
        "vault_destroy_refused",
        "the confirmation token does not match",
        "GET /vault/{scan_id}/confirmation",
    ),
    "VaultBusyError": ("vault_in_use", "the vault is in use; try again when that is done", None),
    "ChangePendingError": (
        "vault_change_pending",
        "a change of the vault was started and is not finished; the next request that opens the "
        "vault finishes it",
        None,
    ),
    "SamePassphraseError": (
        "vault_passphrase_unchanged",
        "the new passphrase is the one in use; nothing was changed",
        None,
    ),
    "LedgerLockedError": (
        "ledger_locked",
        "the scan's egress ledger does not open with the key of its vault, so its key cannot be "
        "changed with it; nothing was changed",
        None,
    ),
    "VaultKeyError": (
        "vault_key_mismatch",
        "the vault does not open with the key the scan names; nothing was changed",
        None,
    ),
    "KeySourceUnavailable": (
        "vault_key_unavailable",
        "the key of this vault is not at hand; nothing was changed",
        None,
    ),
}


def _vault_refusal(error: Exception) -> ApiError:
    names = (cls.__name__ for cls in type(error).__mro__)
    known = next((_VAULT_REFUSALS[name] for name in names if name in _VAULT_REFUSALS), None)
    code, message, hint = known or ("vault_unreadable", "the vault cannot be read", None)
    return ApiError(409, code, message, hint=hint)


def _refuse_while_scanning(scan: ScanRow) -> None:
    if scan.status in {"queued", "running"}:
        raise ApiError(409, "scan_running", "the scan is still running; cancel it or wait")


@router.get("/vault/{scan_id}/confirmation", dependencies=[AdminDep])
def vault_confirmation(scan_id: str, session: SessionDep) -> dict[str, Any]:
    """The token that destroying this scan's vault needs (it names the vault, never a mapping)."""
    lifecycle = importlib.import_module("codekavach.privacy.vault.lifecycle")
    vault_error = importlib.import_module("codekavach.privacy.vault.errors").VaultError
    state_dir = _vault_scan(session, scan_id)[1].state_dir
    try:
        token = lifecycle.confirmation_token(state_dir)
    except vault_error as error:
        refusal = _vault_refusal(error)
        raise (not_found("vault") if refusal.code == "vault_unreadable" else refusal) from None
    return {"scan_id": scan_id, "confirm": token}


@router.post("/vault/{scan_id}/rotate")
def vault_rotate(
    scan_id: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = AdminDep,
) -> dict[str, Any]:
    """Encrypt a scan's mapping vault under new keys, and its egress ledger with it.

    The key source stays the one the scan was sealed with. Where the organisation holds the
    passphrase, the request brings it, and may bring another one to change to.
    """
    vault_error = importlib.import_module("codekavach.privacy.vault.errors").VaultError
    scan, paths = _vault_scan(session, scan_id)
    _refuse_while_scanning(scan)
    stored = load_scan_settings(paths, state.config.home_dir, state.passphrase_env)
    changed = new_passphrase()
    if changed is not None and not locked(stored):
        raise ApiError(400, "new_passphrase_unused", "the passphrase of this vault is not held by "
                       "the organisation, so a request cannot change it")  # fmt: skip
    try:
        if not _vault_admin(stored).info(paths.state_dir).exists:
            raise not_found("vault")
        settings = unlocked(stored, paths.state_dir)
        if settings is None:
            raise passphrase_wrong()
        if locked(settings):
            raise passphrase_required("change the keys of its vault")
        result = _vault_admin(settings).rotate(
            paths.state_dir, new_passphrase=None if changed is None else lambda: changed
        )
    except vault_error as error:
        audit.record(state.db, actor=principal.username, action="vault.rotate",
                     resource=scan_id, outcome="denied", client=client_of(request),
                     detail={"reason": type(error).__name__})  # fmt: skip
        raise _vault_refusal(error) from None
    audit.record(state.db, actor=principal.username, action="vault.rotate", resource=scan_id,
                 client=client_of(request),
                 detail={"records": result.entries, "key_source": result.key_backend,
                         "passphrase_changed": changed is not None})  # fmt: skip
    return {
        "scan_id": scan_id,
        "records": result.entries,
        "key_source": result.key_backend,
        "ledger_key_moved": result.ledger_moved,
        "passphrase_changed": changed is not None,
        "rotated_at": result.rotated_at,
        "previous_rotated_at": result.previous_rotated_at,
    }


@router.post("/vault/{scan_id}/destroy")
def vault_destroy(
    scan_id: str,
    body: VaultDestroyBody,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = AdminDep,
) -> dict[str, Any]:
    """Crypto-shred and delete a scan's mapping vault; the pseudonyms can no longer be restored."""
    lifecycle = importlib.import_module("codekavach.privacy.vault.lifecycle")
    vault_error = importlib.import_module("codekavach.privacy.vault.errors").VaultError
    scan, paths = _vault_scan(session, scan_id)
    _refuse_while_scanning(scan)
    try:
        result = lifecycle.destroy(paths.state_dir, confirm=body.confirm)
    except vault_error as error:
        audit.record(state.db, actor=principal.username, action="vault.destroy",
                     resource=scan_id, outcome="denied", client=client_of(request),
                     detail={"reason": type(error).__name__})  # fmt: skip
        raise _vault_refusal(error) from None
    audit.record(state.db, actor=principal.username, action="vault.destroy", resource=scan_id,
                 client=client_of(request),
                 detail={"records": result.records_removed,
                         "files": result.files_removed})  # fmt: skip
    return {
        "scan_id": scan_id,
        "records_removed": result.records_removed,
        "files_removed": result.files_removed,
        "caveats": list(result.caveats),
    }


def tenant_json(
    tenant: Tenant, role: str | None = None, *, operator: bool = False
) -> dict[str, Any]:
    """The public JSON of a tenant; key material never exists here.

    Where the operator keeps the key (``vault_key_ref``) is for a server operator only, as it is
    for a provider's key: to anybody else it says that one is set.
    """
    reference = tenant.vault_key_ref
    return {
        "id": tenant.id,
        "name": tenant.name,
        "slug": tenant.slug,
        "vault_key_custody": tenant.vault_key_custody,
        "vault_key_ref": reference if operator or reference is None else OPERATOR_REF,
        "vault_key_id": tenant.vault_key_id,
        "created_at": as_utc(tenant.created_at),
        "role": role,
    }


@router.get("/orgs")
def organisations(session: SessionDep, principal: Principal = AdminDep) -> list[dict[str, Any]]:
    """The tenants the caller belongs to."""
    roles = {
        row.tenant_id: row.role
        for row in session.scalars(
            select(Membership).where(Membership.user_id == principal.user_id)
        )
    }
    tenants = session.scalars(
        select(Tenant).where(Tenant.id.in_(list(roles))).order_by(Tenant.name)
    )
    return [
        tenant_json(tenant, roles.get(tenant.id), operator=principal.operator) for tenant in tenants
    ]


@router.post("/orgs", status_code=201)
def create_organisation(
    body: TenantCreate,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = OperatorDep,
) -> dict[str, Any]:
    """Create a tenant (a server operator only); the caller becomes its admin."""
    if session.scalars(select(Tenant).where(Tenant.slug == body.slug)).first() is not None:
        raise ApiError(409, "tenant_exists", f"a tenant with the slug {body.slug} exists")
    _check_custody(state, body)
    try:
        tenant = bootstrap_tenant(
            session,
            name=body.name,
            slug=body.slug,
            custody=body.vault_key_custody,
            vault_key_ref=body.vault_key_ref,
            vault_key_id=body.vault_key_id,
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_tenant", str(exc)) from exc
    add_member(session, TenantId(tenant.id), principal.user_id, "admin")
    audit.record(state.db, actor=principal.username, action="tenant.create", resource=tenant.id,
                 client=client_of(request), tenant_id=tenant.id)  # fmt: skip
    return tenant_json(tenant, "admin", operator=True)


def _check_custody(state: StateDep, body: VaultKeyBody) -> None:
    try:
        check_custody(
            server_settings(state),
            state.config,
            custody=body.vault_key_custody,
            vault_key_ref=body.vault_key_ref,
            vault_key_id=body.vault_key_id,
        )
    except KeyRefNotAllowedError as exc:
        raise ApiError(400, "key_ref_not_allowed", str(exc)) from None
    except CustodyError as exc:
        raise ApiError(400, "custody_unavailable", str(exc)) from None
    except ValueError as exc:
        raise ApiError(400, "invalid_tenant", str(exc)) from None


@router.put("/orgs/{tenant_id}/vault-key")
def set_vault_key(
    tenant_id: str,
    body: VaultKeyBody,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = OperatorDep,
) -> dict[str, Any]:
    """Choose who holds the vault key of a tenant's future scans (a server operator only).

    A finished scan keeps the key it was sealed with.
    """
    tenant = session.get(Tenant, tenant_id)
    if tenant is None:
        raise not_found("tenant")
    _check_custody(state, body)
    before = tenant.vault_key_custody
    tenant.vault_key_custody = body.vault_key_custody
    tenant.vault_key_ref = body.vault_key_ref
    tenant.vault_key_id = body.vault_key_id
    audit.record(state.db, actor=principal.username, action="tenant.vault_key", resource=tenant.id,
                 client=client_of(request), tenant_id=tenant.id,
                 detail={"from": before, "to": body.vault_key_custody})  # fmt: skip
    return tenant_json(tenant, operator=True)


def _admin_tenant(session: Session, tenant_id: str, principal: Principal) -> Tenant:
    tenant = session.get(Tenant, tenant_id)
    membership = session.get(Membership, (tenant_id, principal.user_id))
    is_admin = membership is not None and membership.role == "admin"
    if tenant is None or not is_admin:
        raise not_found("tenant")  # 404, never 403: another tenant's existence is not disclosed
    return tenant


@router.get("/orgs/{tenant_id}/members")
def members(
    tenant_id: str, session: SessionDep, principal: Principal = AdminDep
) -> list[dict[str, Any]]:
    """The members of a tenant the caller administers, by user name, with their role in it."""
    tenant = _admin_tenant(session, tenant_id, principal)
    rows = session.execute(
        select(User, Membership.role)
        .join(Membership, Membership.user_id == User.id)
        .where(Membership.tenant_id == tenant.id)
        .order_by(User.username)
    )
    return [
        {
            "id": user.id,
            "username": user.username,
            "display_name": user.full_name or user.username,
            "active": user.active,
            "role": role,
        }
        for user, role in rows
    ]


@router.put("/orgs/{tenant_id}/members/{user_id}")
def set_member(
    tenant_id: str,
    user_id: str,
    body: MemberBody,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = AdminDep,
) -> dict[str, Any]:
    """Give a user a role in a tenant the caller administers.

    Any administrator of the tenant changes the role of its members. Only one who also runs the
    server brings in an account that is not a member yet: to anyone else such an account answers
    404, so its existence is not disclosed. They create an account of their own instead.
    """
    tenant = _admin_tenant(session, tenant_id, principal)
    member = session.get(Membership, (tenant.id, user_id))
    if session.get(User, user_id) is None or (
        member is None and not is_operator(session, principal.user_id)
    ):
        raise not_found("user")
    if user_id == principal.user_id and body.role != "admin":
        raise ApiError(409, "self_lockout", "you cannot demote your own account")
    add_member(session, TenantId(tenant.id), user_id, body.role)
    audit.record(state.db, actor=principal.username, action="tenant.member", resource=user_id,
                 client=client_of(request), detail={"role": body.role},
                 tenant_id=tenant.id)  # fmt: skip
    return {"tenant_id": tenant.id, "user_id": user_id, "role": body.role}


@router.delete("/orgs/{tenant_id}/members/{user_id}")
def remove_member(
    tenant_id: str,
    user_id: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = AdminDep,
) -> dict[str, Any]:
    """Remove a user from a tenant the caller administers (never the caller themselves)."""
    tenant = _admin_tenant(session, tenant_id, principal)
    if user_id == principal.user_id:
        raise ApiError(409, "self_lockout", "you cannot remove yourself from a tenant")
    membership = session.get(Membership, (tenant.id, user_id))
    if membership is None:
        raise not_found("membership")
    drop_member(session, membership)
    audit.record(state.db, actor=principal.username, action="tenant.member_remove",
                 resource=user_id, client=client_of(request), tenant_id=tenant.id)  # fmt: skip
    return {"ok": True}


@router.get("/providers/keys")
def provider_keys(session: SessionDep, principal: Principal = AdminDep) -> list[dict[str, Any]]:
    """The provider keys stored for the caller's tenant: whether one is stored, never the key."""
    rows = session.scalars(
        select(ProviderConfig)
        .where(ProviderConfig.tenant_id == principal.tenant_id)
        .order_by(ProviderConfig.provider_id)
    )
    return [describe(row) for row in rows]


def _key_settings(state: StateDep) -> Any:
    return load_server_settings(state, state.provider_overrides())


@router.get("/providers/keys/targets", dependencies=[AdminDep])
def provider_key_targets(state: StateDep) -> list[dict[str, Any]]:
    """The providers a key can be saved for, and the model each asks for by default."""
    return [
        {
            "id": name,
            "name": PROVIDER_NAMES.get(name, name),
            "host": provider.host,
            "default_model": provider.model,
        }
        for name, provider in key_targets(_key_settings(state)).items()
    ]


@router.put("/providers/{provider_id}/key")
def put_provider_key(
    provider_id: str,
    body: ProviderKeyBody,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = AdminDep,
) -> dict[str, Any]:
    """Seal a provider key for the caller's tenant (AES-256-GCM under the tenant's data key)."""
    target = key_targets(_key_settings(state)).get(provider_id)
    if target is None:
        raise ApiError(400, "invalid_provider", "this server knows no provider with that id that "
                       "takes an API key", hint="GET /providers/keys/targets")  # fmt: skip
    if not re.fullmatch(r"[!-~]+", body.api_key):
        # Such a key cannot be sent: every request would fail as if the network were down.
        raise ApiError(400, "invalid_api_key", "an API key holds printable ASCII characters only, "
                       "without spaces or line breaks: copy it again")  # fmt: skip
    if not (body.model or target.model):
        raise ApiError(400, "model_required", "this provider has no default model: name the model "
                       "its scans should ask for")  # fmt: skip
    tenant = session.get(Tenant, principal.tenant_id) or ensure_default_tenant(session)
    row = store_provider_key(session, tenant=tenant, provider_id=provider_id,
                             api_key=body.api_key, server_key=state.server_key(),
                             model=body.model)  # fmt: skip
    audit.record(state.db, actor=principal.username, action="provider.key_store",
                 resource=provider_id, client=client_of(request),
                 tenant_id=tenant.id)  # fmt: skip
    return describe(row)


@router.delete("/providers/{provider_id}/key")
def delete_provider_key(
    provider_id: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = AdminDep,
) -> dict[str, Any]:
    """Delete the sealed key of a provider in the caller's tenant."""
    row = session.scalars(
        select(ProviderConfig).where(
            ProviderConfig.tenant_id == principal.tenant_id,
            ProviderConfig.provider_id == provider_id,
        )
    ).first()
    if row is None:
        raise not_found("provider key")
    session.delete(row)
    audit.record(state.db, actor=principal.username, action="provider.key_delete",
                 resource=provider_id, client=client_of(request),
                 tenant_id=principal.tenant_id)  # fmt: skip
    return {"ok": True}


@router.post("/retention/sweep")
def sweep_retention(
    request: Request, state: StateDep, principal: Principal = OperatorDep
) -> dict[str, Any]:
    """Delete audit events and report records older than the configured retention now.

    The audit log is one chain for the whole server, so this needs a server operator.
    """
    removed = state.sweep_retention()
    audit.record(state.db, actor=principal.username, action="retention.sweep",
                 client=client_of(request), detail=removed)  # fmt: skip
    return {"retention_days": state.config.audit_retention_days, "removed": removed}
