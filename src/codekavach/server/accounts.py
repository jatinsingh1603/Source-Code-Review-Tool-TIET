"""Which accounts an administrator may see and change, and the JSON of an account.

Owning epic: E32.

An account can belong to several organisations, but it has one password. So two rules hold
(ADR-0014):

* The role is per organisation: an administrator changes it for the members of the organisation
  they act in.
* The account itself (password, name, e-mail, active flag, tokens, existence) is changed only by
  someone responsible for all of it: a server operator, or an administrator of the only
  organisation the account belongs to. Otherwise an administrator of one organisation could set the
  password of someone who administers another, or the server.

An account outside the acting organisation answers 404, so it is not even disclosed.
"""

from collections.abc import Iterable
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from codekavach.server.auth.dependencies import Principal
from codekavach.server.db.engine import as_utc
from codekavach.server.db.models import Membership, SettingRow, Tenant, User
from codekavach.server.db.tenancy import (
    DEFAULT_TENANT,
    TenantId,
    add_member,
    memberships_of,
)
from codekavach.server.errors import ApiError, not_found
from codekavach.server.rbac import Permission, Role, held, permitted


def user_json(user: User, *, role: str, tenant_id: str) -> dict[str, Any]:
    """The public JSON of a user acting in ``tenant_id`` as ``role`` (never the password hash)."""
    permissions = held(role, server_tenant=tenant_id == DEFAULT_TENANT)
    return {
        "id": user.id,
        "username": user.username,
        "full_name": user.full_name,
        "display_name": user.full_name or user.username,
        "email": user.email,
        "role": role,
        "tenant_id": tenant_id,
        "operator": Permission.settings_write in permissions,
        "active": user.active,
        "must_change_password": bool(user.must_change_password),
        "created_at": as_utc(user.created_at),
        "last_login": as_utc(user.last_login),
        "permissions": sorted(str(item) for item in permissions),
    }


def own_json(session: Session, user: User, principal: Principal) -> dict[str, Any]:
    """The caller's own account: the role they act with, and every organisation they belong to."""
    from codekavach.server.state import SETTINGS_KEY  # noqa: PLC0415 - state imports this package

    names = {tenant.id: tenant for tenant in session.scalars(select(Tenant))}
    settings = session.get(SettingRow, SETTINGS_KEY)
    # The operator names the default organisation in the settings of the server.
    ours = settings.value.get("org_name") if settings is not None else None
    organisations = [
        {
            "id": item.tenant_id,
            "name": (item.tenant_id == DEFAULT_TENANT and ours) or names[item.tenant_id].name,
            "slug": names[item.tenant_id].slug,
            "role": item.role,
        }
        for item in memberships_of(session, user.id)
        if item.tenant_id in names
    ]
    body = user_json(user, role=principal.role, tenant_id=principal.tenant_id)
    # What this session has to do, which is not the stored flag after a single sign-on.
    body["must_change_password"] = principal.password_change_required
    return {**body, "organisations": organisations}


def listed_json(session: Session, principal: Principal) -> list[dict[str, Any]]:
    """The accounts the caller administers: their organisation's, or every one for an operator."""
    joined: dict[str, list[Membership]] = {}
    for row in session.scalars(select(Membership).order_by(Membership.created_at)):
        joined.setdefault(row.user_id, []).append(row)
    rows = []
    for user in session.scalars(select(User).order_by(User.username)):
        rows_of = joined.get(user.id, [])
        if not principal.operator and all(m.tenant_id != principal.tenant_id for m in rows_of):
            continue
        rows.append(_account_json(user, rows_of, principal))
    return rows


def assignable_users(session: Session, principal: Principal) -> list[User]:
    """Who a finding of the acting organisation may be given to, by user name.

    Its members whose account is active and whose role there may triage; nobody else could act on
    the finding, or even open it.
    """
    roles = [role.value for role in Role if permitted(role.value, Permission.finding_triage)]
    return list(
        session.scalars(
            select(User)
            .join(Membership, Membership.user_id == User.id)
            .where(
                Membership.tenant_id == principal.tenant_id,
                Membership.role.in_(roles),
                User.active.is_(True),
            )
            .order_by(User.username)
        )
    )


def account_json(session: Session, user: User, principal: Principal) -> dict[str, Any]:
    """One account as the acting administrator sees it."""
    return _account_json(user, memberships_of(session, user.id), principal)


def _account_json(user: User, rows: Iterable[Membership], principal: Principal) -> dict[str, Any]:
    roles = {row.tenant_id: row.role for row in rows}
    # An operator also sees accounts of other organisations; each is shown with its role there.
    tenant = principal.tenant_id
    if tenant not in roles and roles:
        tenant = next(iter(roles))
    body = user_json(user, role=roles.get(tenant, user.role), tenant_id=tenant)
    if principal.operator:
        body["organisations"] = [{"id": key, "role": role} for key, role in roles.items()]
    return body


def is_operator(session: Session, user_id: str) -> bool:
    """Whether the account administers the server, whichever organisation it now acts in."""
    row = session.get(Membership, (DEFAULT_TENANT, user_id))
    return row is not None and row.role == "admin"


def member_account(session: Session, principal: Principal, user_id: str) -> User:
    """The account, when the caller may see it; 404 otherwise."""
    user = session.get(User, user_id)
    if user is None:
        raise not_found("user")
    if not principal.operator and session.get(Membership, (principal.tenant_id, user_id)) is None:
        raise not_found("user")
    return user


def owned_account(session: Session, principal: Principal, user_id: str) -> User:
    """The account, when the caller may change the account itself; 404 or 403 otherwise."""
    user = member_account(session, principal, user_id)
    if not may_change(session, principal, user.id):
        raise ApiError(
            403,
            "account_shared",
            "this account also belongs to another organisation",
            "you may change its role here or remove it from this organisation; an administrator "
            "of the default organisation changes the account itself",
        )
    return user


def may_change(session: Session, principal: Principal, user_id: str) -> bool:
    """Whether the caller is responsible for the whole account."""
    if principal.operator:
        return True
    return [row.tenant_id for row in memberships_of(session, user_id)] == [principal.tenant_id]


def owned_ids(session: Session, principal: Principal) -> list[str] | None:
    """The accounts the caller may change; ``None`` means every account (an operator)."""
    if principal.operator:
        return None
    return list(
        session.scalars(
            select(Membership.user_id)
            .group_by(Membership.user_id)
            .having(
                func.count() == 1,
                func.min(Membership.tenant_id) == principal.tenant_id,
            )
        )
    )


def set_role(session: Session, principal: Principal, user: User, role: str) -> str:
    """Give ``user`` ``role`` in the acting organisation; returns the role they had there."""
    row = session.get(Membership, (principal.tenant_id, user.id))
    if row is None:
        raise ApiError(
            409,
            "not_a_member",
            "the account does not belong to this organisation, so it has no role here",
            "set its role in its own organisation: PUT /orgs/{id}/members/{user_id}",
        )
    previous = row.role
    add_member(session, TenantId(principal.tenant_id), user.id, role)
    return previous
