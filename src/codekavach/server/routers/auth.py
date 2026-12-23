"""Routes ``/auth/*`` and ``/users``: login, logout, the current user, user administration.

Owning epic: E32.

Login is rate-limited per client address and per user name and answers an unknown user and a
wrong password identically (same code, same work through ``DUMMY_HASH``). Every login, logout and
user change is audited. Changing a user's role, password or active flag revokes their tokens.
``codekavach.server.accounts`` decides which accounts an administrator may see and change.
"""

from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import func, select

from codekavach.server import audit
from codekavach.server.accounts import (
    account_json,
    listed_json,
    may_change,
    member_account,
    own_json,
    owned_account,
    set_role,
    user_json,
)
from codekavach.server.auth.dependencies import (
    Principal,
    PrincipalDep,
    SessionDep,
    StateDep,
    client_of,
    no_organisation,
    require,
)
from codekavach.server.auth.passwords import (
    DUMMY_HASH,
    hash_password,
    needs_rehash,
    verify_password,
)
from codekavach.server.auth.sessions import clear_session_cookies, is_secure, set_session_cookies
from codekavach.server.auth.tokens import issue_token, revoke_token, revoke_user_tokens
from codekavach.server.db.models import User, utcnow
from codekavach.server.db.tenancy import TenantId, TenantMismatchError, add_member, scope_for
from codekavach.server.errors import ApiError
from codekavach.server.rbac import Permission
from codekavach.server.schemas import LoginBody, UserCreate, UserUpdate
from codekavach.server.state import new_id

router = APIRouter(tags=["auth"])


@router.post("/auth/login")
def login(
    body: LoginBody, request: Request, response: Response, state: StateDep, session: SessionDep
) -> dict[str, Any]:
    """Exchange a user name and password for a bearer token (and browser session cookies)."""
    client = client_of(request)
    keys = (f"ip:{client}", f"user:{body.username.lower()}")
    for key in keys:
        wait = state.login_limiter.hit(key)
        if wait is not None:
            audit.record(state.db, actor=body.username[:64], action="auth.login",
                         outcome="rate_limited", client=client)  # fmt: skip
            raise ApiError(429, "rate_limited", "too many login attempts; try again shortly",
                           hint=f"retry after {int(wait)} s",
                           headers={"Retry-After": str(int(wait))})  # fmt: skip
    user = session.scalars(select(User).where(User.username == body.username)).first()
    valid = verify_password(body.password, user.password_hash if user else DUMMY_HASH)
    if user is None or not valid or not user.active:
        audit.record(state.db, actor=body.username[:64], action="auth.login", outcome="failed",
                     client=client)  # fmt: skip
        raise ApiError(401, "invalid_credentials", "invalid user name or password")
    try:
        scope = scope_for(session, user.id)
    except TenantMismatchError:
        raise no_organisation() from None
    audit.acting_in(scope.tenant_id)
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)
    user.last_login = utcnow()
    token = issue_token(session, user, state.config.token_ttl_seconds)
    # Only failures count: a successful login gives back its attempt on the address too, so
    # users sharing one address (behind a proxy) do not use up each other's budget.
    state.login_limiter.undo(keys[0])
    state.login_limiter.reset(keys[1])
    audit.record(state.db, actor=user.username, action="auth.login", client=client)
    set_session_cookies(response, token, ttl_seconds=state.config.token_ttl_seconds,
                        secure=is_secure(request))  # fmt: skip
    return {
        "token": token,
        "token_type": "bearer",
        "expires_in": state.config.token_ttl_seconds,
        "user": user_json(user, role=scope.role, tenant_id=scope.tenant_id),
    }


@router.get("/auth/me")
def me(principal: PrincipalDep, session: SessionDep) -> dict[str, Any]:
    """The current user."""
    user = session.get(User, principal.user_id)
    if user is None:
        raise ApiError(401, "invalid_token", "the user no longer exists")
    return own_json(session, user, principal)


@router.post("/auth/logout")
def logout(
    request: Request,
    response: Response,
    principal: PrincipalDep,
    state: StateDep,
    session: SessionDep,
) -> dict[str, Any]:
    """Revoke the current token and clear the session cookies."""
    revoke_token(session, principal.token)
    clear_session_cookies(response)
    audit.record(state.db, actor=principal.username, action="auth.logout",
                 client=client_of(request))  # fmt: skip
    return {"ok": True}


AdminDep = Depends(require(Permission.users_admin))


@router.get("/users")
def list_users(session: SessionDep, principal: Principal = AdminDep) -> list[dict[str, Any]]:
    """The members of the caller's organisation; every account for a server operator."""
    return listed_json(session, principal)


@router.post("/users", status_code=201)
def create_user(
    body: UserCreate,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = AdminDep,
) -> dict[str, Any]:
    """Create a user in the caller's organisation."""
    # Case-insensitive: "Admin" beside "admin" would be a look-alike in the audit trail.
    exists = session.scalars(
        select(User).where(func.lower(User.username) == body.username.lower())
    ).first()
    if exists is not None:
        raise ApiError(409, "user_exists", f"the user {body.username} already exists")
    user = User(
        id=new_id("usr"),
        username=body.username,
        full_name=body.full_name or body.display_name or "",
        email=body.email,
        role="viewer",  # add_member raises it for the default organisation
        password_hash=hash_password(body.password),
    )
    session.add(user)
    session.flush()
    add_member(session, TenantId(principal.tenant_id), user.id, body.role)
    session.flush()
    audit.record(state.db, actor=principal.username, action="user.create", resource=user.id,
                 client=client_of(request), detail={"role": body.role})  # fmt: skip
    return account_json(session, user, principal)


@router.patch("/users/{user_id}")
def update_user(
    user_id: str,
    body: UserUpdate,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = AdminDep,
) -> dict[str, Any]:
    """Change a user's role in this organisation, or their password, name, e-mail or active flag."""
    changes = body.model_dump(exclude_none=True)
    if "display_name" in changes:
        changes["full_name"] = changes.pop("display_name")
    # Everything but the role belongs to the account, not to this organisation (ADR-0014).
    of_account = set(changes) - {"role"}
    user = (owned_account if of_account else member_account)(session, principal, user_id)
    if user.id == principal.user_id and (
        changes.get("role", "admin") != "admin" or changes.get("active") is False
    ):
        raise ApiError(409, "self_lockout", "you cannot demote or disable your own account")
    fields = sorted(changes)
    revoke = "password" in changes or changes.get("active") is False
    if "role" in changes:
        set_role(session, principal, user, changes.pop("role"))
        # A role is read on every request; signing a shared account out elsewhere is not ours.
        revoke = revoke or may_change(session, principal, user.id)
    if "password" in changes:
        user.password_hash = hash_password(changes.pop("password"))
    for key in ("full_name", "email", "active"):
        if key in changes:
            setattr(user, key, changes[key])
    if revoke:
        revoke_user_tokens(session, user.id)
    audit.record(state.db, actor=principal.username, action="user.update", resource=user.id,
                 client=client_of(request), detail={"fields": fields})  # fmt: skip
    session.flush()
    return account_json(session, user, principal)


@router.delete("/users/{user_id}")
def delete_user(
    user_id: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = AdminDep,
) -> dict[str, Any]:
    """Delete a user (not yourself)."""
    user = owned_account(session, principal, user_id)
    if user.id == principal.user_id:
        raise ApiError(409, "self_lockout", "you cannot delete your own account")
    revoke_user_tokens(session, user.id)
    session.delete(user)
    audit.record(state.db, actor=principal.username, action="user.delete", resource=user_id,
                 client=client_of(request))  # fmt: skip
    return {"ok": True}
