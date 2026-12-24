"""Routes ``/auth/*`` and ``/users``: login, logout, the current user, user administration.

Owning epic: E32.

Login takes the user name or the e-mail address of the account. Wrong guesses are limited per
address, per account and for both together (``auth.throttle``), and it answers an unknown account
and a wrong password identically (same code, same work through ``DUMMY_HASH``). Every login, logout
and user change is audited. Changing a user's role, password or active flag revokes their tokens.
``codekavach.server.accounts`` decides which accounts an administrator may see and change.

A password somebody else chose (the first administrator's, one an administrator set or reset) is
temporary: the login answer says ``must_change_password``, and until the user has chosen their own
with ``POST /me/password`` every other route answers ``403 password_change_required``.
"""

import math
from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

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
    password_problem,
    verify_password,
)
from codekavach.server.auth.sessions import (
    clear_session_cookies,
    is_secure,
    renew_csrf_cookie,
    session_token,
    set_session_cookies,
)
from codekavach.server.auth.tokens import issue_token, revoke_token, revoke_user_tokens
from codekavach.server.db.models import User, utcnow
from codekavach.server.db.tenancy import TenantId, TenantMismatchError, add_member, scope_for
from codekavach.server.errors import ApiError
from codekavach.server.rbac import Permission
from codekavach.server.schemas import LoginBody, UserCreate, UserUpdate
from codekavach.server.state import new_id

router = APIRouter(tags=["auth"])


def account_for(session: Session, typed: str) -> User | None:
    """The account a person means by ``typed``: its user name or e-mail address, in any case.

    A user name wins over an e-mail address, and the exact spelling over another case. An address
    that several accounts carry names none of them: addresses are not verified, so one person's
    entry must not decide whose sign-in it is.
    """
    named = select(User).where(func.lower(User.username) == typed.lower())
    found = session.scalars(named).all()
    exact = [user for user in found if user.username == typed]
    if not found and "@" in typed:
        found = session.scalars(
            # SQLite lowers ASCII letters only, so an address with others also matches as written.
            select(User)
            .where(or_(func.lower(User.email) == typed.lower(), User.email == typed))
            .limit(2)
        ).all()
    matches = exact or found
    return matches[0] if len(matches) == 1 else None


def too_many_attempts(wait: float) -> ApiError:
    """The refusal of a password that may not be checked before ``wait`` seconds have passed."""
    seconds = math.ceil(wait)
    return ApiError(429, "rate_limited", "too many login attempts; try again shortly",
                    hint=f"retry after {seconds} s",
                    headers={"Retry-After": str(seconds)})  # fmt: skip


@router.post("/auth/login")
def login(
    body: LoginBody, request: Request, response: Response, state: StateDep, session: SessionDep
) -> dict[str, Any]:
    """Exchange a user name or e-mail address and a password for a token (and session cookies).

    A browser asks for ``session: "cookie"``: the answer then leaves the token out, and only the
    ``httponly`` cookie carries it.
    """
    client = client_of(request)
    user = account_for(session, body.username)
    # Counted under the account, so that its user name and its e-mail address share one budget.
    account = user.id if user is not None else f"name:{body.username.lower()}"
    wait = state.login_throttle.attempt(client, account)
    if wait is not None:
        audit.record(state.db, actor=body.username[:64], action="auth.login",
                     outcome="rate_limited", client=client)  # fmt: skip
        raise too_many_attempts(wait)
    valid = verify_password(body.password, user.password_hash if user else DUMMY_HASH)
    if user is not None and not valid and needs_rehash(user.password_hash):
        # An older, cheaper hash must not answer faster than an unknown name does.
        verify_password(body.password, DUMMY_HASH)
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
    in_browser = body.session == "cookie"
    if in_browser and (former := session_token(request)) is not None:
        revoke_token(session, former)  # signing in again leaves no older session of this browser
    token = issue_token(session, user, state.config.token_ttl_seconds)
    state.login_throttle.succeeded(client, account)
    must_change = state.config.force_password_change and bool(user.must_change_password)
    if not must_change:  # otherwise the password in the file is needed until another one is set
        state.discard_initial_password(user)
    audit.record(state.db, actor=user.username, action="auth.login", client=client)
    set_session_cookies(
        response,
        token,
        secure=is_secure(request),
        ttl_seconds=state.config.token_ttl_seconds if body.remember else None,
    )
    return {
        **({} if in_browser else {"token": token}),
        "token_type": "cookie" if in_browser else "bearer",
        "expires_in": state.config.token_ttl_seconds,
        "must_change_password": must_change,
        "user": {
            **user_json(user, role=scope.role, tenant_id=scope.tenant_id),
            "must_change_password": must_change,
        },
    }


@router.get("/auth/me")
def me(
    request: Request, response: Response, principal: PrincipalDep, session: SessionDep
) -> dict[str, Any]:
    """The current user."""
    renew_csrf_cookie(request, response)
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


def check_password(password: str) -> None:
    """Refuse a password no account may have; the request schema already checked its length."""
    problem = password_problem(password, minimum=1)
    if problem is not None:
        raise ApiError(400, "unusable_password", f"the password {problem}")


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
    check_password(body.password)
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
        must_change_password=body.must_change_password,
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
        check_password(changes["password"])
        user.password_hash = hash_password(changes.pop("password"))
        state.discard_initial_password(user)
        changes.setdefault("must_change_password", user.id != principal.user_id)
    for key in ("full_name", "email", "active", "must_change_password"):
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
