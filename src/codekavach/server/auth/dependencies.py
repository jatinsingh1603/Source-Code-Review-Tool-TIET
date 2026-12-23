"""FastAPI dependencies: the server state, a database session, the principal and ``require``.

Owning epic: E32.

``require(permission)`` is the single authorisation dependency: it authenticates the bearer token
(``Authorization: Bearer ck_...``, or ``?access_token=`` for ``EventSource`` and download links,
which cannot send headers), resolves the organisation the caller acts in and their role there,
checks that role against the matrix in ``rbac`` and writes a ``denied`` audit event when it lacks
the permission. A permission over the whole server is held in the default organisation only.
"""

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Annotated, Final

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from codekavach.server import audit
from codekavach.server.auth.sessions import csrf_ok, session_token
from codekavach.server.auth.tokens import authenticate_token, used_single_sign_on
from codekavach.server.db.tenancy import DEFAULT_TENANT, TenantMismatchError, scope_for
from codekavach.server.errors import ApiError
from codekavach.server.rbac import SERVER_PERMISSIONS, Permission, permitted
from codekavach.server.state import ServerState

# All that somebody whose password another person chose may call before choosing their own: who am
# I, my display preferences (the shell reads them at sign-in), change my password, sign out.
PASSWORD_CHANGE_ROUTES: Final = frozenset(
    {
        ("GET", "/api/v1/auth/me"),
        ("GET", "/api/v1/me"),
        ("GET", "/api/v1/me/preferences"),
        ("POST", "/api/v1/me/password"),
        ("POST", "/api/v1/auth/logout"),
    }
)


@dataclass(frozen=True)
class Principal:
    """The authenticated caller, in the organisation the request acts in."""

    user_id: str
    username: str
    role: str
    token: str
    tenant_id: str = DEFAULT_TENANT
    password_change_required: bool = False

    def can(self, permission: Permission) -> bool:
        """Whether the caller holds ``permission`` in the organisation they act in."""
        return permitted(self.role, permission, server_tenant=self.tenant_id == DEFAULT_TENANT)

    @property
    def operator(self) -> bool:
        """Whether the caller administers the server itself, not only an organisation."""
        return self.can(Permission.settings_write)


def get_state(request: Request) -> ServerState:
    """The ``ServerState`` of the application."""
    state: ServerState = request.app.state.server
    return state


StateDep = Annotated[ServerState, Depends(get_state)]


TENANT_HEADER = "X-CodeKavach-Tenant"


def get_session(request: Request, state: StateDep) -> Iterator[Session]:
    """A session committed after the handler returns, rolled back on error.

    The request is kept in ``session.info`` so tenant checks (``db.tenancy.visible``) can read the
    principal resolved for this request.
    """
    with state.db.transaction() as session:
        session.info["request"] = request
        yield session


# scope="function": commit before the response is sent. With the default ("request") FastAPI
# commits only after the client already has the response, so a fast client that creates a
# project and uploads to it at once got 404 "project not found".
SessionDep = Annotated[Session, Depends(get_session, scope="function")]


def client_of(request: Request) -> str:
    """The client address (for audit and rate limiting)."""
    return request.client.host if request.client else "unknown"


def bearer_token(request: Request) -> str | None:
    """The bearer token of the request, from the header or the ``access_token`` parameter.

    The query parameter is for ``EventSource`` streams and download links, which cannot send
    headers, so it is accepted on ``GET`` only: a request that changes state needs the header.
    """
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        return header[7:].strip() or None
    if request.method not in {"GET", "HEAD"}:
        return None
    token = request.query_params.get("access_token")
    return token or None


def no_organisation() -> ApiError:
    """The refusal of an account that belongs to no organisation."""
    return ApiError(
        403,
        "no_organisation",
        "your account belongs to no organisation",
        "ask an administrator to add you to one",
    )


def current_principal(request: Request, state: StateDep) -> Principal:
    """The caller; 401 without a valid token."""
    raw = bearer_token(request)
    if raw is None:
        raw = session_token(request)
        if raw is not None and not csrf_ok(request):
            raise ApiError(403, "csrf_failed", "the request lacks a valid X-CSRF-Token header",
                           "send the ck_csrf cookie's value as X-CSRF-Token")  # fmt: skip
    if raw is None:
        raise ApiError(401, "unauthenticated", "authentication required", "log in first")
    with state.db.transaction() as session:
        user = authenticate_token(session, raw)
        if user is None:
            raise ApiError(401, "invalid_token", "the token is invalid or has expired")
        named = request.headers.get(TENANT_HEADER) or None
        try:
            scope = scope_for(session, user.id, named)
        except TenantMismatchError as exc:
            if named is None:
                raise no_organisation() from exc
            raise ApiError(403, "tenant_forbidden", "you are not a member of that tenant") from exc
        # A session opened by single sign-on used no local password, so it has none to replace.
        must_change = (
            state.config.force_password_change
            and bool(user.must_change_password)
            and not used_single_sign_on(session, raw)
        )
        principal = Principal(user.id, user.username, scope.role, raw, scope.tenant_id, must_change)
    if must_change and (request.method, request.url.path) not in PASSWORD_CHANGE_ROUTES:
        raise ApiError(
            403,
            "password_change_required",
            "choose a new password before using the server",
            "POST /api/v1/me/password with current_password and new_password",
        )
    request.state.principal = principal
    audit.acting_in(principal.tenant_id)
    return principal


PrincipalDep = Annotated[Principal, Depends(current_principal)]


def require(permission: Permission) -> Callable[..., Principal]:
    """A dependency that admits only principals whose role holds ``permission``."""

    def dependency(request: Request, state: StateDep, principal: PrincipalDep) -> Principal:
        if not principal.can(permission):
            audit.record(
                state.db,
                actor=principal.username,
                action=f"{request.method} {request.url.path}",
                resource=str(permission),
                outcome="denied",
                client=client_of(request),
            )
            if permission in SERVER_PERMISSIONS and permitted(principal.role, permission):
                raise ApiError(
                    403,
                    "operator_required",
                    "this changes the whole server: only an administrator of the default "
                    "organisation, acting there, may do it",
                )
            raise ApiError(
                403,
                "forbidden",
                f"the role {principal.role} lacks the permission {permission}",
            )
        return principal

    dependency.permission = permission  # type: ignore[attr-defined]
    return dependency
