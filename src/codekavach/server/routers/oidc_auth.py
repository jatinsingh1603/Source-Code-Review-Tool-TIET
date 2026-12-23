"""Routes ``/auth/oidc/*``: optional OpenID Connect sign-in with any standard issuer.

Owning epic: E32.

Without the ``CODEKAVACH_OIDC_*`` settings both routes answer 404. A completed sign-in links the
issuer and subject to a local account (``oidc_identities``), creating the account with the default
role on first sign-in when the e-mail domain is allowed, and issues the same session token as a
password login, handed to the dashboard in the URL fragment. Each failure redirects to the login
page with its reason code only, and is audited.
"""

import secrets

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from codekavach.server import audit
from codekavach.server.auth import oidc
from codekavach.server.auth.dependencies import SessionDep, StateDep, client_of
from codekavach.server.auth.google import Pending, SsoError
from codekavach.server.auth.passwords import hash_password
from codekavach.server.auth.sessions import set_session_cookies
from codekavach.server.auth.tokens import issue_token
from codekavach.server.db.models import OidcIdentity, User, utcnow
from codekavach.server.db.tenancy import (
    DEFAULT_TENANT,
    TenantMismatchError,
    add_member,
    scope_for,
)
from codekavach.server.errors import not_found
from codekavach.server.state import ServerState, new_id

router = APIRouter(tags=["auth"])

STATE_KEY_FILE = "oidc-sso-state.key"
COOKIE_PATH = "/api/v1/auth/oidc"


def _provider(request: Request, state: ServerState) -> oidc.Provider:
    config = state.config.oidc
    if config is None:
        raise not_found("endpoint")
    cached = getattr(request.app.state, "oidc_provider", None)
    if isinstance(cached, oidc.Provider) and cached.config == config:
        return cached
    fetch = getattr(request.app.state, "oidc_fetch", oidc.http_fetch)
    provider = oidc.Provider(config, fetch)
    request.app.state.oidc_provider = provider
    return provider


def _base(config: oidc.OidcConfig, request: Request) -> str:
    return config.public_url or str(request.base_url).rstrip("/")


@router.get("/auth/oidc/login")
def oidc_login(request: Request, state: StateDep) -> RedirectResponse:
    """Send the browser to the issuer with a fresh state, nonce and PKCE challenge."""
    provider = _provider(request, state)
    base = _base(provider.config, request)
    pending = Pending.new()
    try:
        target = oidc.authorization_url(provider, pending, base)
    except SsoError as error:
        return RedirectResponse(f"{base}/login?sso_error={error.code}&sso=oidc", status_code=302)
    response = RedirectResponse(target, status_code=302)
    response.set_cookie(
        oidc.STATE_COOKIE,
        pending.seal(state.config.secret_file(STATE_KEY_FILE)),
        max_age=600,
        path=COOKIE_PATH,
        httponly=True,
        samesite="lax",
        secure=base.startswith("https://"),
    )
    response.headers["Cache-Control"] = "no-store"
    return response


def _account(
    state: ServerState, session: Session, identity: oidc.Identity, role: str, client: str
) -> User:
    link = session.get(OidcIdentity, (identity.issuer, identity.subject))
    if link is not None:
        user = session.get(User, link.user_id)
        if user is None:
            raise SsoError("not_allowed")
        return user
    user = session.scalars(select(User).where(func.lower(User.username) == identity.email)).first()
    if user is None:
        user = User(
            id=new_id("usr"),
            username=identity.email,
            full_name=identity.name,
            email=identity.email,
            role=role,
            password_hash=hash_password(secrets.token_urlsafe(32)),  # no local password
        )
        session.add(user)
        session.flush()
        add_member(session, DEFAULT_TENANT, user.id, role)
        audit.record(state.db, actor=identity.email, action="user.create", resource=user.id,
                     client=client, detail={"role": user.role, "method": "oidc"})  # fmt: skip
    session.add(OidcIdentity(issuer=identity.issuer, subject=identity.subject, user_id=user.id))
    return user


def _sign_in(
    request: Request, state: ServerState, session: Session, provider: oidc.Provider
) -> str:
    cookie = request.cookies.get(oidc.STATE_COOKIE, "")
    pending = Pending.open(cookie, state.config.secret_file(STATE_KEY_FILE))
    returned = request.query_params.get("state", "")
    if not returned or not secrets.compare_digest(returned.encode(), pending.state.encode()):
        raise SsoError("state")
    code = request.query_params.get("code", "")
    if request.query_params.get("error") or not code:
        raise SsoError("denied")
    client = client_of(request)
    limit_key = f"oidc:{client}"
    if state.login_limiter.hit(limit_key) is not None:
        raise SsoError("rate_limited")
    exchange: oidc.Exchange = getattr(request.app.state, "oidc_exchange", oidc.exchange_code)
    base = _base(provider.config, request)
    tokens = exchange(provider, code, pending.verifier, oidc.redirect_uri(base))
    identity = oidc.verify_id_token(provider, tokens.get("id_token"), pending.nonce)
    user = _account(state, session, identity, provider.config.default_role, client)
    if not user.active:
        raise SsoError("disabled")
    try:
        audit.acting_in(scope_for(session, user.id).tenant_id)
    except TenantMismatchError:  # an account that belongs to no organisation
        raise SsoError("not_allowed") from None
    state.login_limiter.undo(limit_key)
    user.last_login = utcnow()
    token = issue_token(session, user, state.config.token_ttl_seconds, single_sign_on=True)
    audit.record(state.db, actor=user.username, action="auth.login", client=client,
                 detail={"method": "oidc"})  # fmt: skip
    return token


@router.get("/auth/oidc/callback")
def oidc_callback(request: Request, state: StateDep, session: SessionDep) -> RedirectResponse:
    """Finish the sign-in and return to the dashboard with a session token in the fragment."""
    provider = _provider(request, state)
    base = _base(provider.config, request)
    try:
        token = _sign_in(request, state, session, provider)
        response = RedirectResponse(f"{base}/login#sso_token={token}", status_code=302)
        set_session_cookies(response, token, ttl_seconds=state.config.token_ttl_seconds,
                            secure=base.startswith("https://"))  # fmt: skip
    except SsoError as error:
        audit.record(state.db, actor="oidc", action="auth.login", outcome="failed",
                     client=client_of(request),
                     detail={"method": "oidc", "reason": error.code})  # fmt: skip
        response = RedirectResponse(
            f"{base}/login?sso_error={error.code}&sso=oidc", status_code=302
        )
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.delete_cookie(oidc.STATE_COOKIE, path=COOKIE_PATH)
    return response
