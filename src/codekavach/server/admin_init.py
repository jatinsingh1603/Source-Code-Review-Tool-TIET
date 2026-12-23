"""``codekavach serve init-admin``: the first administrator of an organisation.

Owning epic: E32.

Creates the organisation (tenant) when missing and an administrator in it, with the password the
command read from standard input. Without a named organisation that is the default one, whose
administrators also run the server; an administrator of any other organisation gets no role outside
it. It refuses to run a second time for the same organisation
unless ``force`` is given, which then sets the administrator's password and role again. The
password is never printed or logged, and it is temporary: the administrator chooses their own at
the first sign-in.
"""

import re
import secrets
from typing import Final

from sqlalchemy import func, select

from codekavach.server.auth.passwords import hash_password, password_problem, typed_password
from codekavach.server.auth.tokens import revoke_user_tokens
from codekavach.server.config import ServerConfig
from codekavach.server.db.engine import Database
from codekavach.server.db.models import Membership, User
from codekavach.server.db.tenancy import (
    DEFAULT_SLUG,
    TenantId,
    add_member,
    bootstrap_tenant,
    ensure_default_tenant,
)

EMAIL: Final = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}$")


def init_admin(
    config: ServerConfig, *, email: str, password: str, tenant_slug: str, force: bool = False
) -> str:
    """``created`` or ``reset``.

    Raises:
        ValueError: a malformed e-mail or short name, or an administrator already exists for the
            organisation and ``force`` is off.
    """
    address = email.strip().lower()
    if not EMAIL.match(address) or len(address) > 64:
        raise ValueError("give the administrator's e-mail address (64 characters at most)")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,62}", tenant_slug):
        raise ValueError("the organisation's short name uses lower-case letters, digits and -")
    password = typed_password(password)
    if (problem := password_problem(password)) is not None:
        raise ValueError(f"the password {problem}")
    config.prepare()
    db = Database(config.db_path, url=config.database_url)
    try:
        with db.transaction() as session:
            tenant = (
                ensure_default_tenant(session)
                if tenant_slug == DEFAULT_SLUG
                else bootstrap_tenant(session, name=tenant_slug, slug=tenant_slug)
            )
            admins = session.scalars(
                select(Membership).where(
                    Membership.tenant_id == tenant.id, Membership.role == "admin"
                )
            ).all()
            user = session.scalars(select(User).where(func.lower(User.username) == address)).first()
            if admins and not force:
                raise ValueError(
                    f"organisation {tenant_slug} already has an administrator; "
                    "use --force to set the password again"
                )
            outcome = "reset" if user is not None else "created"
            if user is None:
                user = User(
                    id=f"usr_{secrets.token_hex(10)}",
                    username=address,
                    full_name="Administrator",
                    email=address,
                    role="viewer",  # add_member raises it for the default organisation
                    password_hash=hash_password(password),
                    must_change_password=True,
                )
                session.add(user)
                session.flush()
            else:
                revoke_user_tokens(session, user.id)
                user.password_hash = hash_password(password)
                user.must_change_password = True
                user.active = True
            add_member(session, TenantId(tenant.id), user.id, "admin")
        return outcome
    finally:
        db.dispose()
