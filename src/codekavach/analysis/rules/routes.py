"""What a route text says: its parameters, and whether anybody has to be able to reach it.

Owning epic: E13; since E17 the routes themselves are found by ``analysis.taint.frameworks`` and
``analysis.authz.extract``, so that the project has one recogniser of routes. A route is public by
its text when it is where a caller without a session begins (a sign-in, a password reset) or when it
says whether the service is up and changes nothing. The operator lists others in
``analysis.authz.public_routes``.
"""

import re
from collections.abc import Sequence
from fnmatch import fnmatchcase
from typing import Final

PATH_PARAMETER: Final = re.compile(
    r"<(?:[A-Za-z_]\w*(?:\([^()<>]{0,200}\))?:)?(\w+)>"
    r"|\{(\w+)(?::[^{}]{0,200})?\}"
    r"|\(\?P<(\w+)>"
    r"|(?<![(?]):([A-Za-z_]\w*)"
)
MAX_ROUTE: Final = 2048
_WORD: Final = re.compile(r"[a-z]+|\d+")
_VERSION: Final = re.compile(r"v\d+(\.\d+)?|api|rest|public")
SIGN_IN: Final = frozenset(
    {"login", "logon", "signin", "logout", "signout", "signup", "sso", "saml", "oauth", "oauth2",
     "oidc", "openid"}
)  # fmt: skip
"""Words that name a sign-in wherever they stand."""
ACCOUNT_STEPS: Final = frozenset(
    {"register", "token", "tokens", "refresh", "forgot", "forgotten", "reset", "password", "verify",
     "confirm", "activate", "callback", "session", "sessions", "authorize", "authenticate", "auth",
     "otp", "code", "mfa", "2", "fa"}
)  # fmt: skip
"""Words that name one only next to another word of a sign-in: ``/auth/callback`` is one, and
``/payments/callback`` is not."""
ACCOUNT_CONTEXT: Final = frozenset(
    {"auth", "account", "accounts", "user", "users", "identity", "email", "password", "session"}
)
PROOF: Final = frozenset({"token", "code", "hash", "otp", "secret", "signature", "uid", "uidb64"})
"""What a link in a mail carries: ``/reset/:token`` is a step of a sign-in, ``/tokens/:id`` not."""
HEALTH: Final = frozenset(
    {"health", "healthz", "healthcheck", "livez", "live", "liveness", "readyz", "ready",
     "readiness", "ping", "version", "metrics", "favicon", "robots", "openapi", "swagger", "csrf"}
)  # fmt: skip
_ADMIN: Final = frozenset({"admin", "admins", "administrator", "administrators", "administration"})


def parameters_of(route: str) -> tuple[str, ...]:
    """The names in a route text: ``<id>``, ``<int:id>``, ``{id}``, ``(?P<id>...)`` or ``:id``."""
    found = (name for m in PATH_PARAMETER.finditer(route[:MAX_ROUTE]) for name in m.groups())
    return tuple(dict.fromkeys(name for name in found if name))


def joined(*parts: str) -> str:
    """Route texts one after the other, with one slash and no anchors between them."""
    plain = (part.strip("/").removeprefix("^").removesuffix("$").strip("/") for part in parts)
    return f"/{'/'.join(part for part in plain if part)}"[:MAX_ROUTE]


def _words(segment: str) -> set[str]:
    named = re.sub(r"sign[-_](in|out|up)", r"sign\1", segment)
    named = re.sub(r"log[-_](in|out|on)", r"log\1", named)
    return set(_WORD.findall(named))


def for_administrators(route: str) -> bool:
    """Whether a segment of ``route`` says that administrators use it: ``/admin/users``."""
    text = PATH_PARAMETER.sub("", route.lower())
    segments = [part for part in re.split(r"[/^$.]+", text) if part]
    return any(not _ADMIN.isdisjoint(_words(segment)) for segment in segments)


def public_reason(route: str, *, changes_state: bool) -> str | None:
    """Why anybody may have to reach ``route``, or ``None`` when nothing says so."""
    text = PATH_PARAMETER.sub("", route.lower())
    segments = [part for part in re.split(r"[/^$.]+", text) if part]
    if not segments:
        return None
    last = _words(segments[-1])
    if last & SIGN_IN or (len(segments) > 1 and _words(segments[-2]) & SIGN_IN):
        return "sign-in"
    if last == {"callback"} and "auth" in segments[:-1]:  # /auth/google/callback
        return "sign-in"
    named = {word for name in parameters_of(route) for word in _words(name.lower())}
    if named and not named & PROOF:
        last = set()
    if last and last <= ACCOUNT_STEPS | ACCOUNT_CONTEXT and last & ACCOUNT_STEPS:
        before = [part for part in segments[:-1] if not _VERSION.fullmatch(part)]
        near = _words(before[-1]) if before else set()
        if not before or near & ACCOUNT_CONTEXT or len(last) > 1:
            return "sign-in"
    if not changes_state and any(_words(part) & HEALTH for part in segments[-2:]):
        return "health"
    return None


def listed(method: str, route: str, patterns: Sequence[str]) -> bool:
    """Whether a pattern of the operator covers the route: ``/rates``, ``GET /catalogue/*``."""
    for pattern in patterns:
        verb, blank, text = pattern.partition(" ")
        if blank and verb.isupper():
            if verb != method:
                continue
        else:
            text = pattern
        if fnmatchcase(route, text.strip()):
            return True
    return False
