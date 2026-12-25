"""The closed vocabularies of the access-control analysis: general English and HTTP only (E17).

Owning epic: E17. No list here names a trade or a kind of record: whether a route shows accounts,
orders or cats makes no difference to the analysis. A name is only ever a hint. A guard whose name
says so and whose body does not is reported as unverified, and a lookup needs an identifier of the
request among its arguments.
"""

import re
from typing import Final

_SIGNED_IN: Final = re.compile(r"\b(logged|log|signed|sign) in\b")
_WORD: Final = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")

AUTH: Final = frozenset(
    {"auth", "authn", "authz", "authenticate", "authenticated", "authentication", "authenticator",
     "authorize", "authorise", "authorized", "authorised", "authorization", "authorisation",
     "login", "signin", "permission", "permissions", "permit", "permitted", "role",
     "roles", "guard", "guarded", "protect", "protected", "secured", "jwt", "acl", "rbac",
     "admin"}
)  # fmt: skip
"""One of these in the name of a guard candidate says that it means to be a guard."""
CHECK: Final = frozenset(
    {"require", "requires", "required", "check", "verify", "verified", "ensure", "validate",
     "needs", "must", "only", "current", "enforce", "assert"}
)  # fmt: skip
SUBJECT: Final = frozenset(
    {"session", "user", "token", "member", "owner", "owns", "access", "key", "signature", "tenant",
     "scope", "scopes", "identity", "principal", "credentials", "caller"}
)  # fmt: skip
"""One of ``CHECK`` with one of these says the same: ``requireSession``, ``get_current_user``."""
OTHER: Final = frozenset(
    {"csrf", "xsrf", "cors", "rate", "limit", "limiter", "throttle", "throttler", "helmet",
     "service", "client", "repository", "repo", "manager", "provider", "config", "settings",
     "store", "db", "database", "router", "routes", "context", "controller"}
)  # fmt: skip
"""One of these says that it is something else, such as ``auth_service`` or ``csrf_protect``."""
ROLE: Final = frozenset(
    {"role", "roles", "admin", "administrator", "staff", "superuser", "permission", "permissions",
     "perm", "perms", "scope", "scopes", "group", "groups", "privilege", "privileges",
     "entitlements"}
)  # fmt: skip
"""A member of the caller that says what the caller may do rather than who it is."""
LOOKUP: Final = frozenset(
    {"get", "find", "fetch", "load", "read", "retrieve", "select", "lookup", "query", "execute",
     "first", "one", "filter", "where", "exclude", "delete", "remove", "destroy", "update"}
)  # fmt: skip
"""First words of a call that reaches for a record."""
CHAIN: Final = frozenset(
    {"filter", "where", "and", "exclude", "get", "find", "first", "one", "having", "join", "match",
     "all", "limit", "order", "options", "select"}
)  # fmt: skip
"""First words of a call that narrows or runs a query that is already being built."""
ARRANGE: Final = frozenset({"order", "limit", "offset", "options", "sort"})
"""First words of a call that puts the records found in order, or takes some of them."""
COMPARE: Final = frozenset(
    {"equals", "equal", "eq", "is", "includes", "contains", "has", "can", "cannot", "may", "owns",
     "belongs", "allowed", "allows", "same", "compare", "matches"}
)  # fmt: skip
"""First words of a call that answers yes or no about its arguments."""
IDENTIFIER: Final = frozenset(
    {"id", "ids", "uuid", "guid", "pk", "ref", "reference", "number", "no", "num", "key", "oid"}
)
CREDENTIAL: Final = frozenset(
    {"authorization", "session", "sessions", "cookie", "cookies", "token", "jwt", "bearer", "user",
     "principal", "identity", "credentials", "password", "apikey", "authenticated"}
)  # fmt: skip
"""A header, member or key of the request that carries or proves who is calling."""
FORGERY: Final = frozenset({"csrf", "xsrf"})
"""A token against forged requests: whoever opens the form gets one, signed in or not."""
LIMITS: Final = FORGERY | {"cors", "limit", "limiter", "throttle", "throttler", "helmet"}
"""One of these in the name of a function that refuses says that it does not ask who is calling."""
LOG_LEVELS: Final = frozenset(
    {"log", "debug", "info", "warn", "warning", "error", "exception", "trace"}
)
RIGHTS: Final = frozenset(
    {"can", "cannot", "may", "allow", "allowed", "allows", "permitted", "access", "owns", "owner",
     "authorized", "authorised", "authenticated", "allowlist", "whitelist", "ip", "secret",
     "signature"}
)  # fmt: skip
"""One of these in a condition or a call says that it is about what the caller may do or proves."""
UNKNOWN_CALLER: Final = re.compile(
    r"unauthor|not_?authenticated|authentication_?(failed|error)"
    r"|not_?authori[sz]ed|authori[sz]ation_?error|login_?required",
    re.IGNORECASE,
)
FORBIDDEN: Final = re.compile(r"forbidden|(permission|access)_?denied", re.IGNORECASE)
"""Names of errors and responses that turn a caller away, for being unknown or for any reason."""


def words(name: str) -> tuple[str, ...]:
    """The words of the last segment of a name: ``requireLogin`` is ``require``, ``login``."""
    last = name.replace("()", "").rpartition(".")[2]
    found = " ".join(word.lower() for word in _WORD.findall(last))
    return tuple(_SIGNED_IN.sub("login", found).split())


def means_guard(name: str) -> bool:
    """Whether a name says that what it names decides who may go on."""
    found = set(words(name)) | set(words(name.rpartition(".")[0]) if name.count(".") == 1 else ())
    if found & OTHER:
        return False
    return bool(found & AUTH) or bool(found & CHECK and found & SUBJECT)


def names_a_role(name: str) -> bool:
    """Whether a member such as ``is_admin`` says what a caller may do."""
    return not ROLE.isdisjoint(words(name))


def identifies(name: str) -> bool:
    """Whether a name is that of an identifier: ``order_id``, ``accountNumber``."""
    found = words(name)
    return bool(found) and (found[-1] in IDENTIFIER or found[0] in {"id", "uuid"})


def carries_credentials(text: str) -> bool:
    """Whether a header, key or member is one that says who is calling."""
    found = words(text)
    names = not CREDENTIAL.isdisjoint(found) or {"api", "key"} <= set(found)
    return names and FORGERY.isdisjoint(found)


def is_forgery_token(text: str) -> bool:
    """Whether a member holds a token against forged requests: ``req.cookies.csrfToken``."""
    return not FORGERY.isdisjoint(words(text))


def asks_for_rights(name: str) -> bool:
    """Whether a condition or call is about what a caller may do: ``canEdit``, ``user.role``."""
    found = set(words(name))
    return bool(found & (RIGHTS | ROLE)) or means_guard(name)


def only_logs(name: str) -> bool:
    """Whether a call writes a line for the operator: ``console.log``, ``logger.warning``."""
    owner, _, last = name.rpartition(".")
    return last == "print" or (
        last in LOG_LEVELS and bool({"console", "log", "logger", "logging"} & set(words(owner)))
    )


def only_limits(name: str) -> bool:
    """Whether the name of a guard says that it is about forged or too many requests."""
    found = set(words(name))
    return bool(found & LIMITS) and not found & AUTH - {"protect", "protected", "guard", "guarded"}


__all__ = [
    "ARRANGE",
    "AUTH",
    "CHAIN",
    "COMPARE",
    "FORBIDDEN",
    "LOOKUP",
    "UNKNOWN_CALLER",
    "asks_for_rights",
    "carries_credentials",
    "identifies",
    "is_forgery_token",
    "means_guard",
    "names_a_role",
    "only_limits",
    "only_logs",
    "words",
]
