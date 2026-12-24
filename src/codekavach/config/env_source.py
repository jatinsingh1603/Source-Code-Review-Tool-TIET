"""The ``CODEKAVACH_*`` environment layer (ADR decision D2: above profiles, below CLI flags).

Owning epic: E03.

Settings variables have the form ``CODEKAVACH_<SECTION>__<KEY>`` (segments joined by ``__``).
An unknown or malformed settings variable is an error (CK-CFG-060), because a silently ignored
``CODEKAVACH_PRIVACY__LEVLE=L4`` would leave a scan weaker than intended. Process variables
(``CODEKAVACH_*`` without ``__``) that are not in ``RESERVED_ENV`` produce a warning with a
closest-match hint, so a misspelt organisation-policy switch is visible instead of failing open.
Values are never printed: environment variables often hold credentials (CWE-532).
"""

import difflib
import json
import re
from collections.abc import Mapping
from types import MappingProxyType, NoneType, UnionType
from typing import Annotated, Any, Final, Union, get_args, get_origin

from pydantic import BaseModel

from codekavach.config.constants import ENV_NESTED_DELIMITER, ENV_PREFIX
from codekavach.config.errors import ConfigError, ConfigErrorCode, ConfigIssue
from codekavach.config.introspect import iter_fields, resolve_field
from codekavach.config.models.root import Settings
from codekavach.config.provenance import Layer

# Every process variable CodeKavach understands. Other epics add their names here when they
# introduce them; the golden test in tests/unit/config/test_env_source.py lists the set.
RESERVED_ENV: frozenset[str] = frozenset(
    {
        # E03: configuration
        "CODEKAVACH_CONFIG",
        "CODEKAVACH_PROFILE",
        "CODEKAVACH_HOME",
        "CODEKAVACH_NO_USER_CONFIG",
        "CODEKAVACH_ORG_POLICY",
        "CODEKAVACH_ORG_POLICY_SHA256",
        "CODEKAVACH_ORG_POLICY_PUBKEY",
        "CODEKAVACH_TRUST_PROJECT_CONFIG",
        # E05: global options read by Click (E05-05) and process switches
        "CODEKAVACH_PRIVACY_LEVEL",
        "CODEKAVACH_PROVIDER",
        "CODEKAVACH_MODEL",
        "CODEKAVACH_OFFLINE",
        "CODEKAVACH_JSON",
        "CODEKAVACH_QUIET",
        "CODEKAVACH_VERBOSE",
        "CODEKAVACH_DEBUG",
        "CODEKAVACH_NO_COLOR",
        "CODEKAVACH_ACCEPT_EGRESS",
        # ADR-0005: logging (read by codekavach.core.log)
        "CODEKAVACH_LOG_LEVEL",
        "CODEKAVACH_LOG_FORMAT",
        "CODEKAVACH_LOG_THIRD_PARTY",
        # E32/E39: the dashboard server and its container (compose sets these for every process)
        "CODEKAVACH_ADMIN_PASSWORD",
        "CODEKAVACH_ADMIN_PASSWORD_FILE",
        "CODEKAVACH_FORCE_PASSWORD_CHANGE",
        "CODEKAVACH_AGENTROUTER_API_KEY",
        "CODEKAVACH_DEV",
        "CODEKAVACH_GOOGLE_ALLOWED_DOMAINS",
        "CODEKAVACH_GOOGLE_ALLOWED_EMAILS",
        "CODEKAVACH_GOOGLE_CLIENT_ID",
        "CODEKAVACH_GOOGLE_CLIENT_SECRET",
        "CODEKAVACH_GOOGLE_CLIENT_SECRET_FILE",
        "CODEKAVACH_GOOGLE_DEFAULT_ROLE",
        "CODEKAVACH_OIDC_ALLOWED_DOMAINS",
        "CODEKAVACH_OIDC_CLIENT_ID",
        "CODEKAVACH_OIDC_CLIENT_SECRET",
        "CODEKAVACH_OIDC_CLIENT_SECRET_FILE",
        "CODEKAVACH_OIDC_DEFAULT_ROLE",
        "CODEKAVACH_OIDC_ISSUER",
        "CODEKAVACH_OIDC_NAME",
        "CODEKAVACH_ORG_NAME",
        "CODEKAVACH_PUBLIC_URL",
        "CODEKAVACH_SERVER_DATABASE_URL",
        "CODEKAVACH_SERVER_DATA_DIR",
        "CODEKAVACH_SERVER_INVARIANTS_REPORT",
        "CODEKAVACH_SERVER_JOB_MODE",
        "CODEKAVACH_SERVER_KEY",
        "CODEKAVACH_SERVER_KEY_FILE",
        "CODEKAVACH_SERVER_PROVIDER_KEY_REFS",
        "CODEKAVACH_SERVER_ROW_LEVEL_SECURITY",
        "CODEKAVACH_SERVER_SAMPLE_PROJECT",
        "CODEKAVACH_SERVER_SCAN_ISOLATION",
        "CODEKAVACH_SERVER_TRUSTED_PROXIES",
        "CODEKAVACH_SERVER_VAULT_KEY_REFS",
        "CODEKAVACH_SERVER_VAULT_PASSPHRASE",
        "CODEKAVACH_SERVER_VAULT_PASSPHRASE_FILE",
        "CODEKAVACH_SERVER_REQUIRE_EXTERNAL_KEYS",
        # E22: the built-in ollama provider (OLLAMA_HOST holds its address)
        "CODEKAVACH_OLLAMA_MODEL",
        "CODEKAVACH_OLLAMA_TRUST_TIER",
        # Test-harness switches exported by CI for the whole job
        "CODEKAVACH_PERF_FACTOR",
        "CODEKAVACH_TEST_NETWORK",
        "CODEKAVACH_UPDATE_GOLDEN",
        "CODEKAVACH_SKIP_PERF",
        "CODEKAVACH_UPDATE_SNAPSHOTS",
    }
)
# The key of a provider that was added on the dashboard: CODEKAVACH_PROVIDER_<ID>_API_KEY, or the
# same name with _FILE (``codekavach.server.provider_definitions``).
PROVIDER_KEY_VARIABLE: Final = re.compile(r"CODEKAVACH_PROVIDER_[A-Z0-9_]+_API_KEY(?:_FILE)?")
# One line per reserved variable, for the generated reference (E03-40); a test keeps the two in
# step, so a new variable needs a meaning here.
RESERVED_ENV_MEANINGS: Mapping[str, str] = MappingProxyType(
    {
        "CODEKAVACH_CONFIG": "Configuration file to use instead of the discovered project file.",
        "CODEKAVACH_PROFILE": "Name of the profile to apply (for example offline or ci).",
        "CODEKAVACH_HOME": "Directory of the user configuration, state and trust store.",
        "CODEKAVACH_NO_USER_CONFIG": "Ignore the user configuration file when true.",
        "CODEKAVACH_ORG_POLICY": "Organisation policy file, applied after any system policy.",
        "CODEKAVACH_ORG_POLICY_SHA256": "SHA-256 that the organisation policy file must match.",
        "CODEKAVACH_ORG_POLICY_PUBKEY": "Public key for organisation policy signatures.",
        "CODEKAVACH_TRUST_PROJECT_CONFIG": "Trust restricted keys in the project configuration.",
        "CODEKAVACH_PRIVACY_LEVEL": "Privacy level for this run (the --privacy-level option).",
        "CODEKAVACH_PROVIDER": "LLM provider id to use (the --provider option).",
        "CODEKAVACH_MODEL": "Model of the selected provider (the --model option).",
        "CODEKAVACH_OFFLINE": "Open no connection outside this machine (the --offline option).",
        "CODEKAVACH_JSON": "Write machine-readable JSON to stdout (the --json option).",
        "CODEKAVACH_QUIET": "Print only results and errors (the --quiet option).",
        "CODEKAVACH_VERBOSE": "More diagnostics on stderr (the --verbose option).",
        "CODEKAVACH_DEBUG": "Print tracebacks and debug logs on stderr.",
        "CODEKAVACH_NO_COLOR": "Disable colour in terminal output.",
        "CODEKAVACH_ACCEPT_EGRESS": "Approve sending sanitised payloads to a remote provider (CI).",
        "CODEKAVACH_LOG_LEVEL": "Lowest level of log events on stderr.",
        "CODEKAVACH_LOG_FORMAT": "Format of log events on stderr: console or json.",
        "CODEKAVACH_LOG_THIRD_PARTY": "Show log events of third-party libraries when true.",
        # The two names below are variable names, not values.
        "CODEKAVACH_ADMIN_PASSWORD": (  # pragma: allowlist secret
            "Server: first password of the admin account; unset, the server generates one."
        ),
        "CODEKAVACH_ADMIN_PASSWORD_FILE": (  # pragma: allowlist secret
            "Server: file that holds the first password of the admin account."
        ),
        "CODEKAVACH_FORCE_PASSWORD_CHANGE": (  # pragma: allowlist secret
            "Server: 0 lets accounts keep a password that somebody else set for them."
        ),
        "CODEKAVACH_AGENTROUTER_API_KEY": (  # pragma: allowlist secret
            "Secret: API key of the agentrouter provider."
        ),
        "CODEKAVACH_DEV": "Server: allow the Vite development server through CORS when true.",
        "CODEKAVACH_GOOGLE_ALLOWED_DOMAINS": "Server: e-mail domains that may sign in with Google.",
        "CODEKAVACH_GOOGLE_ALLOWED_EMAILS": (
            "Server: e-mail addresses that may sign in with Google."
        ),
        "CODEKAVACH_GOOGLE_CLIENT_ID": "Server: OAuth client id of the Google sign-in.",
        "CODEKAVACH_GOOGLE_CLIENT_SECRET": (  # pragma: allowlist secret
            "Secret: OAuth client secret of the Google sign-in."
        ),
        "CODEKAVACH_GOOGLE_CLIENT_SECRET_FILE": (  # pragma: allowlist secret
            "Server: file that holds the Google client secret."
        ),
        "CODEKAVACH_GOOGLE_DEFAULT_ROLE": (
            "Server: role of an account made by a first Google sign-in."
        ),
        "CODEKAVACH_OIDC_ALLOWED_DOMAINS": (
            "Server: e-mail domains that may sign in with OpenID Connect."
        ),
        "CODEKAVACH_OIDC_CLIENT_ID": "Server: client id registered with the OpenID Connect issuer.",
        "CODEKAVACH_OIDC_CLIENT_SECRET": (  # pragma: allowlist secret
            "Secret: client secret of the OpenID Connect sign-in."
        ),
        "CODEKAVACH_OIDC_CLIENT_SECRET_FILE": (  # pragma: allowlist secret
            "Server: file that holds the OpenID Connect client secret."
        ),
        "CODEKAVACH_OIDC_DEFAULT_ROLE": (
            "Server: role of an account made by a first OpenID sign-in."
        ),
        "CODEKAVACH_OIDC_ISSUER": "Server: https URL of the OpenID Connect issuer.",
        "CODEKAVACH_OIDC_NAME": "Server: label of the OpenID Connect button.",
        "CODEKAVACH_ORG_NAME": "Server: organisation named in reports until one is saved.",
        "CODEKAVACH_PUBLIC_URL": "Server: URL people open the dashboard at, behind a proxy.",
        "CODEKAVACH_SERVER_DATABASE_URL": "Server: PostgreSQL URL to use instead of SQLite.",
        "CODEKAVACH_SERVER_DATA_DIR": "Server: data directory (the --data-dir option).",
        "CODEKAVACH_SERVER_INVARIANTS_REPORT": "Server: JUnit XML of the recorded privacy suite.",
        "CODEKAVACH_SERVER_JOB_MODE": "Server: run scans here (local) or in workers (queue).",
        "CODEKAVACH_SERVER_KEY": "Secret: 64 hex characters that wrap every tenant's data key.",
        "CODEKAVACH_SERVER_KEY_FILE": "File that holds `CODEKAVACH_SERVER_KEY` instead.",
        "CODEKAVACH_SERVER_PROVIDER_KEY_REFS": (
            "Server: further secret references a provider key may name (comma-separated)."
        ),
        "CODEKAVACH_SERVER_ROW_LEVEL_SECURITY": "Server: PostgreSQL row-level security when true.",
        "CODEKAVACH_SERVER_SAMPLE_PROJECT": "Server: 1 adds the KavachBank sample project, once.",
        "CODEKAVACH_SERVER_SCAN_ISOLATION": "Server: run a queued scan in a thread or a process.",
        "CODEKAVACH_SERVER_TRUSTED_PROXIES": (
            "Server: addresses or networks of the reverse proxies whose X-Forwarded-For and "
            "X-Forwarded-Proto it believes (comma-separated)."
        ),
        "CODEKAVACH_SERVER_VAULT_KEY_REFS": (
            "Server: the secret references a tenant's vault key may name (comma-separated)."
        ),
        "CODEKAVACH_SERVER_VAULT_PASSPHRASE": "Secret: vault passphrase of the server.",
        "CODEKAVACH_SERVER_VAULT_PASSPHRASE_FILE": "File that holds "
        "`CODEKAVACH_SERVER_VAULT_PASSPHRASE` instead.",
        "CODEKAVACH_SERVER_REQUIRE_EXTERNAL_KEYS": "`1`: refuse to start while the vault "
        "passphrase or the server key lies in the data directory.",
        "CODEKAVACH_OLLAMA_MODEL": (
            "Model of the built-in ollama provider, which exists when OLLAMA_HOST is set too."
        ),
        "CODEKAVACH_OLLAMA_TRUST_TIER": (
            "Trust tier of the built-in ollama provider: local when its container is on this "
            "machine; unset, a server elsewhere is private."
        ),
        "CODEKAVACH_PERF_FACTOR": "Test harness: multiplier for performance budgets.",
        "CODEKAVACH_TEST_NETWORK": "Test harness: allow tests marked network to open sockets.",
        "CODEKAVACH_UPDATE_GOLDEN": "Test harness: rewrite golden files instead of comparing.",
        "CODEKAVACH_SKIP_PERF": "Test harness: skip the performance budget tests.",
        "CODEKAVACH_UPDATE_SNAPSHOTS": "Test harness: rewrite the CLI help snapshots.",
    }
)
SETTINGS_FORM_HINT = "settings variables use the form CODEKAVACH_<SECTION>__<KEY>"
_TRUE = frozenset({"1", "true", "yes", "on"})
_FALSE = frozenset({"0", "false", "no", "off"})
_ENV_LAYER_SOURCE = "environment"


class _CoercionError(ValueError):
    """The raw text does not fit the expected type; carries the type name only."""


def env_var_name(dotted_key: str) -> str:
    """The settings variable for a dotted key: ``scan.jobs`` becomes ``CODEKAVACH_SCAN__JOBS``."""
    return ENV_PREFIX + ENV_NESTED_DELIMITER.join(part.upper() for part in dotted_key.split("."))


def _strip(annotation: Any) -> Any:
    while get_origin(annotation) is Annotated:
        annotation = get_args(annotation)[0]
    origin = get_origin(annotation)
    if origin in (Union, UnionType):
        members = [arg for arg in get_args(annotation) if arg is not NoneType]
        if len(members) == 1:
            return _strip(members[0])
    return annotation


def _json(raw: str, expected: str) -> Any:
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        raise _CoercionError(expected) from None


def _bool(raw: str) -> bool:
    lowered = raw.strip().lower()
    if lowered in _TRUE:
        return True
    if lowered in _FALSE:
        return False
    raise _CoercionError("a boolean (1, 0, true, false, yes, no, on or off)")


def _number(kind: type[int] | type[float], expected: str) -> Any:
    def convert(raw: str) -> Any:
        try:
            return kind(raw.strip())
        except ValueError:
            raise _CoercionError(expected) from None

    return convert


def _list(raw: str) -> list[Any]:
    text = raw.strip()
    if not text.startswith("["):
        return [item.strip() for item in text.split(",") if item.strip()]
    value = _json(text, "a JSON array")
    if not isinstance(value, list):
        raise _CoercionError("a JSON array")
    return value


def _object(raw: str) -> dict[str, Any]:
    value = _json(raw, "a JSON object")
    if not isinstance(value, dict):
        raise _CoercionError("a JSON object")
    return value


_SCALARS: dict[Any, Any] = {
    bool: _bool,
    int: _number(int, "an integer"),
    float: _number(float, "a number"),
}


def coerce_env_value(raw: str, annotation: Any) -> Any:
    """Convert the text of a variable into a value for ``annotation``.

    Booleans accept 1, 0, true, false, yes, no, on and off; lists take a JSON array or a
    comma-separated string; dictionaries and models need JSON; everything else (strings, enums,
    paths, URLs) passes as text and is validated by the settings model.

    Raises:
        ValueError: the text does not fit; the message names the expected type, not the text.
    """
    target = _strip(annotation)
    origin = get_origin(target) or target
    if target in _SCALARS:
        return _SCALARS[target](raw)
    if origin in (list, tuple, set, frozenset):
        return _list(raw)
    if origin is dict or (isinstance(target, type) and issubclass(target, BaseModel)):
        return _object(raw)
    return raw


def _known_variables() -> list[str]:
    return [env_var_name(ref.key) for ref in iter_fields(Settings) if not _templated(ref.key)]


def _templated(key: str) -> bool:
    return "*" in key or "[" in key


def _hint(name: str, candidates: list[str]) -> str | None:
    match = difflib.get_close_matches(name, candidates, n=1, cutoff=0.8)
    return f"did you mean {match[0]}?" if match else None


def _issue(
    severity: str, message: str, *, source: str, key: str | None = None, hint: str | None = None
) -> ConfigIssue:
    return ConfigIssue(
        code=ConfigErrorCode.CK_CFG_060,
        severity=severity,  # type: ignore[arg-type]
        message=message,
        key=key,
        source=source,
        hint=hint,
    )


def _set(data: dict[str, Any], key: str, value: Any) -> None:
    node = data
    *parents, leaf = key.split(".")
    for part in parents:
        node = node.setdefault(part, {})
    node[leaf] = value


def env_layer(
    env: Mapping[str, str], model: type[Settings] = Settings
) -> tuple[Layer | None, list[ConfigIssue]]:
    """Build the ``env`` layer from ``CODEKAVACH_*`` variables.

    Returns the layer (or ``None`` when no settings variable is set) and the warnings about
    unknown process variables.

    Raises:
        ConfigError: CK-CFG-060 for every unknown or malformed settings variable.
    """
    errors: list[ConfigIssue] = []
    warnings: list[ConfigIssue] = []
    data: dict[str, Any] = {}
    sources: dict[str, str] = {}
    for name in sorted(env):
        if not name.startswith(ENV_PREFIX):
            continue
        raw = env[name]
        if ENV_NESTED_DELIMITER not in name:
            if name not in RESERVED_ENV and not PROVIDER_KEY_VARIABLE.fullmatch(name):
                hint = _hint(name, sorted(RESERVED_ENV)) or _hint(name, _known_variables())
                hint = f"{hint} {SETTINGS_FORM_HINT}" if hint else SETTINGS_FORM_HINT
                warnings.append(
                    _issue("warning", "unknown CodeKavach process variable", source=name, hint=hint)
                )
            continue
        if raw == "":
            continue
        segments = name[len(ENV_PREFIX) :].split(ENV_NESTED_DELIMITER)
        if any(not segment for segment in segments):
            errors.append(_issue("error", "malformed settings variable", source=name))
            continue
        key = ".".join(segment.lower() for segment in segments)
        ref = resolve_field(model, key)
        if ref is None:
            errors.append(
                _issue(
                    "error",
                    "unknown settings variable",
                    source=name,
                    hint=_hint(name, _known_variables()),
                )
            )
            continue
        try:
            value = coerce_env_value(raw, ref.annotation)
        except _CoercionError as exc:
            errors.append(_issue("error", f"expected {exc}", source=name, key=key))
            continue
        _set(data, key, value)
        sources[key] = name
    if errors:
        raise ConfigError(errors)
    if not data:
        return None, warnings
    layer = Layer(
        name="env",
        source=_ENV_LAYER_SOURCE,
        data=data,
        key_sources=MappingProxyType(sources),
    )
    return layer, warnings
