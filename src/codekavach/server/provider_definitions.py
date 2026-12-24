"""Providers that a server operator adds on the dashboard (ADR-0031).

Owning epic: E32.

A definition is one ``llm.providers.<id>`` entry, kept in the server's database and applied to
every scan, review and test as a configuration override (``ServerState.provider_overrides``). It
is for every organisation, so only a server operator writes one; each organisation can save a key
of its own for it.

**Where payloads may go stays the machine's decision.** A definition cannot widen
``privacy.egress.provider_host_allowlist``: its host must be on that list, or be the unchanged
host of a hosted preset. That holds for an address on this machine too, which the configuration
file permits without an entry, because here the address comes from a web form (CWE-918). The
transport checks the addresses the name resolves to again before each request.

**A key goes to one host only.** The key reference must be one the server allows
(``key_refs``), or the variable that belongs to this id alone. A definition for another host than
the vendor's never falls back to the vendor's variable: ``ANTHROPIC_API_KEY`` is not sent to a
gateway because the gateway speaks the same protocol. When the host of a definition changes, or
the definition is deleted, the keys that organisations saved for it are deleted.
"""

import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Final

from sqlalchemy import select

from codekavach.config import ConfigError
from codekavach.config.endpoints import ALLOWLIST_KEY, endpoint_hint, endpoint_problem, host_allowed
from codekavach.config.models.llm import (
    BAD_URL,
    BUILTIN_PROVIDERS,
    PRESETS,
    ProviderKind,
    ProviderSettings,
    key_ref_or_file,
)
from codekavach.core.log import get_logger
from codekavach.server.db.models import ProviderConfig, SettingRow
from codekavach.server.errors import ApiError, not_found
from codekavach.server.key_refs import (
    KeyRefNotAllowedError,
    check_provider_key_ref,
    documented_refs,
)
from codekavach.server.provider_keys import KEYED_KINDS, load_server_settings
from codekavach.server.schemas import ProviderDefinitionBody

if TYPE_CHECKING:
    from codekavach.config import Settings
    from codekavach.server.state import ServerState

_log = get_logger("codekavach.server.provider_definitions")
STORE_KEY: Final = "provider_definitions"
NO_KEY: Final = "none"
_ID: Final = re.compile(r"[a-z][a-z0-9]*(?:_[a-z0-9]+)*")
_ROUTES: Final = frozenset({"checks", "definitions", "keys", "selection", "usage", "none"})
# What each request protocol is in the configuration, by the names of ``registry.wire_format``.
WIRES: Final[Mapping[str, tuple[ProviderKind, Mapping[str, str]]]] = {
    "openai-chat": (ProviderKind.OPENAI_COMPATIBLE, {}),
    "openai-responses": (ProviderKind.OPENAI_COMPATIBLE, {"wire_api": "responses"}),
    "anthropic-messages": (ProviderKind.ANTHROPIC, {}),
    "gemini-generate-content": (ProviderKind.GEMINI, {}),
    "ollama-chat": (ProviderKind.OLLAMA, {}),
    "azure-openai": (ProviderKind.AZURE_OPENAI, {}),
}
# Protocols that a server may answer without a key.
KEYLESS_WIRES: Final = frozenset({"openai-chat", "openai-responses", "ollama-chat"})


def hosted_presets() -> dict[str, ProviderSettings]:
    """The presets a definition may start from: a vendor's own endpoint, asked over HTTP."""
    found = {}
    for name, preset in PRESETS.items():
        if preset.kind.value in KEYED_KINDS:
            entry = ProviderSettings.model_validate({"preset": name})
            if entry.is_remote:
                found[name] = entry
    return found


def own_variable(provider_id: str) -> str:
    """The variable that holds the server's key for this provider and for no other."""
    return f"CODEKAVACH_PROVIDER_{provider_id.upper()}_API_KEY"


def _stored(state: "ServerState") -> dict[str, dict[str, Any]]:
    with state.db.transaction() as session:
        row = session.get(SettingRow, STORE_KEY)
        return {str(name): dict(item) for name, item in (row.value if row else {}).items()}


def _keep(state: "ServerState", provider_id: str, record: dict[str, Any] | None) -> None:
    with state.db.transaction() as session:
        row = session.get(SettingRow, STORE_KEY)
        values = dict(row.value) if row is not None else {}
        if record is None:
            values.pop(provider_id, None)
        else:
            values[provider_id] = record
        if row is None:
            session.add(SettingRow(key=STORE_KEY, value=values))
        else:
            row.value = values


def _key_reference(provider_id: str, body: ProviderDefinitionBody) -> str | None:
    if body.key == NO_KEY:
        return None
    if body.key is not None:
        return body.key
    if body.preset is not None:  # the vendor's documented variable, for the vendor's own host
        return None
    return key_ref_or_file(f"env:{own_variable(provider_id)}")


# Fields that a definition and a configuration entry share, by the kind of definition.
_SHARED: Final = ("enabled", "model", "trust_tier", "zero_retention", "terms",
                  "price_input_per_mtok", "price_output_per_mtok")  # fmt: skip
_AT_AN_ADDRESS: Final = ("allow_insecure_http", "azure_deployment", "api_version")


def entry_of(provider_id: str, body: ProviderDefinitionBody) -> dict[str, Any]:
    """The configuration entry of a definition; every key that decides where a key goes is set."""
    fields = body.model_dump(mode="json", exclude_none=True)
    entry: dict[str, Any] = {name: fields[name] for name in _SHARED if name in fields}
    options: dict[str, Any] = {}
    if body.max_output_tokens is not None:
        options["max_output_tokens"] = body.max_output_tokens
    if body.preset is not None:
        entry["preset"] = body.preset
    else:
        kind, fixed = WIRES[str(body.wire)]
        options.update(fixed)
        entry |= {name: fields[name] for name in _AT_AN_ADDRESS if name in fields}
        entry |= {"kind": kind.value, "base_url": body.endpoint}
    if options:
        entry["options"] = options
    reference = _key_reference(provider_id, body)
    return entry if reference is None else {**entry, "api_key": reference}


def entries(state: "ServerState") -> dict[str, dict[str, Any]]:
    """The configuration entries of the usable definitions, for ``provider_overrides``.

    One incomplete entry makes the whole configuration invalid, and no scan of any organisation
    would start, so a definition that this release cannot use is left out and logged. So is one
    whose id the operator has since given to a provider in the configuration file: merged, the key
    of the one could go to the host of the other.
    """
    stored = _stored(state)
    if not stored:
        return {}
    taken = _operator_providers(state)
    found = {}
    for provider_id, record in stored.items():
        try:
            entry = entry_of(provider_id, ProviderDefinitionBody.model_validate(record["body"]))
            ProviderSettings.model_validate(entry).check(provider_id)
        except (KeyError, ValueError):
            _log.warning("provider_definition_not_usable", provider=provider_id[:64])
            continue
        if provider_id in taken:
            _log.warning("provider_definition_replaced", provider=provider_id[:64])
            continue
        found[provider_id] = entry
    return found


def _operator_providers(state: "ServerState") -> frozenset[str]:
    """The ids that the server's own configuration defines."""
    try:
        configured = load_server_settings(state, {}).llm.providers
    except ConfigError:
        return frozenset()  # reported by the routes that need the configuration
    return frozenset(configured)


def described(state: "ServerState") -> list[dict[str, Any]]:
    """Every definition as its form shows it, by id, with whether it is in use."""
    usable = entries(state)
    return [
        {
            "id": provider_id,
            **record.get("body", {}),
            "in_use": provider_id in usable,
            "key_variable": own_variable(provider_id),
            "updated_at": record.get("updated_at"),
            "updated_by": record.get("updated_by"),
        }
        for provider_id, record in sorted(_stored(state).items())
    ]


def options(state: "ServerState") -> dict[str, Any]:
    """What the form offers: presets, protocols and the hosts the server may send to."""
    settings = load_server_settings(state, {})
    return {
        "presets": [
            {
                "id": name,
                "name": PRESETS[name].description or name,
                "endpoint": provider.endpoint,
                "model": provider.model,
                "key_refs": [ref for ref in documented_refs(name) if ref.startswith("env:")],
            }
            for name, provider in hosted_presets().items()
        ],
        "wires": [{"id": name, "keyless": name in KEYLESS_WIRES} for name in WIRES],
        "allowed_hosts": list(settings.privacy.egress.provider_host_allowlist),
        "allowlist_key": ALLOWLIST_KEY,
        "key_refs": list(state.config.provider_key_refs),
    }


def _check_not_replaced(state: "ServerState", provider_id: str) -> None:
    if provider_id in _operator_providers(state):
        raise ApiError(409, "provider_exists", f"the id {provider_id} belongs to a provider in the "
                       "server's configuration, which is used instead")  # fmt: skip


def _check_id(state: "ServerState", provider_id: str) -> None:
    if len(provider_id) > 32 or not _ID.fullmatch(provider_id) or provider_id == "auto":
        raise ApiError(400, "invalid_provider_id", "a provider id is up to 32 lower-case letters, "
                       "digits and single underscores, and starts with a letter")  # fmt: skip
    # The name of a preset brings the documented key variables of its vendor with it.
    reserved = {*PRESETS, *BUILTIN_PROVIDERS, *(kind.value for kind in ProviderKind), *_ROUTES}
    if provider_id in reserved:
        raise ApiError(409, "provider_exists", f"the id {provider_id} belongs to a built-in "
                       "provider: choose another")  # fmt: skip


def _given(body: ProviderDefinitionBody) -> set[str]:
    """The fields that say something: neither unset nor their default."""
    return set(body.model_dump(exclude_none=True, exclude_defaults=True))


def _check_shape(body: ProviderDefinitionBody) -> None:
    if (body.preset is None) == (body.wire is None):
        raise ApiError(400, "invalid_provider", "name either a preset or a request protocol")
    if len({"price_input_per_mtok", "price_output_per_mtok"} & _given(body)) == 1:
        raise ApiError(400, "invalid_provider", "give both prices, or neither")
    if body.preset is not None:
        if body.preset not in hosted_presets():
            raise ApiError(400, "invalid_provider", "no hosted service of that name is known",
                           hint="GET /providers/definitions/options")  # fmt: skip
        if {"endpoint", *_AT_AN_ADDRESS} & _given(body):
            raise ApiError(400, "invalid_provider", "a hosted service keeps its own address: "
                           "choose a request protocol to name another")  # fmt: skip
        if body.trust_tier != "public":
            raise ApiError(400, "invalid_provider", "a hosted service is public: only a server of "
                           "your own can be private or local")  # fmt: skip
        if body.key == NO_KEY:
            raise ApiError(400, "key_required", "this service needs an API key")
        return
    if body.endpoint is None:
        raise ApiError(400, "endpoint_required", "name the address of the service")
    if re.search(r"[?#\\\s]|[^!-~]", body.endpoint):
        raise ApiError(400, "endpoint_not_allowed", "the address is https://host/path, without a "
                       "query, a fragment or blanks")  # fmt: skip
    if body.key == NO_KEY and body.wire not in KEYLESS_WIRES:
        raise ApiError(400, "key_required", "this request protocol needs an API key")


def _check_endpoint(provider_id: str, provider: ProviderSettings, settings: "Settings") -> None:
    allowlist = settings.privacy.egress.provider_host_allowlist
    problem = endpoint_problem(provider, allowlist)
    if problem is not None:
        hint = endpoint_hint(problem, provider_id, provider)
        raise ApiError(400, "endpoint_not_allowed", f"this server may not send to {provider.host}",
                       hint=hint)  # fmt: skip
    if provider.host != provider.preset_host and not host_allowed(provider.host, allowlist):
        # ``endpoint_problem`` lets a file name an address on this machine; a web form may not.
        raise ApiError(400, "endpoint_not_allowed", f"this server may not send to {provider.host}",
                       hint=f'add "{provider.host}" to {ALLOWLIST_KEY} in the server\'s '
                       "configuration")  # fmt: skip


def _check_key(state: "ServerState", provider_id: str, body: ProviderDefinitionBody) -> None:
    if body.key in {None, NO_KEY, f"env:{own_variable(provider_id)}"}:
        return
    if body.key in documented_refs(body.preset or ""):
        return
    try:
        check_provider_key_ref(str(body.key), provider_id, state.config)
    except KeyRefNotAllowedError as error:
        raise ApiError(400, "key_ref_not_allowed", str(error),
                       hint=f"set {own_variable(provider_id)} on the server, or save a key for "
                       "your organisation") from None  # fmt: skip
    except ValueError:
        raise ApiError(400, "key_not_reference", "a key is named by an env:, file: or keyring: "
                       "reference, never written here") from None  # fmt: skip


def _checked(state: "ServerState", provider_id: str, body: ProviderDefinitionBody) -> Any:
    """The provider that ``body`` describes, once every rule above holds."""
    _check_shape(body)
    _check_key(state, provider_id, body)
    entry = entry_of(provider_id, body)
    base = state.provider_overrides()
    base["llm"]["providers"][provider_id] = entry
    try:
        provider = ProviderSettings.model_validate(entry)
        provider.check(provider_id)
        _check_endpoint(provider_id, provider, load_server_settings(state, {}))
        load_server_settings(state, base)  # with the organisation policy and every other rule
    except (ConfigError, ValueError) as error:
        code = "endpoint_not_allowed" if BAD_URL in str(error) else "invalid_provider"
        raise ApiError(400, code, _reason(error)) from None
    return provider


def _reason(error: Exception) -> str:
    if isinstance(error, ConfigError):
        return error.issues[0].message if error.issues else "the configuration would be invalid"
    details = getattr(error, "errors", None)
    text = str(details()[0]["msg"]) if callable(details) else str(error)
    return re.sub(r"^(?:Value error, )?(?:CK-CFG-\d+:?\s*)?", "", text)


def _host(record: Mapping[str, Any] | None) -> str | None:
    if record is None:
        return None
    try:
        body = ProviderDefinitionBody.model_validate(record.get("body"))
        entry = ProviderSettings.model_validate(entry_of("p", body))
    except ValueError:
        return None
    return f"{entry.kind.value} {entry.endpoint}"


def _forget_keys(state: "ServerState", provider_id: str) -> int:
    """Delete the keys every organisation saved for ``provider_id``; how many there were."""
    with state.db.transaction() as session:
        rows = session.scalars(
            select(ProviderConfig).where(ProviderConfig.provider_id == provider_id)
        ).all()
        for row in rows:
            session.delete(row)
        return len(rows)


def _check_not_local_review(state: "ServerState", provider_id: str) -> None:
    if state.get_settings().get("local_provider") == provider_id:
        raise ApiError(409, "provider_in_use", "this model reviews the code that may not leave: "
                       "choose another in the server settings first")  # fmt: skip


def save(
    state: "ServerState", provider_id: str, body: ProviderDefinitionBody, *, by: str, create: bool
) -> int:
    """Store a definition; the number of saved keys deleted because its address changed.

    Raises:
        ApiError: the definition is not allowed, exists already, or is not there to change.
    """
    before = _stored(state).get(provider_id)
    if create:
        _check_id(state, provider_id)
        if before is not None:
            raise ApiError(409, "provider_exists", f"there is a provider {provider_id} already")
    elif before is None:
        raise not_found("provider definition")
    _check_not_replaced(state, provider_id)
    if not body.enabled and state.get_settings().get("default_provider") == provider_id:
        raise ApiError(409, "provider_in_use", "this is the server's default provider: choose "
                       "another default first")  # fmt: skip
    if not body.enabled:
        _check_not_local_review(state, provider_id)
    _checked(state, provider_id, body)
    record = {
        "body": body.model_dump(mode="json", exclude_none=True),
        "updated_at": datetime.now(UTC).isoformat(),
        "updated_by": by,
    }
    # Keys go first: were this to stop half-way, no key is left for an address nobody chose it for.
    moved = create or _host(before) != _host(record)
    dropped = _forget_keys(state, provider_id) if moved else 0
    _keep(state, provider_id, record)
    return dropped


def delete(state: "ServerState", provider_id: str) -> int:
    """Delete a definition and the keys saved for it; the number of those keys.

    Raises:
        ApiError: there is no such definition, or it is the server's default provider.
    """
    if provider_id not in _stored(state):
        raise not_found("provider definition")
    if state.get_settings().get("default_provider") == provider_id:
        raise ApiError(409, "provider_in_use", "this is the server's default provider: choose "
                       "another default first")  # fmt: skip
    _check_not_local_review(state, provider_id)
    # The keys of a provider that the configuration file defines by now are not this definition's.
    kept = provider_id in _operator_providers(state)
    dropped = 0 if kept else _forget_keys(state, provider_id)
    _keep(state, provider_id, None)
    return dropped
