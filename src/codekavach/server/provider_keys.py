"""Provider keys an organisation saved on the server, put to use for its own requests only.

Owning epic: E32.

``PUT /providers/{id}/key`` seals a key with the organisation's data key (``db.secrets``). This
module is the only place that opens one. ``opened`` opens the keys of one organisation for the
length of a ``with`` block and hands out configuration overrides that name each value by a
``memory:`` reference (``config.keys.held_secret``): the key itself is never in the overrides, in
``settings.json``, in an environment variable or in a child process's arguments. A scan, an
on-demand review and a provider test each open the keys of the organisation they act for, so one
organisation's request can never carry another's key.

**Precedence.** An organisation's own key wins over the key references and variables of the
server (``provider_key_refs``, ``OPENAI_API_KEY``), which are the operator's. A sealed key that
does not open (the server key was changed) counts as missing: the request fails closed and does
not fall back to the operator's key.

**Destination.** A key is stored for a provider the server knows: one from the server's
configuration, or a built-in preset. The kind and the address of that provider are pinned in the
overrides, so a configuration file of the scanned project cannot send the key elsewhere.
"""

from collections.abc import Iterator, Mapping
from contextlib import ExitStack, contextmanager
from typing import TYPE_CHECKING, Any, Final

from sqlalchemy import select
from sqlalchemy.orm import Session

from codekavach.config.keys import held_secret
from codekavach.core.log import get_logger
from codekavach.server.db.models import ProviderConfig, Tenant
from codekavach.server.db.secrets import SealError, open_provider_key
from codekavach.server.db.tenancy import DEFAULT_TENANT
from codekavach.server.errors import ApiError
from codekavach.server.results import scan_env

if TYPE_CHECKING:
    from codekavach.config import Settings
    from codekavach.config.models.llm import ProviderSettings
    from codekavach.server.state import ServerState

_log = get_logger("codekavach.server.provider_keys")

# The kinds whose adapter sends an API key. The others run here, or sign with cloud credentials.
KEYED_KINDS: Final = frozenset(
    {
        "anthropic",
        "openai",
        "gemini",
        "xai",
        "azure-openai",
        "openai-compatible",
        "litellm",
        "vertex",
    }
)


def load_server_settings(state: "ServerState", overrides: Mapping[str, Any]) -> "Settings":
    """The settings of the server without any project, with ``overrides`` applied."""
    from codekavach.config import load_settings  # noqa: PLC0415

    return load_settings(
        target=None,
        env=scan_env(state.config.home_dir, state.passphrase_env),
        cli_overrides=dict(overrides) or None,
    ).settings


def key_targets(settings: "Settings") -> "dict[str, ProviderSettings]":
    """The providers a key can be saved for: the configured ones that take a key, then presets."""
    from codekavach.config.models.llm import PRESETS, ProviderSettings  # noqa: PLC0415

    configured = settings.llm.providers
    found = {
        name: provider
        for name, provider in configured.items()
        if provider.kind.value in KEYED_KINDS
    }
    for name, preset in PRESETS.items():
        # A preset for a server on this machine needs the operator to configure it first.
        if name not in configured and preset.kind.value in KEYED_KINDS:
            entry = ProviderSettings.model_validate({"preset": name})
            if entry.is_remote:
                found[name] = entry
    return found


def _rows(state: "ServerState", tenant_id: str | None) -> list[tuple[str, str | None]]:
    """Provider id and chosen model of each sealed key (of every organisation with ``None``)."""
    query = select(ProviderConfig).where(ProviderConfig.sealed_key.is_not(None))
    if tenant_id is not None:
        query = query.where(ProviderConfig.tenant_id == tenant_id)
    with state.db.transaction() as session:
        return [
            (row.provider_id, str(model) if (model := (row.options or {}).get("model")) else None)
            for row in session.scalars(query.order_by(ProviderConfig.provider_id))
        ]


def _with_entries(overrides: Mapping[str, Any], entries: Mapping[str, Any]) -> dict[str, Any]:
    llm = dict(overrides.get("llm") or {})
    providers = {name: dict(entry) for name, entry in (llm.get("providers") or {}).items()}
    for name, entry in entries.items():
        providers.setdefault(name, {}).update(entry)
    return {**overrides, "llm": {**llm, "providers": providers}} if entries else dict(overrides)


def described(
    state: "ServerState", tenant_id: str | None, overrides: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """Overrides that add the providers ``tenant_id`` holds a key for; no key and no reference.

    Safe to store beside a scan. ``None`` covers every organisation, for the server's own question
    whether anything may be sent off this machine.
    """
    base = dict(state.provider_overrides() if overrides is None else overrides)
    rows = _rows(state, tenant_id)
    if not rows:
        return base
    settings = load_server_settings(state, state.provider_overrides())
    known, targets = settings.llm.providers, key_targets(settings)
    entries: dict[str, Any] = {}
    for provider_id, model in rows:
        target = targets.get(provider_id)
        if target is None:
            _log.warning("sealed_key_without_provider", provider=provider_id[:64])
            continue
        entry: dict[str, Any] = {}
        if provider_id not in known:
            entry["preset"] = provider_id
        else:
            entry["kind"] = target.kind.value
            if target.base_url is not None:
                entry["base_url"] = str(target.base_url)
        if model:
            entry["model"] = model
        entries[provider_id] = entry
    return _with_entries(base, entries)


def _open(state: "ServerState", tenant_id: str, provider_id: str) -> str | None:
    """The key, or ``None`` when it does not open with this server key."""
    try:
        with state.db.transaction() as session:
            tenant = session.get(Tenant, tenant_id)
            if tenant is None:
                return None
            return open_provider_key(
                session, tenant=tenant, provider_id=provider_id, server_key=state.server_key()
            )
    except SealError:
        _log.warning("sealed_key_not_opened", provider=provider_id[:64], tenant_id=tenant_id)
        return None


def states(state: "ServerState", tenant_id: str) -> dict[str, str]:
    """``set`` or ``error`` (it does not open) for each provider ``tenant_id`` holds a key for."""
    return {
        name: "set" if _open(state, tenant_id, name) else "error"
        for name, _model in _rows(state, tenant_id)
    }


def check_offered(state: "ServerState", tenant_id: str | None, provider_id: str) -> str:
    """``provider_id``, unless neither the operator nor the organisation chose that provider.

    Any preset works by its name on the command line, where the person who names it holds the key.
    Here the name comes from whoever may start a scan and the key from the server's environment, so
    a preset counts only when it is configured, the organisation saved a key for it, or an operator
    made it the server's default provider.

    Raises:
        ApiError: 400 ``provider_unknown``.
    """
    from codekavach.config import ConfigError  # noqa: PLC0415
    from codekavach.config.models.llm import AUTO, BUILTIN_PROVIDERS  # noqa: PLC0415

    default = state.get_settings().get("default_provider")
    if provider_id in {"", "none", AUTO, "mock", default, *BUILTIN_PROVIDERS}:
        return provider_id
    try:
        offered = load_server_settings(state, described(state, tenant_id or DEFAULT_TENANT))
    except ConfigError:
        return provider_id  # nothing runs on an invalid configuration; the job reports it
    if provider_id not in offered.llm.providers:
        raise ApiError(
            400,
            "provider_unknown",
            f"provider {provider_id} is not configured on this server",
            hint="GET /providers lists the ones you can use",
        )
    return provider_id


def holds_key(session: Session, tenant_id: str | None, provider_id: str) -> bool:
    """Whether the organisation saved a key of its own for the provider.

    Its scans then ask for the model saved with that key, or the provider's own default: the
    default model in the server settings is the operator's choice for the operator's key.
    """
    query = select(ProviderConfig.id).where(
        ProviderConfig.tenant_id == (tenant_id or DEFAULT_TENANT),
        ProviderConfig.provider_id == provider_id,
        ProviderConfig.sealed_key.is_not(None),
    )
    return session.scalars(query).first() is not None


@contextmanager
def opened(
    state: "ServerState", tenant_id: str | None, overrides: Mapping[str, Any]
) -> Iterator[dict[str, Any]]:
    """``overrides`` with the sealed keys of ``tenant_id`` in use until the block ends.

    A row written before organisations existed (``None``) belongs to the default one.
    """
    owner = tenant_id or DEFAULT_TENANT
    with ExitStack() as held:
        entries = {
            name: {"api_key": held.enter_context(held_secret(_open(state, owner, name)))}
            for name, _model in _rows(state, owner)
        }
        base = described(state, owner, overrides)
        usable = (base.get("llm") or {}).get("providers") or {}
        yield _with_entries(
            base, {name: entry for name, entry in entries.items() if name in usable}
        )
