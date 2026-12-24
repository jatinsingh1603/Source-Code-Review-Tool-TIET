"""LLM providers as the server sees them: configured providers, adapters and a probe.

Owning epic: E32.

The list comes from the configuration (``llm.providers``, including presets added by E22) and the
adapter registry, discovered at run time so new adapters appear without a change here. Keys are
shown only as references and their availability (``configured``), never as values. ``test``
calls the provider probe of ``codekavach.llm.providers``; the probe, not the server, decides
whether a request leaves the machine, and it does so through the egress transport (I1).
"""

import inspect
import time
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from codekavach.core.log import get_logger

if TYPE_CHECKING:
    from codekavach.config import Settings
    from codekavach.config.models.llm import LLMSettings, ProviderSettings

_log = get_logger("codekavach.server.providers")

NAMES: Final = {
    "mock": "Mock (offline)",
    "replay": "Replay (recorded answers)",
    "agentrouter": "AgentRouter (OpenAI Responses)",
    "agentrouter_claude": "AgentRouter through Claude Code",
    "agentrouter_codex": "AgentRouter through Codex CLI",
    "openai": "OpenAI",
    "anthropic": "Anthropic",
    "gemini": "Google Gemini",
    "xai": "xAI",
    "openrouter": "OpenRouter",
    "groq": "Groq",
    "together": "Together AI",
    "fireworks": "Fireworks AI",
    "deepseek": "DeepSeek",
    "model_studio": "Alibaba Cloud Model Studio",
    "zai": "Z.ai",
    "moonshot": "Moonshot AI",
    "sglang": "SGLang",
    "llama_cpp": "llama.cpp",
    "localai": "LocalAI",
    "lmstudio": "LM Studio",
    "vllm": "vLLM",
    "ollama": "Ollama",
}


# Labels of ``codekavach.llm.providers.registry.wire_format`` values.
WIRE: Final = {
    "anthropic-messages": "Anthropic Messages API",
    "openai-responses": "OpenAI Responses API",
    "openai-chat": "OpenAI-compatible Chat Completions",
    "gemini-generate-content": "Google Gemini generateContent",
    "bedrock-converse": "Amazon Bedrock Converse",
    "ollama-chat": "Ollama /api/chat",
    "none": "in process (no network)",
    "subprocess": "a command on the server",
    "plugin": "an adapter plugin",
}


def key_state(ref: str) -> str:
    """``set``, ``not-set``, ``backend-unavailable`` or ``error`` (never the value)."""
    try:
        from codekavach.config import keys  # noqa: PLC0415

        return str(keys.secret_status(ref, project_root=None).state)
    except Exception:  # noqa: BLE001 - an unknown state is reported as an error
        return "error"


def _secret_state(ref: str, settings: "Settings") -> bool:
    return key_state(ref) == "set"


def wire_label(provider: "ProviderSettings") -> str:
    """The request protocol of the adapter this provider is served by, in words."""
    from codekavach.llm.providers.registry import wire_format  # noqa: PLC0415

    found = wire_format(provider)
    return WIRE.get(found, found)


def offered_models(provider: "ProviderSettings", default: str | None) -> list[str]:
    """The default model, then those of ``options.models`` (comma-separated), each once.

    A provider option holds one value, not a list, so several models are one string.
    """
    listed = str(provider.options.get("models", "")).split(",")
    names = [default or "", *(name.strip() for name in listed)]
    return list(dict.fromkeys(name for name in names if name))


def _adapters(settings: "Settings") -> dict[str, Any]:
    try:
        from codekavach.core.plugins.registry import registry_from_environment  # noqa: PLC0415

        return dict(registry_from_environment(settings).providers())
    except Exception as error:  # noqa: BLE001 - no registry means no adapters, not a crash
        _log.info("server_provider_registry_unavailable", error_type=type(error).__name__)
        return {}


def _capabilities(adapter: Any) -> dict[str, Any]:
    source = getattr(adapter, "capabilities", None)
    result: dict[str, Any] = {}
    for name in ("structured_output", "tool_calling", "context_window", "local"):
        value = getattr(source, name, None)
        result[name] = value if name == "context_window" else bool(value)
    return result


def _prices(provider: "ProviderSettings") -> dict[str, float] | None:
    """The operator's rate card, in US dollars per million tokens."""
    found = provider.prices
    return None if found is None else {"input_per_mtok": found[0], "output_per_mtok": found[1]}


def _endpoint_hint(
    provider_id: str, provider: "ProviderSettings", settings: "Settings"
) -> str | None:
    from codekavach.config.endpoints import endpoint_hint, endpoint_problem  # noqa: PLC0415
    from codekavach.config.validate import COMMAND_HINT  # noqa: PLC0415

    if not settings.llm.permits_command(provider):
        return COMMAND_HINT
    problem = endpoint_problem(provider, settings.privacy.egress.provider_host_allowlist)
    return endpoint_hint(problem, provider_id, provider) if problem is not None else None


def _probe_hint(code: str, provider_id: str, settings: "Settings") -> str | None:
    """What to do about a failed probe, in the words of ``codekavach providers test``."""
    from codekavach.cli.providers import REASON_HINTS, probe_hint  # noqa: PLC0415

    return probe_hint(code, provider_id, settings) if code in REASON_HINTS else None


def list_providers(
    settings: "Settings", default: str | None, sealed: Mapping[str, str] | None = None
) -> list[dict[str, Any]]:
    """One row per configured provider, then each built-in one that is not enabled yet.

    Such a row has ``configured`` false and a ``hint`` naming the variables to set; the ``hint`` of
    a provider whose endpoint the egress settings refuse, or that runs a command while commands are
    not allowed, names what to change there. ``sealed``
    tells for which providers the organisation saved a key of its own: ``set``, or ``error`` when
    it does not open. Such a provider uses that key only, so no reference is listed for it.
    """
    from codekavach.config import keys  # noqa: PLC0415
    from codekavach.config.models.llm import (  # noqa: PLC0415
        BUILTIN_PROVIDERS,
        builtin_hint,
        builtin_provider,
    )
    from codekavach.config.provider_terms import describe_provider  # noqa: PLC0415

    adapters = _adapters(settings)
    rows = []
    enabled = settings.llm.providers
    missing = {name: builtin_provider(name) for name in BUILTIN_PROVIDERS if name not in enabled}
    for provider_id, provider in {**enabled, **missing}.items():
        kind = str(getattr(provider.kind, "value", provider.kind))
        own_key = (sealed or {}).get(provider_id)
        refs = [] if own_key else list(keys.provider_key_refs(provider))
        states: list[dict[str, Any]] = []
        for ref in refs:
            found = key_state(ref)
            states.append({"ref": ref, "state": found, "present": found == "set"})
        has_key = own_key == "set" if own_key else not refs or any(i["present"] for i in states)
        configured = provider_id in enabled and provider.enabled and has_key
        model = provider.model or settings.llm.model
        adapter = adapters.get(provider.adapter_name)
        note, terms = describe_provider(provider_id, provider, settings)
        rows.append(
            {
                "id": provider_id,
                "name": NAMES.get(provider_id, provider_id),
                "kind": kind,
                "models": offered_models(provider, model),
                "default_model": model,
                "local": not provider.is_remote,
                "configured": configured,
                "enabled": provider.enabled,
                "host": provider.host,
                "key_refs": refs,
                "key_ref_status": states,
                "sealed_key": own_key,
                "wire": wire_label(provider),
                "endpoint": provider.endpoint,
                "hint": builtin_hint(provider_id)
                if provider_id in missing
                else _endpoint_hint(provider_id, provider, settings),
                "preset": provider.preset,
                "adapter": adapter is not None,
                "default": provider_id == default,
                "trust_tier": str(provider.effective_trust_tier.value),
                "min_level": str(settings.privacy.floor_for_tier(
                    provider.effective_trust_tier).value),
                "capabilities": _capabilities(adapter),
                "zero_retention": provider.retains_nothing,
                "prices": _prices(provider),
                "retention_note": note,
                "terms": terms,
                "review_limit": settings.llm.effective_review_limit(provider),
            }
        )  # fmt: skip
    return rows


def _reason(llm: "LLMSettings", provider_id: str) -> str | None:
    """Why a scan that names ``provider_id`` could not use it, or ``None`` when it can."""
    from codekavach.config.models.llm import key_available  # noqa: PLC0415

    provider = llm.providers.get(provider_id)
    if provider is None:
        return "provider_not_configured"
    rules = (
        (not provider.enabled, "disabled"),
        (not llm.permits_command(provider), "command_providers_not_allowed"),
        (provider.is_remote and not llm.allow_remote, "remote_not_allowed"),
        (
            llm.require_zero_retention and not provider.retains_nothing,
            "zero_retention_required",
        ),
        (not key_available(provider), "no_key_available"),
    )
    return next((reason for applies, reason in rules if applies), None)


def _local(settings: "Settings") -> dict[str, Any] | None:
    """The model on the client's own network that reviews what may not leave, if there is one."""
    own = settings.llm.local_review()
    if own is None:
        return None
    return {"provider": own[0], "name": NAMES.get(own[0], own[0]), "model": own[1].model,
            "routing": settings.llm.routing.value}  # fmt: skip


def _judges(settings: "Settings", default: str | None) -> list[dict[str, Any]]:
    """The further providers that judge each finding too, and so receive the same payloads."""
    from codekavach.config.models.llm import AUTO  # noqa: PLC0415

    llm = settings.llm.model_copy(update={"default_provider": default or AUTO})
    return [{"provider": name, "name": NAMES.get(name, name), "model": provider.model,
             "host": provider.host, "local": not provider.is_remote}
            for name, provider in llm.panel()]  # fmt: skip


def selection(settings: "Settings", default: str | None) -> dict[str, Any]:
    """Which provider a scan uses, worked out by the same code that chooses it for a scan.

    ``default`` is what a scan uses that names no provider. ``auto`` lists the providers it tries,
    in order, each ``chosen``, ``usable`` or ``skipped`` with a reason code; ``fallback`` says why
    it ends at the offline provider when none can be used.
    """
    from codekavach.config.models.llm import (  # noqa: PLC0415
        AUTO,
        BUILTIN_PROVIDERS,
        MOCK,
    )

    llm = settings.llm.model_copy(update={"default_provider": AUTO})
    chosen, _provider, fallback = llm.select_provider()
    skipped = dict(llm.passed_over())
    tried = []
    for provider_id, provider in llm.providers.items():
        kind = provider.kind.value
        implicit = provider_id in BUILTIN_PROVIDERS and provider.preset == provider_id
        if kind in {"mock", "replay"} or not provider.enabled or implicit:
            continue
        reason = skipped.get(provider_id)
        state = "chosen" if provider_id == chosen else "skipped" if reason else "usable"
        tried.append({"provider": provider_id, "name": NAMES.get(provider_id, provider_id),
                      "state": state, "reason": reason})  # fmt: skip
    named = default or MOCK
    return {
        "default": {
            "provider": named,
            "name": NAMES.get(named, named),
            "reason": fallback if named == AUTO else _reason(llm, named),
        },
        "auto": {"provider": chosen, "name": NAMES.get(chosen, chosen), "fallback": fallback,
                 "tried": tried},
        "local": _local(settings),
        "judges": _judges(settings, default),
        "allow_remote": llm.allow_remote,
        "require_zero_retention": llm.require_zero_retention,
    }  # fmt: skip


def test_provider(
    provider_id: str,
    settings: "Settings",
    model: str | None,
    state_dir: Path | None = None,
    ledger_id: str | None = None,
) -> dict[str, Any]:
    """Probe ``provider_id``: ``{ok, latency_ms, model, message, hint}``.

    The ledger entries of the probe are written under ``ledger_id`` when one is given.
    """
    provider = settings.llm.providers.get(provider_id)
    if provider is None:
        return {"ok": False, "latency_ms": 0, "model": model, "message": "provider_not_configured"}
    chosen = model or provider.model or settings.llm.model
    try:
        from codekavach.llm import providers as llm_providers  # noqa: PLC0415

        probe = llm_providers.probe_provider
    except ImportError:
        return {"ok": False, "latency_ms": 0, "model": chosen, "message": "backend_unavailable"}
    offered: dict[str, Any] = {"model": chosen, "timeout": 60.0, "structured": False}
    if ledger_id is not None:
        offered["scan_id"] = ledger_id
    if state_dir is not None:
        state_dir.mkdir(parents=True, exist_ok=True)
        offered["state_dir"] = state_dir
    try:
        from codekavach.core.pipeline.context import ConsentDecision  # noqa: PLC0415

        offered["consent"] = ConsentDecision(granted=True, source="flag")
    except ImportError:
        pass
    parameters = inspect.signature(probe).parameters
    open_ended = any(item.kind is item.VAR_KEYWORD for item in parameters.values())
    kwargs = {name: value for name, value in offered.items() if open_ended or name in parameters}
    started = time.perf_counter()
    try:
        result = probe(provider_id, settings, **kwargs)
    except Exception as error:  # noqa: BLE001 - a failed probe is a result, not a crash
        return {
            "ok": False,
            "latency_ms": int((time.perf_counter() - started) * 1000),
            "model": chosen,
            "message": f"probe_failed: {type(error).__name__}",
        }
    latency = getattr(result, "latency_ms", None)
    if not isinstance(latency, int | float):
        latency = (time.perf_counter() - started) * 1000
    message = (
        getattr(result, "message", None)
        or getattr(result, "reason_code", None)
        or getattr(result, "reason", None)
        or ("ok" if getattr(result, "ok", False) else "failed")
    )
    network = getattr(result, "network", None)
    extra = {
        name: getattr(result, name)
        for name in ("prompt_tokens", "completion_tokens", "structured_output", "ledger_seq")
        if getattr(result, name, None) is not None
    }
    ok = getattr(result, "ok", False) is True
    return {
        **extra,
        "ok": ok,
        "latency_ms": int(latency),
        "model": getattr(result, "model", None) or chosen,
        "message": str(message),
        "hint": None if ok else _probe_hint(str(message), provider_id, settings),
        "network": network,
    }
