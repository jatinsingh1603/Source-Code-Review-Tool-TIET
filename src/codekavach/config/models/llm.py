"""The ``[llm]`` section: request settings, budget and named providers.

Owning epic: E03.

Every provider has a trust tier that the privacy policy reads (ARCHITECTURE section 6.1). An
explicit ``trust_tier`` wins; otherwise the tier is derived from the kind and, for
``openai-compatible`` and ``litellm``, from the ``base_url`` host. Host classification uses
``ipaddress`` only and never resolves DNS, because configuration loading is offline (ADR D9).

Endpoint URLs decide where payloads and keys go, so ``base_url`` rejects embedded credentials
and plain ``http`` to hosts outside the machine or the private network unless
``allow_insecure_http`` is set; what else plain http needs is in ``codekavach.config.endpoints``.
Error messages name the provider id and the host, never the URL.

``default_provider = "auto"`` is resolved by E22: the first enabled provider in declaration
order, other than ``mock`` and ``replay``, that ``allow_remote`` permits and whose key resolves or
which needs none; failing that, ``mock``.
"""

import ipaddress
import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType
from typing import Annotated, Any, Final, Literal, Self
from urllib.parse import urlsplit

from pydantic import (
    AfterValidator,
    AnyHttpUrl,
    Field,
    TypeAdapter,
    field_validator,
    model_validator,
)

from codekavach.config.aws import aws_credentials, sso_login
from codekavach.config.command_clients import (
    CLAUDE_CODE,
    CLIENT_OPTION,
    CLIENTS,
    CODEX,
    MODEL_NAME,
    CommandClient,
    command_problem,
    variable_problem,
)
from codekavach.config.identity import (
    RULES,
    IdentityMethod,
    ProviderIdentity,
    problem_with,
)
from codekavach.config.keys import (
    KEY_REQUIRED_KINDS,
    SecretRef,
    effective_key_refs,
    secret_status,
)
from codekavach.config.models.base import (
    INVALID,
    SectionModel,
    bounds,
    in_range,
    restricted,
    volatile,
)
from codekavach.config.models.terms import ProviderTerms
from codekavach.core.models import TrustTier

UNKNOWN_PROVIDER = "[CK-CFG-030]"
MISSING_FIELD = "[CK-CFG-033]"
BAD_URL = "[CK-CFG-034]"
AUTO = "auto"
MOCK = "mock"
_HOST_NAME = re.compile(r"[a-z0-9]([a-z0-9_.-]{0,251}[a-z0-9])?\.?")
MAX_MODEL_LENGTH = 200
OLLAMA_DEFAULT_URL = "http://127.0.0.1:11434"

_ADAPTER_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_PROVIDER_ID = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
_LOCALHOST = frozenset({"localhost", "localhost."})
_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)


class ProviderKind(StrEnum):
    """The adapter kinds of ARCHITECTURE section 7."""

    ANTHROPIC = "anthropic"
    OPENAI = "openai"
    GEMINI = "gemini"
    XAI = "xai"
    BEDROCK = "bedrock"
    AZURE_OPENAI = "azure-openai"
    OLLAMA = "ollama"
    OPENAI_COMPATIBLE = "openai-compatible"
    LITELLM = "litellm"
    CLI_BRIDGE = "cli-bridge"
    MOCK = "mock"
    REPLAY = "replay"
    VERTEX = "vertex"
    CUSTOM = "custom"  # an adapter of another distribution (ADR-0037)


class ReviewMode(StrEnum):
    """How the per-candidate review is asked: one combined request, or one request per task."""

    COMBINED = "combined"
    SEPARATE = "separate"
    AUTO = "auto"


class RoutingMode(StrEnum):
    """Which findings the local model answers first, when ``llm.local_provider`` names one."""

    BY_LEVEL = "by_level"
    LOCAL_FIRST = "local_first"


class VerifyMode(StrEnum):
    """Whether an answer that matters and is not sure gets a second, adversarial look."""

    OFF = "off"
    AUTO = "auto"


class StructuredOutput(StrEnum):
    """How the shape of the answer is asked for (``llm.structured_output``)."""

    AUTO = "auto"
    JSON_SCHEMA = "json_schema"
    TOOL = "tool"
    FORCED_TOOL = "forced_tool"
    JSON_OBJECT = "json_object"
    PROMPT = "prompt"


class ReasoningEffort(StrEnum):
    """How much a reasoning model may think before it answers; not every vendor has every level."""

    NONE = "none"
    MINIMAL = "minimal"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    XHIGH = "xhigh"
    MAX = "max"


class TaskName(StrEnum):
    """The LLM tasks a scan may run."""

    TRIAGE = "triage"
    DISCOVER = "discover"
    EXPLAIN = "explain"
    REMEDIATE = "remediate"
    CLASSIFY = "classify"
    SUMMARISE = "summarise"
    AUTHZ = "authz"  # appended (E23-02): earlier members keep their positions; opt-in only


_ALWAYS_LOCAL = frozenset({ProviderKind.MOCK, ProviderKind.REPLAY})
# Local only on a loopback host: an Ollama server elsewhere is self-hosted, not local.
_HOST_DERIVED = frozenset({ProviderKind.OPENAI_COMPATIBLE, ProviderKind.OLLAMA})
_OFFLINE = frozenset({ProviderKind.MOCK, ProviderKind.REPLAY})
# Intermediaries: they pass payloads on to the vendors of the models behind them, so an address on
# this machine does not make them local. Only an explicit ``trust_tier`` does.
AGGREGATOR_KINDS: Final = frozenset({ProviderKind.LITELLM})
GUIDED_DECODING: Final = "guided_decoding"
PROMPT_CACHE: Final = "prompt_cache"
CACHE_SALT: Final = "cache_salt"
ANTHROPIC_HOST: Final = "api.anthropic.com"
_TWO_WIRE_FORMATS = frozenset(
    {
        ProviderKind.OPENAI,
        ProviderKind.OPENAI_COMPATIBLE,
        ProviderKind.LITELLM,
        ProviderKind.XAI,
        ProviderKind.AZURE_OPENAI,
    }
)
_REQUIRED_BY_KIND: dict[ProviderKind, tuple[str, ...]] = {
    ProviderKind.OPENAI_COMPATIBLE: ("base_url",),
    ProviderKind.AZURE_OPENAI: ("base_url",),
    ProviderKind.BEDROCK: ("region",),
    ProviderKind.REPLAY: ("cassette_dir",),
    ProviderKind.CLI_BRIDGE: ("command",),
    ProviderKind.CUSTOM: ("base_url", "adapter"),
}

# The fixed endpoint of each hosted vendor, used when an entry has no ``base_url``. The adapters
# read these too, so the host that is checked is the host that is contacted.
VENDOR_BASE_URLS: Final[Mapping[ProviderKind, str]] = MappingProxyType(
    {
        ProviderKind.ANTHROPIC: "https://api.anthropic.com",
        ProviderKind.OPENAI: "https://api.openai.com/v1",
        ProviderKind.GEMINI: "https://generativelanguage.googleapis.com/v1beta",
        ProviderKind.XAI: "https://api.x.ai/v1",
    }
)
# A region or location becomes part of a host name, so nothing but a region name may pass.
_REGION = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+){0,5}")
_VERTEX_HOST = "aiplatform.googleapis.com"

AGENTROUTER = "agentrouter"
_LOCAL_KEY: Final = "llm.local_provider"
_PANEL_KEY: Final = "llm.consensus_models"
MAX_CONSENSUS_MODELS: Final = 3
OPENROUTER_HOST: Final = "openrouter.ai"
COMMANDS_NOT_ALLOWED: Final = "command_providers_not_allowed"  # llm.allow_command_providers is off


@dataclass(frozen=True, slots=True)
class ProviderPreset:
    """Defaults a ``preset = "<name>"`` entry fills in; anything set explicitly wins.

    ``options`` may carry ``wire_api`` (``responses`` or ``chat``) and the other request options.
    """

    name: str
    kind: ProviderKind
    base_url: str | None
    model: str | None
    api_key: str | None = None
    options: Mapping[str, str | int | float | bool] = dataclass_field(default_factory=dict)
    description: str = ""
    command: tuple[str, ...] = ()  # the program of a cli-bridge preset


_JSON_MODE: Final[Mapping[str, str | int | float | bool]] = MappingProxyType(
    {"structured_mode": "json_object"}
)
# The model AgentRouter is asked for unless the entry or ``--model`` names one. The gateway decides
# which models a key may use, and its list changes.
AGENTROUTER_MODEL: Final = "deepseek-v4.1-flash"
# How many commands of a ``cli-bridge`` provider run at once unless ``options.concurrency`` says
# otherwise. Each is a program of its own that mostly waits for its vendor; a vendor client can take
# several hundred MB of memory, so the number is small.
COMMAND_CONCURRENCY: Final = 3
MAX_CONCURRENCY: Final = 16
_GATEWAY_PACE: Final[Mapping[str, str | int | float | bool]] = MappingProxyType(
    {
        # Slow: one combined review request per candidate, also with review_mode = "auto".
        "serial": True,
        # An answer can take minutes, and the gateway keeps working on a request that is abandoned.
        "timeout_seconds": 300,
        # Measured on 2026-12-24 with AGENTROUTER_MODEL: 12 requests, one after another, in 349 s.
        # Used for the time estimate until a scan has measured its own (llm.preflight).
        "seconds_per_request": 29,
    }
)

PRESETS: Mapping[str, ProviderPreset] = MappingProxyType(
    {
        AGENTROUTER: ProviderPreset(
            name=AGENTROUTER,
            kind=ProviderKind.OPENAI,
            base_url="https://agentrouter.org/v1",
            model=AGENTROUTER_MODEL,
            api_key="env:CODEKAVACH_AGENTROUTER_API_KEY",
            options=MappingProxyType(
                {
                    "wire_api": "responses",
                    "reasoning_effort": "low",
                    # A reasoning model may use thousands of tokens before it answers, whatever
                    # effort is asked for: room for both, rather than a cut-off answer.
                    "max_output_tokens": 16384,
                    **_GATEWAY_PACE,
                    "concurrency": 1,  # the gateway answers one direct request at a time per key
                }
            ),
            description="AgentRouter gateway (OpenAI Responses API)",
        ),
        "agentrouter_claude": ProviderPreset(
            name="agentrouter_claude",
            kind=ProviderKind.CLI_BRIDGE,
            base_url="https://agentrouter.org",
            model=AGENTROUTER_MODEL,
            api_key="env:CODEKAVACH_AGENTROUTER_API_KEY",
            options=MappingProxyType(
                {CLIENT_OPTION: CLAUDE_CODE, "max_output_tokens": 16384, **_GATEWAY_PACE}
            ),
            command=(CLIENTS[CLAUDE_CODE].executable,),
            description="AgentRouter through your installed Claude Code",
        ),
        "agentrouter_codex": ProviderPreset(
            name="agentrouter_codex",
            kind=ProviderKind.CLI_BRIDGE,
            base_url="https://agentrouter.org/v1",
            model=AGENTROUTER_MODEL,
            api_key="env:CODEKAVACH_AGENTROUTER_API_KEY",
            options=MappingProxyType({CLIENT_OPTION: CODEX, **_GATEWAY_PACE}),
            command=(CLIENTS[CODEX].executable,),
            description="AgentRouter through your installed Codex CLI",
        ),
        "openai": ProviderPreset(
            "openai", ProviderKind.OPENAI, VENDOR_BASE_URLS[ProviderKind.OPENAI], None,
            options=MappingProxyType({"wire_api": "responses"}), description="OpenAI",
        ),
        "anthropic": ProviderPreset(
            "anthropic", ProviderKind.ANTHROPIC, VENDOR_BASE_URLS[ProviderKind.ANTHROPIC], None,
            description="Anthropic Messages API",
        ),
        "gemini": ProviderPreset(
            "gemini", ProviderKind.GEMINI, VENDOR_BASE_URLS[ProviderKind.GEMINI], None,
            description="Google Gemini API",
        ),
        "xai": ProviderPreset(
            "xai", ProviderKind.XAI, VENDOR_BASE_URLS[ProviderKind.XAI], None, description="xAI",
        ),
        "openrouter": ProviderPreset(
            "openrouter", ProviderKind.OPENAI_COMPATIBLE, "https://openrouter.ai/api/v1", None,
            api_key="env:OPENROUTER_API_KEY", description="OpenRouter (chat completions)",
        ),
        "lmstudio": ProviderPreset(
            "lmstudio", ProviderKind.OPENAI_COMPATIBLE, "http://127.0.0.1:1234/v1", None,
            description="LM Studio local server",
        ),
        "vllm": ProviderPreset(
            "vllm", ProviderKind.OPENAI_COMPATIBLE, "http://127.0.0.1:8000/v1", None,
            description="vLLM local server",
        ),
        "ollama": ProviderPreset(
            "ollama", ProviderKind.OLLAMA, OLLAMA_DEFAULT_URL, None, description="Ollama server",
        ),
        "ollama_openai": ProviderPreset(
            "ollama_openai", ProviderKind.OPENAI_COMPATIBLE, "http://127.0.0.1:11434/v1", None,
            description="Ollama through its OpenAI-compatible /v1 endpoint",
        ),
        # The older spelling, which is not a provider id because of its hyphen.
        "ollama-openai": ProviderPreset(
            "ollama-openai", ProviderKind.OPENAI_COMPATIBLE, "http://127.0.0.1:11434/v1", None,
            description="Ollama through its OpenAI-compatible /v1 endpoint",
        ),
        "sglang": ProviderPreset(
            "sglang", ProviderKind.OPENAI_COMPATIBLE, "http://127.0.0.1:30000/v1", None,
            description="SGLang local server",
        ),
        "llama_cpp": ProviderPreset(
            "llama_cpp", ProviderKind.OPENAI_COMPATIBLE, "http://127.0.0.1:8080/v1", None,
            description="llama.cpp local server (llama-server)",
        ),
        "localai": ProviderPreset(
            "localai", ProviderKind.OPENAI_COMPATIBLE, "http://127.0.0.1:8080/v1", None,
            description="LocalAI local server",
        ),
        # Hosted OpenAI-compatible services (RESOURCE.md). DeepSeek and Z.ai document JSON mode and
        # no schema, so they are not asked for one first.
        "deepseek": ProviderPreset(
            "deepseek", ProviderKind.OPENAI_COMPATIBLE, "https://api.deepseek.com", None,
            api_key="env:DEEPSEEK_API_KEY", options=_JSON_MODE, description="DeepSeek API",
        ),
        "model_studio": ProviderPreset(
            "model_studio", ProviderKind.OPENAI_COMPATIBLE,
            "https://dashscope-intl.aliyuncs.com/compatible-mode/v1", None,
            api_key="env:DASHSCOPE_API_KEY",
            description="Alibaba Cloud Model Studio, Singapore region",
        ),
        "zai": ProviderPreset(
            "zai", ProviderKind.OPENAI_COMPATIBLE, "https://api.z.ai/api/paas/v4", None,
            api_key="env:ZAI_API_KEY", options=_JSON_MODE, description="Z.ai (GLM models)",
        ),
        "moonshot": ProviderPreset(
            "moonshot", ProviderKind.OPENAI_COMPATIBLE, "https://api.moonshot.ai/v1", None,
            api_key="env:MOONSHOT_API_KEY", description="Moonshot AI (Kimi models)",
        ),
        "groq": ProviderPreset(
            "groq", ProviderKind.OPENAI_COMPATIBLE, "https://api.groq.com/openai/v1", None,
            api_key="env:GROQ_API_KEY", description="Groq",
        ),
        "together": ProviderPreset(
            "together", ProviderKind.OPENAI_COMPATIBLE, "https://api.together.ai/v1", None,
            api_key="env:TOGETHER_API_KEY", description="Together AI",
        ),
        "fireworks": ProviderPreset(
            "fireworks", ProviderKind.OPENAI_COMPATIBLE, "https://api.fireworks.ai/inference/v1",
            None, api_key="env:FIREWORKS_API_KEY", description="Fireworks AI",
        ),
    }
)  # fmt: skip
# Built-in providers, by id, with the variable that enables them. Such a provider is added from
# its preset when it is named as ``default_provider`` (``--provider agentrouter``) or when its
# variable is set, unless an entry with the same id is configured. For ``agentrouter`` the variable
# holds the key (``<VARIABLE>_FILE`` names a file holding it); for ``ollama`` it holds the address,
# and a model must be named too (``CODEKAVACH_OLLAMA_MODEL``). ``auto`` never picks one: a variable
# in the environment is not a decision to send code to that provider.
OLLAMA: Final = "ollama"
OLLAMA_HOST_VARIABLE: Final = "OLLAMA_HOST"
OLLAMA_MODEL_VARIABLE: Final = "CODEKAVACH_OLLAMA_MODEL"
OLLAMA_TIER_VARIABLE: Final = "CODEKAVACH_OLLAMA_TRUST_TIER"
BUILTIN_PROVIDERS: Final[Mapping[str, str]] = MappingProxyType(
    {AGENTROUTER: "CODEKAVACH_AGENTROUTER_API_KEY", OLLAMA: OLLAMA_HOST_VARIABLE}
)


_URL: Final = TypeAdapter(AnyHttpUrl)
_OLLAMA_PORTS: Final[Mapping[str, int]] = MappingProxyType({"http": 80, "https": 443})


def ollama_base_url(raw: str) -> str | None:
    """The URL that Ollama's own ``OLLAMA_HOST`` syntax means, or ``None`` when it is malformed.

    As in Ollama: ``host``, ``host:port``, ``:port`` or a URL; the port is 11434 unless a scheme is
    written, when it is that scheme's own. The server's listen address (``0.0.0.0``) means this
    machine to a client.
    """
    text = raw.strip().strip("\"'")
    scheme, separator, rest = text.partition("://")
    if not separator:
        scheme, rest = "http", text
    scheme = scheme.lower()
    if scheme not in _OLLAMA_PORTS:
        return None
    try:
        parts = urlsplit(f"{scheme}://{rest}")
        port = parts.port
    except ValueError:
        return None
    if parts.username is not None or parts.query or parts.fragment:
        return None
    host = parts.hostname or "127.0.0.1"
    address = _address(host)
    if address is not None and address.is_unspecified:
        host = "127.0.0.1"
    elif address is None and not _HOST_NAME.fullmatch(host):
        return None
    if port is None:
        port = _OLLAMA_PORTS[scheme] if separator else 11434
    shown = f"[{host}]" if ":" in host else host
    try:  # as the settings model reads it: 0x7f.1 is 127.0.0.1, and 999.1.1.1 is nothing
        read = _URL.validate_python(f"{scheme}://{shown}:{port}{parts.path}")
    except ValueError:
        return None
    return f"{scheme}://{read.host}:{port}{(read.path or '').rstrip('/')}"


def _ollama_entry(env: Mapping[str, str]) -> dict[str, Any]:
    """The settings of the built-in ``ollama`` provider for ``env``.

    A model server that is not on this machine is ``private``: reachable over plain http only when
    its host is on the egress allow-list and resolves to private addresses (ADR-0012). An https
    address that is not private keeps the derived tier, which is ``public``. The operator may say
    otherwise with ``CODEKAVACH_OLLAMA_TRUST_TIER`` (compose does: its container is on this
    machine). The model is left out when none is known, which the settings model reports.
    """
    url = ollama_base_url(env.get(OLLAMA_HOST_VARIABLE, "")) or OLLAMA_DEFAULT_URL
    entry: dict[str, Any] = {"preset": OLLAMA, "base_url": url}
    if model := env.get(OLLAMA_MODEL_VARIABLE, "").strip():
        entry["model"] = model
    host = urlsplit(url).hostname
    insecure = url.startswith("http://")
    if not is_loopback_host(host):
        entry["allow_insecure_http"] = insecure
        if insecure or is_private_host(host or ""):
            entry["trust_tier"] = TrustTier.PRIVATE
    if tier := env.get(OLLAMA_TIER_VARIABLE, "").strip().lower():
        if tier not in {member.value for member in TrustTier}:
            raise ValueError(
                f"{INVALID} {OLLAMA_TIER_VARIABLE}, the trust_tier of the provider ollama, must be "
                "local, private or public"
            )
        entry["trust_tier"] = tier
    return entry


def _builtin_entry(provider_id: str) -> dict[str, Any]:
    return _ollama_entry(os.environ) if provider_id == OLLAMA else {"preset": provider_id}


def _kind_hint(name: str) -> str | None:
    if name not in {kind.value for kind in ProviderKind}:
        return None
    return f'"{name}" is a kind: define a provider with kind = "{name}" and name that'


def _preset_names() -> str:
    return ", ".join(preset for preset in sorted(PRESETS) if "-" not in preset)


def other_provider_names(name: str) -> str:
    """What besides the configured providers can be named instead of the unknown ``name``."""
    return _kind_hint(name) or f"a preset works by its name, with --model: {_preset_names()}"


def _unknown_provider(name: str) -> str:
    """Why ``default_provider`` names nothing, and what would."""
    said = (
        f"{UNKNOWN_PROVIDER} llm.default_provider must be auto, a key of llm.providers or a preset"
    )
    hint = _kind_hint(name)
    return f"{said}; {hint}" if hint else f"{said} ({_preset_names()})"


def _add_named_preset(llm: Mapping[str, Any], providers: dict[str, Any]) -> None:
    """Add the preset that ``default_provider`` names, or give a built-in one its model.

    Only a provider that somebody named is added, so ``auto`` never finds a preset. A preset has an
    address and a key reference; the model is the one thing that only the operator can choose.
    """
    name = llm.get("default_provider")
    if not isinstance(name, str) or name not in PRESETS or "-" in name:  # no provider id has one
        return
    if name in providers and (
        name not in BUILTIN_PROVIDERS or not isinstance(providers[name], dict)
    ):
        return
    entry = providers[name] = dict(providers.get(name, {"preset": name}))
    if PRESETS[name].model is not None:
        return
    if llm.get("model"):
        entry.setdefault("model", llm["model"])  # --model names it
    if entry.get("preset") == name and not entry.get("model"):
        raise ValueError(
            f"{MISSING_FIELD} llm.providers.{name}.model is required: CodeKavach chooses no model "
            f"for you, so name one with --model, or set it in [llm.providers.{name}]"
        )


def _builtin_enabled(provider_id: str) -> bool:
    """Whether the environment enables a built-in provider that nobody named.

    An ``OLLAMA_HOST`` that is malformed, or set without a model, adds nothing: the variable
    belongs to another program, so it must not stop CodeKavach from starting.
    """
    variable = BUILTIN_PROVIDERS[provider_id]
    if provider_id == OLLAMA:
        host = os.environ.get(variable, "").strip()
        model = os.environ.get(OLLAMA_MODEL_VARIABLE, "").strip()
        return bool(host and model and ollama_base_url(host))
    return any(os.environ.get(name, "").strip() for name in (variable, f"{variable}_FILE"))


def builtin_provider(provider_id: str) -> "ProviderSettings":
    """A built-in provider as the environment describes it, whether or not it is enabled.

    It only describes: a trust tier that is not one is left out here and an error once the provider
    is used, so that a page or a list of providers still opens.
    """
    try:
        entry = _builtin_entry(provider_id)
    except ValueError:
        entry = _ollama_entry({**os.environ, OLLAMA_TIER_VARIABLE: ""})
    return ProviderSettings.model_validate(entry)


def builtin_hint(provider_id: str) -> str | None:
    """How to enable a built-in provider that is not configured; ``None`` for any other id."""
    variable = BUILTIN_PROVIDERS.get(provider_id)
    if variable is None:
        return None
    if provider_id == OLLAMA:
        return (
            f"set {variable} to the address of the server and {OLLAMA_MODEL_VARIABLE} to a model "
            "it has pulled"
        )
    return (
        f"set {variable} to the API key, or {variable}_FILE to the path of a file holding it; "
        "the key value is never shown"
    )


def key_ref_or_file(ref: str) -> str:
    """An ``env:NAME`` key reference as it is, or ``file:PATH`` when only ``NAME_FILE`` is set.

    ``NAME_FILE`` names a file holding the key (the container secret-file convention), so a key
    never has to be exported into the environment.
    """
    if not ref.startswith("env:"):
        return ref
    variable = ref.removeprefix("env:")
    key_file = os.environ.get(f"{variable}_FILE", "").strip()
    if key_file and not os.environ.get(variable, "").strip():
        return f"file:{key_file}"
    return ref


def _address(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def is_address_literal(host: str) -> bool:
    """True when ``host`` is an IP address, with or without the IPv6 brackets."""
    return _address(host) is not None


def is_loopback_host(host: str | None) -> bool:
    """True for ``localhost`` and loopback address literals (``127.0.0.0/8``, ``::1``)."""
    if not host:
        return False
    if host.lower() in _LOCALHOST:
        return True
    address = _address(host)
    return address is not None and address.is_loopback


def is_private_host(host: str | None) -> bool:
    """True for loopback hosts and RFC 1918 or unique-local address literals; no DNS lookup."""
    if is_loopback_host(host):
        return True
    address = _address(host or "")
    return address is not None and any(address in net for net in _PRIVATE_NETWORKS)


def _check_model(value: str | None) -> str | None:
    if value is not None and not 1 <= len(value) <= MAX_MODEL_LENGTH:
        raise ValueError(f"{INVALID} model must be 1 to {MAX_MODEL_LENGTH} characters")
    return value


def _check_provider_id(value: str) -> str:
    if value == AUTO or not _PROVIDER_ID.match(value):
        raise ValueError(
            f"{INVALID} llm.providers ids match ^[a-z][a-z0-9_]{{0,31}}$ and are not 'auto'"
        )
    return value


def _check_prompt_version(value: str | None) -> str | None:
    if value is not None and not re.fullmatch(r"v[1-9][0-9]{0,2}", value):
        raise ValueError(f"{INVALID} llm.prompt_version is v followed by a number, such as v1")
    return value


def _check_non_negative(value: float | None) -> float | None:
    if value is not None and value < 0:
        raise ValueError(f"{INVALID} llm.budget limits must not be negative")
    return value


def _check_price(value: float | None) -> float | None:
    if value is not None and not 0 <= value < float("inf"):
        raise ValueError(f"{INVALID} a provider's price must be a finite number, 0 or more")
    return value


ModelName = Annotated[str | None, AfterValidator(_check_model)]
Price = Annotated[float | None, AfterValidator(_check_price)]
ProviderId = Annotated[str, AfterValidator(_check_provider_id)]
PromptVersion = Annotated[str | None, AfterValidator(_check_prompt_version)]
NonNegativeInt = Annotated[int | None, AfterValidator(_check_non_negative)]
NonNegativeFloat = Annotated[float | None, AfterValidator(_check_non_negative)]


class BudgetSettings(SectionModel):
    """Limits for one scan; ``None`` means unlimited."""

    max_requests: NonNegativeInt = Field(default=None, description="Maximum LLM requests.")
    max_total_input_tokens: NonNegativeInt = Field(
        default=None, description="Maximum input tokens across all requests."
    )
    max_total_output_tokens: NonNegativeInt = Field(
        default=None, description="Maximum output tokens across all requests."
    )
    max_cost_usd: NonNegativeFloat = Field(
        default=None, description="Maximum estimated cost in US dollars."
    )
    max_cost_usd_per_day: NonNegativeFloat = Field(
        default=None,
        description="Maximum estimated cost in US dollars across the scans of one UTC day.",
    )


class ProviderSettings(SectionModel):
    """One named LLM provider."""

    kind: ProviderKind = Field(description="Adapter kind.")
    preset: str | None = Field(
        default=None,
        description="Named preset that fills base_url, model, key reference and options.",
    )
    enabled: bool = Field(default=True, description="Whether the provider may be selected.")
    model: ModelName = Field(default=None, description="Model identifier sent to the provider.")
    base_url: AnyHttpUrl | None = Field(
        default=None,
        description="Endpoint URL; where payloads and the API key are sent.",
        json_schema_extra=restricted(),
    )
    allow_insecure_http: bool = Field(
        default=False,
        description=(
            "Accept plain http to a host on your own network. It also needs the host on "
            "privacy.egress.provider_host_allowlist and trust_tier private or local, and it "
            "never reaches a public address."
        ),
        json_schema_extra=restricted(),
    )
    api_key: SecretRef | None = Field(default=None, description="Secret reference to the API key.")
    adapter: str | None = Field(
        default=None,
        description=(
            "Name of the adapter plugin that builds the requests (custom). Its distribution has "
            "to be listed in plugins.allow_distributions, because it is given the API key."
        ),
        json_schema_extra=restricted(),
    )
    trust_tier: TrustTier | None = Field(
        default=None,
        description="Trust tier; derived from the kind and host when unset.",
        json_schema_extra=restricted(),
    )
    zero_retention: bool = Field(
        default=False,
        description=(
            "Your contract with this provider keeps none of the requests sent to it; set only "
            "after checking the contract. Read by llm.require_zero_retention."
        ),
        json_schema_extra=restricted(),
    )
    terms: ProviderTerms | None = Field(
        default=None,
        description=(
            "What this provider keeps and does with payloads, as you read it in your contract or "
            "on its page. Replaces what the release and llm.provider_terms_file say."
        ),
        json_schema_extra=restricted(),
    )
    identity: ProviderIdentity | None = Field(
        default=None,
        description=(
            "Sign in to the cloud for a short-lived credential instead of using a fixed key "
            "(vertex, azure-openai, bedrock). Not in the airgapped profile."
        ),
        json_schema_extra=restricted(),
    )
    region: str | None = Field(default=None, description="Cloud region (bedrock).")
    aws_profile: str | None = Field(
        default=None,
        description=(
            "AWS profile whose access keys sign the request (bedrock); unset reads the AWS_* "
            "variables."
        ),
    )
    azure_deployment: str | None = Field(
        default=None, description="Deployment name (azure-openai)."
    )
    api_version: str | None = Field(default=None, description="API version (azure-openai).")
    cassette_dir: Path | None = Field(
        default=None, description="Directory of recorded responses (replay)."
    )
    command: list[str] | None = Field(
        default=None,
        description=(
            "Program and arguments to run (cli-bridge): an absolute path or a name on PATH, then "
            "one string per argument; {model} stands for the model. No shell reads it."
        ),
        json_schema_extra=restricted(),
    )
    command_allow_env: list[str] = Field(
        default_factory=list,
        description=(
            "Variables of CodeKavach's environment that the command may see besides PATH, the "
            "locale and the time zone (cli-bridge). The variables of CodeKavach, those that hold "
            "a secret of its vault or integrations, and the tokens of code hosts are refused."
        ),
        json_schema_extra=restricted(),
    )
    price_input_per_mtok: Price = Field(
        default=None,
        description="Your price for a million input tokens in US dollars; needed for cost limits.",
    )
    price_output_per_mtok: Price = Field(
        default=None,
        description="Your price for a million output tokens in US dollars; needed for cost limits.",
    )
    options: dict[str, str | int | float | bool] = Field(
        default_factory=dict, description="Adapter-specific options."
    )

    @model_validator(mode="before")
    @classmethod
    def _apply_preset(cls, value: Any) -> Any:
        if not isinstance(value, dict) or value.get("preset") is None:
            return value
        preset = PRESETS.get(str(value["preset"]))
        if preset is None:
            raise ValueError(f"{INVALID} preset must be one of {', '.join(sorted(PRESETS))}")
        merged: dict[str, Any] = {"kind": preset.kind}
        if preset.base_url is not None:
            merged["base_url"] = preset.base_url
        if preset.model is not None:
            merged["model"] = preset.model
        if preset.api_key is not None:
            merged["api_key"] = key_ref_or_file(preset.api_key)
        if preset.command:
            merged["command"] = list(preset.command)
        merged.update({key: item for key, item in value.items() if item is not None})
        merged["options"] = {**preset.options, **(value.get("options") or {})}
        return merged

    @model_validator(mode="before")
    @classmethod
    def _ollama_default_url(cls, value: Any) -> Any:
        if (
            isinstance(value, dict)
            and value.get("kind") == ProviderKind.OLLAMA
            and value.get("base_url") is None
        ):
            return {**value, "base_url": OLLAMA_DEFAULT_URL}
        return value

    @field_validator("command")
    @classmethod
    def _check_command(cls, value: list[str] | None) -> list[str] | None:
        if value is not None and (not value or not all(value)):
            raise ValueError(f"{INVALID} command must be a non-empty list of non-empty strings")
        if value is not None and (problem := command_problem(value)) is not None:
            raise ValueError(f"{INVALID} command {problem}")
        return value

    @field_validator("adapter")
    @classmethod
    def _check_adapter(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _ADAPTER_NAME.fullmatch(value):
            raise ValueError(f"{INVALID} adapter must be the name of an entry point")
        if value in set(ProviderKind):
            raise ValueError(f"{INVALID} adapter {value} is a built-in kind; write it as kind")
        return value

    @property
    def adapter_name(self) -> str:
        """The entry point of ``codekavach.providers`` that serves this entry."""
        return self.adapter or self.kind.value

    @property
    def endpoint(self) -> str | None:
        """The base URL requests go to, or ``None`` for a provider without an endpoint.

        ``base_url`` when it is set; otherwise the vendor's fixed endpoint, which for ``bedrock``
        and ``vertex`` is derived from the region or location.
        """
        if self.base_url is not None:
            return str(self.base_url)
        if self.kind is ProviderKind.BEDROCK and self.region:
            return f"https://bedrock-runtime.{self.region}.amazonaws.com"
        if self.kind is ProviderKind.VERTEX and (location := self.options.get("location")):
            prefix = "" if location == "global" else f"{location}-"
            return f"https://{prefix}{_VERTEX_HOST}"
        return VENDOR_BASE_URLS.get(self.kind)

    @property
    def host(self) -> str | None:
        """The host of ``endpoint`` without IPv6 brackets, or ``None``."""
        endpoint = self.endpoint
        return urlsplit(endpoint).hostname if endpoint is not None else None

    @property
    def preset_host(self) -> str | None:
        """The host of the preset's own endpoint when ``base_url`` was not changed, else ``None``.

        Such a host ships with the release, so egress treats it as allow-listed.
        """
        preset = PRESETS.get(self.preset or "")
        if preset is None or preset.base_url is None or self.base_url is None:
            return None
        if str(self.base_url).rstrip("/") != preset.base_url.rstrip("/"):
            return None
        return self.host

    @property
    def effective_trust_tier(self) -> TrustTier:
        """The explicit tier, or the one derived from the kind and host."""
        if self.trust_tier is not None:
            return self.trust_tier
        if self.kind in _ALWAYS_LOCAL:
            return TrustTier.LOCAL
        if self.kind in _HOST_DERIVED and is_loopback_host(self.host):
            return TrustTier.LOCAL
        return TrustTier.PUBLIC

    @property
    def is_remote(self) -> bool:
        """False for ``mock``, ``replay`` and any provider whose effective tier is local."""
        return self.kind not in _OFFLINE and self.effective_trust_tier is not TrustTier.LOCAL

    @property
    def retains_nothing(self) -> bool:
        """A local provider, or a hosted one whose operator declared ``zero_retention``.

        Retention cannot be read from a URL or a kind: it is a term of the contract, so a hosted
        provider counts only when the operator says so.
        """
        return not self.is_remote or self.zero_retention

    @property
    def command_client(self) -> CommandClient | None:
        """The vendor client a ``cli-bridge`` entry runs, or ``None`` for a command of your own."""
        if self.kind is not ProviderKind.CLI_BRIDGE:
            return None
        return CLIENTS.get(str(self.options.get(CLIENT_OPTION)))

    def _check_command_entry(self, key: str) -> None:
        """What only a ``cli-bridge`` entry has, and what such an entry cannot have."""
        if self.kind is not ProviderKind.CLI_BRIDGE:
            for name, given in (
                ("command", self.command),
                ("command_allow_env", self.command_allow_env),
                (f"options.{CLIENT_OPTION}", self.options.get(CLIENT_OPTION)),
            ):
                if given:
                    raise ValueError(f"{INVALID} {key}.{name} is read for kind cli-bridge only")
            return
        client = self.command_client
        self._check_command_line(key, client)
        self._check_command_target(key, client)
        unread = ["temperature"]
        if client is None or not client.limits_output:
            unread.append("max_output_tokens")
        if client is None:
            unread.append("reasoning_effort")
        for name in unread:
            if name in self.options:
                whom = "a command of your own" if client is None else client.title
                raise ValueError(f"{INVALID} {key}.options.{name} does nothing for {whom}")

    def _check_command_line(self, key: str, client: CommandClient | None) -> None:
        if CLIENT_OPTION in self.options and client is None:
            raise ValueError(
                f"{INVALID} {key}.options.{CLIENT_OPTION} must be one of {', '.join(CLIENTS)}"
            )
        for name in self.command_allow_env:
            if (problem := variable_problem(name, client)) is not None:
                raise ValueError(f"{INVALID} {key}.command_allow_env: {name[:64]} {problem}")
        if self.model is not None and not MODEL_NAME.fullmatch(self.model):
            raise ValueError(
                f"{INVALID} {key}.model must be letters, digits and . _ : / @ + - without blanks, "
                "because it becomes an argument of the command"
            )

    def _check_command_target(self, key: str, client: CommandClient | None) -> None:
        """A vendor client needs an endpoint and a key; a command of your own reads neither."""
        for name in ("base_url", "api_key"):
            given = getattr(self, name)
            if client is None and given is not None:
                raise ValueError(
                    f"{INVALID} {key}.{name} does nothing for a command of your own; name the "
                    f"variables it needs in command_allow_env, or set options.{CLIENT_OPTION}"
                )
            if client is not None and given is None:
                raise ValueError(
                    f"{MISSING_FIELD} {key}.{name} is required with options.{CLIENT_OPTION}"
                )
        if (
            self.trust_tier is TrustTier.LOCAL
            and self.host is not None
            and not is_private_host(self.host)
        ):
            raise ValueError(
                f"{INVALID} {key}.trust_tier cannot be local: the command sends to {self.host}"
            )

    def _location(self) -> str | None:
        location = self.options.get("location")
        return None if location is None else str(location)

    @property
    def prices(self) -> tuple[float, float] | None:
        """US dollars per million input and output tokens, or ``None`` unless both are set.

        The typed fields win; ``options`` of the same names, the form before those fields
        existed, are still read.
        """
        found: list[float] = []
        for name in ("price_input_per_mtok", "price_output_per_mtok"):
            value: object = getattr(self, name)
            if value is None:
                value = self.options.get(name)
            if isinstance(value, bool) or not isinstance(value, int | float) or value < 0:
                return None
            found.append(float(value))
        return found[0], found[1]

    def _check_options(self, key: str) -> None:
        for name, (valid, expected) in REQUEST_OPTIONS.items():
            if name in self.options and not valid(self.options[name]):
                raise ValueError(f"{INVALID} {key}.options.{name} must be {expected}")
        if any(name.lower().startswith("header:") for name in self.options):
            raise ValueError(
                f"{INVALID} {key}.options cannot set a request header: CodeKavach says which "
                "client it is in every request"
            )
        if "wire_api" in self.options and self.kind not in _TWO_WIRE_FORMATS:
            raise ValueError(f"{INVALID} {key}.options.wire_api does nothing for kind {self.kind}")
        if GUIDED_DECODING in self.options:
            if self.kind is not ProviderKind.OPENAI_COMPATIBLE or self.options.get("wire_api") == (
                "responses"
            ):
                raise ValueError(
                    f"{INVALID} {key}.options.{GUIDED_DECODING} is read for kind "
                    f"{ProviderKind.OPENAI_COMPATIBLE} with the chat wire format only"
                )
            if self.options.get("structured_mode", "json_schema") != "json_schema":
                raise ValueError(
                    f"{INVALID} {key}.options.{GUIDED_DECODING} needs structured_mode json_schema"
                )
        if PROMPT_CACHE in self.options and self.kind is not ProviderKind.ANTHROPIC:
            raise ValueError(
                f"{INVALID} {key}.options.{PROMPT_CACHE} is read for kind "
                f"{ProviderKind.ANTHROPIC} only"
            )
        if self.options.get(CACHE_SALT) and not (
            self.kind is ProviderKind.OPENAI_COMPATIBLE
            and self.options.get("wire_api", "chat") == "chat"
            and self.effective_trust_tier is not TrustTier.PUBLIC
        ):
            raise ValueError(
                f"{INVALID} {key}.options.{CACHE_SALT} is for a server of your own: kind "
                f"{ProviderKind.OPENAI_COMPATIBLE}, the chat wire format and a trust_tier of "
                "local or private"
            )
        if "data_collection" in self.options and self.host != OPENROUTER_HOST:
            raise ValueError(
                f"{INVALID} {key}.options.data_collection is read for {OPENROUTER_HOST} only"
            )

    def _check_identity(self, key: str) -> None:
        if self.identity is None:
            return
        wrong = problem_with(
            self.identity,
            self.kind.value,
            has_key=self.api_key is not None,
            has_profile=self.aws_profile is not None,
        )
        if wrong is not None:
            raise ValueError(f"{INVALID} {key}.{wrong[0]} {wrong[1]}")

    def check(self, provider_id: str) -> None:
        """Raise ``ValueError`` (033 or 034) when required fields or the endpoint are unsafe."""
        key = f"llm.providers.{provider_id}"
        if self.model is None and self.kind not in _OFFLINE:
            raise ValueError(f"{MISSING_FIELD} {key}.model is required for kind {self.kind}")
        for field in _REQUIRED_BY_KIND.get(self.kind, ()):
            if getattr(self, field) is None:
                raise ValueError(f"{MISSING_FIELD} {key}.{field} is required for kind {self.kind}")
        if self.kind is ProviderKind.VERTEX:
            for option in ("project", "location"):
                if not self.options.get(option):
                    raise ValueError(
                        f"{MISSING_FIELD} {key}.options.{option} is required for kind {self.kind}"
                    )
        for name, region in (("region", self.region), ("options.location", self._location())):
            if region is not None and not _REGION.fullmatch(region):
                raise ValueError(f"{INVALID} {key}.{name} must be a region name such as eu-west-1")
        if self.adapter is not None and self.kind is not ProviderKind.CUSTOM:
            raise ValueError(f"{INVALID} {key}.adapter is read for kind custom only")
        self._check_identity(key)
        self._check_options(key)
        self._check_command_entry(key)
        if self.base_url is None:
            return
        host = self.host or ""
        if self.base_url.username or self.base_url.password:
            raise ValueError(
                f"{BAD_URL} {key}.base_url for host {host} must not contain user information"
            )
        if (
            self.base_url.scheme == "http"
            and not self.allow_insecure_http
            and not is_private_host(host)
        ):
            raise ValueError(
                f"{BAD_URL} {key}.base_url for host {host} must use https "
                "(or set allow_insecure_http)"
            )


def _whole(low: int, high: int) -> Callable[[object], bool]:
    return lambda value: (
        isinstance(value, int) and not isinstance(value, bool) and low <= value <= high
    )


def _number(low: float, high: float) -> Callable[[object], bool]:
    return lambda value: (
        isinstance(value, int | float) and not isinstance(value, bool) and low <= value <= high
    )


_MODES: Final = tuple(mode.value for mode in StructuredOutput if mode is not StructuredOutput.AUTO)
# The request field in which a server that compiles the schema into a grammar takes it: the common
# one (vLLM, SGLang), vLLM's own, and the one of vLLM before 0.12.
_GUIDED_FIELDS: Final = ("response_format", "structured_outputs", "guided_json")
# The options every adapter reads, with what each must be. An option of this list with a value the
# adapter could not use is an error, not a silent default.
REQUEST_OPTIONS: Final[Mapping[str, tuple[Callable[[object], bool], str]]] = MappingProxyType(
    {
        "temperature": (_number(0.0, 2.0), "a number from 0.0 to 2.0"),
        "max_output_tokens": (_whole(64, 65536), "a whole number from 64 to 65536"),
        "reasoning_effort": (
            lambda value: value in {level.value for level in ReasoningEffort},
            f"one of {', '.join(level.value for level in ReasoningEffort)}",
        ),
        "structured_mode": (lambda value: value in _MODES, f"one of {', '.join(_MODES)}"),
        GUIDED_DECODING: (
            lambda value: value in _GUIDED_FIELDS,
            f"one of {', '.join(_GUIDED_FIELDS)}",
        ),
        PROMPT_CACHE: (lambda value: isinstance(value, bool), "true or false"),
        CACHE_SALT: (lambda value: isinstance(value, bool), "true or false"),
        "context_window": (
            _whole(1024, 10_000_000),
            "a whole number of tokens from 1024 to 10000000",
        ),
        "wire_api": (lambda value: value in {"responses", "chat"}, "responses or chat"),
        "data_collection": (lambda value: value in {"deny", "allow"}, "deny or allow"),
        "price_input_per_mtok": (_number(0.0, 1e6), "a number from 0 to 1000000"),
        "price_output_per_mtok": (_number(0.0, 1e6), "a number from 0 to 1000000"),
        "concurrency": (
            _whole(1, MAX_CONCURRENCY),
            f"a whole number from 1 to {MAX_CONCURRENCY}",
        ),
        "review_limit": (_whole(0, 100_000), "a whole number from 0 to 100000 (0: all)"),
        "seconds_per_request": (_number(0.1, 3600.0), "a number of seconds from 0.1 to 3600"),
    }
)

# What the adapters of codekavach.llm.providers support, stated here so that a value a provider
# does not have is an error of the configuration and not of a scan that is already running.
_CLAUDE_KINDS: Final = frozenset({ProviderKind.ANTHROPIC, ProviderKind.BEDROCK})
_GEMINI_KINDS: Final = frozenset({ProviderKind.GEMINI, ProviderKind.VERTEX})


def supported_modes(kind: ProviderKind) -> tuple[str, ...]:
    """The values of ``options.structured_mode`` a provider of ``kind`` has."""
    if kind is ProviderKind.CLI_BRIDGE:
        return ("prompt",)
    if kind in _CLAUDE_KINDS:
        return ("json_schema", "tool", "forced_tool", "prompt")
    if kind is ProviderKind.OLLAMA:
        return ("json_schema", "json_object", "prompt")
    return _MODES


def supported_efforts(kind: ProviderKind) -> tuple[str, ...]:
    """The values of ``reasoning_effort`` a provider of ``kind`` has.

    A bridge has those of the vendor client it runs, so ask ``efforts_of`` about an entry.
    """
    if kind is ProviderKind.CLI_BRIDGE:
        return ()
    if kind in _CLAUDE_KINDS:
        return ("low", "medium", "high", "xhigh", "max")
    if kind in _GEMINI_KINDS:
        return ("minimal", "low", "medium", "high", "xhigh")
    return tuple(level.value for level in ReasoningEffort)


def efforts_of(provider: ProviderSettings) -> tuple[str, ...]:
    """The values of ``reasoning_effort`` that ``provider`` has."""
    client = provider.command_client
    return supported_efforts(provider.kind) if client is None else client.efforts


DEFAULT_INSTRUCTION_GLOBS: Final = (
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".github/copilot-instructions.md",
    ".cursor/rules/*",
)


class DefenceSettings(SectionModel):
    """The prompt-injection defence (E24-01); every key is restricted.

    A scanned repository is the attacker in this threat model, so its own configuration may set
    none of these, even when the project has been trusted. Fencing the client material with a
    per-request delimiter is not a setting: it is always on.
    """

    datamark: bool = Field(
        default=False,
        description=(
            "Prefix every line of extra context and earlier answers with a per-request mark; "
            "the payload itself is never changed."
        ),
        json_schema_extra=restricted(),
    )
    canary: bool = Field(
        default=True,
        description="Put a per-request canary in the prompt and discard an answer that repeats it.",
        json_schema_extra=restricted(),
    )
    canary_fail_closed: bool = Field(
        default=True,
        description="Stop every further model call in the scan once a canary has leaked.",
        json_schema_extra=restricted(),
    )
    injection_finding: bool = Field(
        default=True,
        description="Report text in the repository that addresses a language model as a finding.",
        json_schema_extra=restricted(),
    )
    dismissal_requires_citation: bool = Field(
        default=True,
        description=(
            "Ignore a model's dismissal of a high-confidence deterministic finding when the "
            "answer cites no line."
        ),
        json_schema_extra=restricted(),
    )
    max_candidates_per_scan: Annotated[
        int, in_range(1, 100_000, "llm.defence.max_candidates_per_scan")
    ] = Field(
        default=500,
        description="The most candidates the model reviews in one scan, most severe first.",
        json_schema_extra={**restricted(), **bounds(1, 100_000)},
    )
    max_payload_lines: Annotated[int, in_range(1, 100_000, "llm.defence.max_payload_lines")] = (
        Field(
            default=400,
            description="The most lines one payload may have; a longer payload is not sent.",
            json_schema_extra={**restricted(), **bounds(1, 100_000)},
        )
    )
    instruction_globs: list[str] = Field(
        default_factory=lambda: list(DEFAULT_INSTRUCTION_GLOBS),
        description=(
            "Files that coding agents read as instructions; checked for text addressed to a "
            "model even though they are not source files."
        ),
        json_schema_extra=restricted(),
    )


class LLMSettings(SectionModel):
    """How findings are sent to language models, and which ones."""

    enabled: bool = Field(
        default=True, description="False runs deterministic engines only; nothing leaves."
    )
    default_provider: str = Field(
        default=AUTO, description="A provider id, or auto to pick the first usable one."
    )
    model: ModelName = Field(
        default=None, description="Overrides the model of the selected provider for this run."
    )
    local_provider: ProviderId | None = Field(
        default=None,
        description=(
            "A provider on this machine or your own network that reviews the findings no hosted "
            "one may see: those whose level is L0. It needs trust_tier local and an address that "
            "is loopback, or private and on privacy.egress.provider_host_allowlist. Unset, L0 "
            "findings are not shown to any model."
        ),
        json_schema_extra=restricted(),
    )
    routing: RoutingMode = Field(
        default=RoutingMode.BY_LEVEL,
        description=(
            "With local_provider set: by_level sends it the L0 findings only; local_first asks it "
            "about L1 to L3 findings too, and the default provider only where it could not decide."
        ),
        json_schema_extra=restricted(),
    )
    allow_remote: bool = Field(
        default=True, description="False forbids every provider that is remote."
    )
    allow_command_providers: bool = Field(
        default=False,
        description=(
            "Accept providers of kind cli-bridge, which run a program on this machine. CodeKavach "
            "cannot see what such a program sends, nor where; restricted and tighten-only."
        ),
        json_schema_extra=restricted(),
    )
    require_zero_retention: bool = Field(
        default=False,
        description=(
            "True forbids every hosted provider not declared zero_retention; restricted and "
            "tighten-only."
        ),
        json_schema_extra=restricted(),
    )
    provider_terms_file: Path | None = Field(
        default=None,
        description=(
            "Your own record of providers' retention and training terms (YAML, absolute path); its "
            "entries replace the shipped ones in every place that describes a provider."
        ),
        json_schema_extra={**restricted(), **volatile()},
    )
    tasks: list[TaskName] = Field(
        default_factory=lambda: [
            TaskName.TRIAGE,
            TaskName.EXPLAIN,
            TaskName.REMEDIATE,
            TaskName.SUMMARISE,
        ],
        description=(
            "LLM tasks to run. discover, classify and authz are opt-in: adding them changes "
            "the cost and what is sent. discover also shows the model functions no rule flagged "
            "(discovery_limit); authz also asks about routes whose guard is unclear, in stand-ins "
            "(authz_groups)."
        ),
    )
    task_shares: dict[TaskName, float] = Field(
        default_factory=lambda: {TaskName.DISCOVER: 0.25, TaskName.AUTHZ: 0.25},
        description=(
            "Largest share of the reviewed candidates for which each follow-up task may run "
            "(0 to 1; a task not listed may run for all). Triage is never limited, so a large "
            "discovery run cannot starve it. For functions no rule flagged, the share of "
            "discover is of llm.defence.max_candidates_per_scan, and so is that of authz for "
            "routers."
        ),
    )
    discovery_limit: Annotated[int, in_range(0, 500, "llm.discovery_limit")] = Field(
        default=20,
        description=(
            "With the discover task on, how many functions that no rule flagged the model may "
            "look at in one scan: reachable from an entry point, the most exposed first; 0 for "
            "none. Each is code that a scan without the task does not send."
        ),
        json_schema_extra=bounds(0, 500),
    )
    authz_groups: Annotated[int, in_range(0, 100, "llm.authz_groups")] = Field(
        default=10,
        description=(
            "With the authz task on, about how many routers the model may be asked in one scan, "
            "one request each; 0 for none. It is shown a table of the routes for which the "
            "access-control analysis found no guard it could verify: stand-ins, HTTP methods and "
            "fixed words, never a route, a name or a line of code."
        ),
        json_schema_extra=bounds(0, 100),
    )
    discovery_verify: bool = Field(
        default=True,
        description=(
            "Ask once more about each issue the discover task suggests in those functions, and "
            "say in the report whether it was confirmed; at most discovery_limit further "
            "requests, with the same payload."
        ),
    )
    temperature: float | None = Field(
        default=None,
        description=(
            "Sampling temperature, 0.0 to 2.0; unset sends none to a hosted provider, because "
            "current reasoning models refuse a request that carries one."
        ),
    )
    max_output_tokens: Annotated[int, in_range(64, 65536, "llm.max_output_tokens")] = Field(
        default=8192,
        description=(
            "Maximum output tokens per request, hidden reasoning included; an answer cut off at "
            "this limit is asked once more with twice the room."
        ),
        json_schema_extra=bounds(64, 65536),
    )
    structured_output: StructuredOutput = Field(
        default=StructuredOutput.AUTO,
        description=(
            "How the shape of the answer is asked for: json_schema, tool, forced_tool, "
            "json_object or prompt; auto uses the strongest mode of the provider and steps down "
            "when a model refuses it. A mode set here or in options.structured_mode is kept."
        ),
    )
    reasoning_effort: ReasoningEffort | None = Field(
        default=None,
        description=(
            "How much a reasoning model may think: none, minimal, low, medium, high, xhigh or "
            "max; unset leaves the vendor's default."
        ),
    )
    timeout_seconds: Annotated[int, in_range(1, 3600, "llm.timeout_seconds")] = Field(
        default=120,
        description="Timeout of one request in seconds.",
        json_schema_extra=bounds(1, 3600) | volatile(),
    )
    max_retries: Annotated[int, in_range(0, 10, "llm.max_retries")] = Field(
        default=2,
        description="Retries of a failed request.",
        json_schema_extra=bounds(0, 10) | volatile(),
    )
    max_repair_attempts: Annotated[int, in_range(0, 3, "llm.max_repair_attempts")] = Field(
        default=1,
        description="Times an answer that fails to parse or validate is asked again.",
        json_schema_extra=bounds(0, 3) | volatile(),
    )
    consensus: Annotated[int, in_range(1, 5, "llm.consensus")] = Field(
        default=1,
        description="Answers each model gives about a candidate; the majority decides.",
        json_schema_extra=bounds(1, 5),
    )
    consensus_models: tuple[ProviderId, ...] = Field(
        default=(),
        max_length=MAX_CONSENSUS_MODELS,
        description=(
            "Up to three more provider ids whose models judge each finding too. Every one of them "
            "receives the payload, prepared at the strictest level that any of them needs. Models "
            "that contradict each other leave the finding undecided, with every answer shown."
        ),
        json_schema_extra=restricted(),
    )
    consensus_tie: Literal["abstain", "keep_candidate"] = Field(
        default="abstain",
        description=(
            "What a tied vote means: abstain leaves the finding undecided for a person, "
            "keep_candidate keeps it vulnerable with low confidence. The finding is reported "
            "either way."
        ),
    )
    verify: VerifyMode = Field(
        default=VerifyMode.AUTO,
        description=(
            "auto asks once more, from the other side, when the model dismisses a finding of "
            "medium or higher severity or a complete taint path, or answers with low confidence. "
            "The same payload is sent again, so no further code is disclosed; off never asks."
        ),
    )
    verify_share: float = Field(
        default=0.5,
        ge=0.0,
        le=1.0,
        description="Largest share of the reviewed candidates that may get a second look, 0 to 1.",
    )
    prompt_version: PromptVersion = Field(
        default=None,
        description=(
            "Pins every task's prompt template to this version (for example v1) to reproduce an "
            "earlier run; unset uses each task's current version."
        ),
    )
    few_shot: bool = Field(
        default=True,
        description="Adds synthetic worked examples for the rule's CWE family to each prompt.",
    )
    few_shot_examples: Annotated[int, in_range(0, 5, "llm.few_shot_examples")] = Field(
        default=2,
        description="Worked examples per prompt when few_shot is on, 0 to 5.",
        json_schema_extra=bounds(0, 5),
    )
    review_mode: ReviewMode = Field(
        default=ReviewMode.COMBINED,
        description=(
            "combined asks triage, impact and fix in one request per candidate; separate asks "
            "triage, explain and remediate apart; auto is combined for providers marked serial."
        ),
    )
    review_limit: Annotated[int, in_range(0, 100_000, "llm.review_limit")] | None = Field(
        default=None,
        description=(
            "Review only the N most severe candidates; 0 reviews all. Unset uses the provider's "
            "review_limit option, and without one every candidate is reviewed."
        ),
        json_schema_extra=bounds(0, 100_000),
    )
    review_only: list[str] = Field(
        default_factory=list,
        description=(
            "Finding fingerprints; when set, only those candidates are reviewed (the on-demand "
            "review of one finding)."
        ),
    )
    cache: bool = Field(
        default=True,
        description="Cache responses keyed on the payload hash.",
        json_schema_extra=volatile(),
    )
    cache_ttl_days: Annotated[int, in_range(1, 3650, "llm.cache_ttl_days")] = Field(
        default=30,
        description="Days a cached response is kept; an older one is deleted and asked again.",
        json_schema_extra=bounds(1, 3650) | volatile(),
    )
    budget: BudgetSettings = Field(
        default_factory=BudgetSettings, description="Limits for one scan."
    )
    defence: DefenceSettings = Field(
        default_factory=DefenceSettings,
        description="The prompt-injection defence; restricted.",
        json_schema_extra=restricted(),
    )
    providers: dict[ProviderId, ProviderSettings] = Field(
        default_factory=dict,
        description="Named providers; mock is always present.",
        json_schema_extra=restricted(),
    )

    @model_validator(mode="before")
    @classmethod
    def _inject_mock(cls, value: Any) -> Any:
        """Add ``mock``, the built-in providers, and the preset that ``default_provider`` names."""
        if not isinstance(value, dict):
            return value
        providers = value.get("providers", {})
        if not isinstance(providers, dict):
            return value
        added = dict(providers)
        if MOCK not in added:
            added[MOCK] = {"kind": ProviderKind.MOCK}
        for builtin in BUILTIN_PROVIDERS:
            if builtin in added:
                continue
            named = builtin in {value.get("default_provider"), value.get("local_provider")}
            if named or _builtin_enabled(builtin):
                added[builtin] = _builtin_entry(builtin)
        _add_named_preset(value, added)
        if added == providers:
            return value
        return {**value, "providers": added}

    @field_validator("provider_terms_file")
    @classmethod
    def _terms_file_is_absolute(cls, value: Path | None) -> Path | None:
        if value is None:
            return None
        path = value.expanduser()
        if not path.is_absolute():
            raise ValueError(f"{INVALID} llm.provider_terms_file must be an absolute path")
        return path

    @field_validator("task_shares")
    @classmethod
    def _check_task_shares(cls, value: dict[TaskName, float]) -> dict[TaskName, float]:
        for name, share in value.items():
            if not 0.0 <= share <= 1.0:
                raise ValueError(f"{INVALID} llm.task_shares.{name.value} must be between 0 and 1")
        return value

    @field_validator("temperature")
    @classmethod
    def _check_temperature(cls, value: float | None) -> float | None:
        if value is not None and not 0.0 <= value <= 2.0:
            raise ValueError(f"{INVALID} llm.temperature must be between 0.0 and 2.0")
        return value

    @model_validator(mode="after")
    def _check_providers(self) -> Self:
        for provider_id, provider in self.providers.items():
            provider.check(provider_id)
        if self.default_provider != AUTO:
            chosen = self.providers.get(self.default_provider)
            if chosen is None:
                raise ValueError(_unknown_provider(self.default_provider))
            if not chosen.enabled:
                raise ValueError(f"{UNKNOWN_PROVIDER} llm.default_provider names a disabled one")
        self._check_local_provider()
        self._check_consensus_models()
        return self

    def _check_consensus_models(self) -> None:
        for number, name in enumerate(self.consensus_models):
            key, chosen = f"{_PANEL_KEY}[{number}]", self.providers.get(name)
            if chosen is None:
                raise ValueError(f"{UNKNOWN_PROVIDER} {key} must be a key of llm.providers")
            if not chosen.enabled:
                raise ValueError(f"{UNKNOWN_PROVIDER} {key} names a disabled one")
            if name in self.consensus_models[:number]:
                raise ValueError(f"{INVALID} {key} names '{name}' a second time")
            if name == self.local_provider:
                raise ValueError(
                    f"{INVALID} {key} names {_LOCAL_KEY}, which reviews the findings routed to it"
                )

    def panel(self) -> tuple[tuple[str, ProviderSettings], ...]:
        """The providers of ``consensus_models`` that a scan asks besides the selected one."""
        if not self.enabled or not self.consensus_models:
            return ()
        selected = self.selected_provider()[0]
        return tuple(
            (name, self.providers[name]) for name in self.consensus_models if name != selected
        )

    def recipient_tiers(self) -> tuple[TrustTier, ...]:
        """The trust tier of every provider that is shown the same payload."""
        chosen = (self.selected_provider(), *self.panel())
        return tuple(dict.fromkeys(each.effective_trust_tier for _, each in chosen))

    def _check_local_provider(self) -> None:
        """``local_provider`` is one whose answers can be shown to stay on the client's network."""
        if self.local_provider is None:
            if self.routing is RoutingMode.LOCAL_FIRST:
                raise ValueError(f"{MISSING_FIELD} llm.routing = local_first needs {_LOCAL_KEY}")
            return
        chosen = self.providers.get(self.local_provider)
        if chosen is None:
            raise ValueError(f"{UNKNOWN_PROVIDER} {_LOCAL_KEY} must be a key of llm.providers")
        if not chosen.enabled:
            raise ValueError(f"{UNKNOWN_PROVIDER} {_LOCAL_KEY} names a disabled one")
        if chosen.kind is ProviderKind.CLI_BRIDGE or chosen.kind in AGGREGATOR_KINDS:
            raise ValueError(
                f"{INVALID} {_LOCAL_KEY} cannot be of kind {chosen.kind}: where a "
                "command or a gateway passes a payload on cannot be checked"
            )
        if chosen.effective_trust_tier is not TrustTier.LOCAL:
            raise ValueError(
                f"{INVALID} {_LOCAL_KEY} needs trust_tier local, not "
                f"{chosen.effective_trust_tier.value}: it is given code that may not leave"
            )

    def local_review(self) -> tuple[str, ProviderSettings] | None:
        """The id and settings of ``local_provider``; ``None`` without one or with the LLM off."""
        if not self.enabled or self.local_provider is None:
            return None
        return self.local_provider, self.providers[self.local_provider]

    def permits_command(self, provider: ProviderSettings) -> bool:
        """False for a provider that runs a program while ``allow_command_providers`` is off."""
        return provider.kind is not ProviderKind.CLI_BRIDGE or self.allow_command_providers

    def combined_review(self, provider: ProviderSettings) -> bool:
        """Whether a candidate is reviewed with the one-request ``review`` task.

        Only when explain or remediate is enabled (triage alone is already one request), and then
        for ``review_mode = combined``, or for ``auto`` when the provider's ``options.serial`` says
        it answers one request at a time.
        """
        if not {TaskName.EXPLAIN, TaskName.REMEDIATE} & set(self.tasks):
            return False
        if self.review_mode is ReviewMode.AUTO:
            return bool(provider.options.get("serial", False))
        return self.review_mode is ReviewMode.COMBINED

    def effective_review_limit(
        self, provider: ProviderSettings, *, candidates: int | None = None
    ) -> int | None:
        """How many candidates the model reviews, most severe first; ``None`` for all.

        ``llm.review_limit`` wins (0 means all); otherwise the provider's ``options.review_limit``.
        Given the number of ``candidates``, the result is capped at
        ``llm.defence.max_candidates_per_scan`` when that cap would bind (E24-01), so a repository
        cannot use volume to push a finding out of review unnoticed: the rest are recorded as not
        reviewed.
        """
        if self.review_limit is not None:
            limit = self.review_limit or None
        else:
            raw = provider.options.get("review_limit")
            positive = isinstance(raw, int) and not isinstance(raw, bool) and raw > 0
            limit = raw if positive and isinstance(raw, int) else None
        cap = self.defence.max_candidates_per_scan
        if candidates is not None and (limit or candidates) > cap:
            return cap
        return limit

    @staticmethod
    def concurrency(provider: ProviderSettings) -> int:
        """How many candidates are reviewed at once with ``provider``.

        ``options.concurrency``; without it ``COMMAND_CONCURRENCY`` for a command provider and one
        for a provider that is reached over a connection.
        """
        default = COMMAND_CONCURRENCY if provider.kind is ProviderKind.CLI_BRIDGE else 1
        value = provider.options.get("concurrency", default)
        return max(1, min(MAX_CONCURRENCY, int(value)))

    @property
    def discovers(self) -> bool:
        """Whether a scan looks at functions that no rule flagged (issue 247).

        Never for the on-demand review of chosen findings, which asks about nothing else.
        """
        on = self.enabled and TaskName.DISCOVER in self.tasks and not self.review_only
        return on and self.discovery_limit > 0

    def discovery_room(self, reviewed: int) -> int:
        """How many functions discovery may show the model beside ``reviewed`` candidates.

        ``llm.discovery_limit``, within the share of the discover task and within what the cap on
        candidates per scan leaves: findings always go first.
        """
        cap = self.defence.max_candidates_per_scan
        share = self.task_shares.get(TaskName.DISCOVER, 1.0)
        return max(0, min(self.discovery_limit, int(share * cap), cap - reviewed))

    @property
    def asks_about_routes(self) -> bool:
        """Whether a scan asks the model about routes whose guard is unclear (E17)."""
        on = self.enabled and TaskName.AUTHZ in self.tasks and not self.review_only
        return on and self.authz_groups > 0

    def authz_room(self, reviewed: int) -> int:
        """How many routers the model may be asked about beside ``reviewed`` other payloads.

        ``llm.authz_groups``, within the share of the authz task and what the cap on candidates
        per scan leaves: findings and discovery go first.
        """
        cap = self.defence.max_candidates_per_scan
        share = self.task_shares.get(TaskName.AUTHZ, 1.0)
        return max(0, min(self.authz_groups, int(share * cap), cap - reviewed))

    def selected_provider(self) -> tuple[str, ProviderSettings]:
        """The provider this scan uses: the named default, or the first usable one for ``auto``.

        ``auto`` takes the first enabled provider in declaration order that is neither ``mock`` nor
        ``replay``, that ``allow_remote`` and ``require_zero_retention`` permit and whose key
        reference resolves (or which needs none); failing that, ``mock``. Only ``env:`` and
        ``file:`` references are checked here (a
        keyring reference counts as present, so selection never opens the keyring).
        """
        return self.select_provider()[:2]

    def passed_over(self) -> tuple[tuple[str, str], ...]:
        """``(provider id, reason)`` of each enabled provider that ``auto`` may not use.

        The reasons are those of ``select_provider``.
        """
        found = []
        for provider_id, provider in self.providers.items():
            if provider.kind in _OFFLINE or not provider.enabled:
                continue
            if provider_id in BUILTIN_PROVIDERS and provider.preset == provider_id:
                continue  # added from its preset, not configured: never chosen implicitly
            if not self.permits_command(provider):
                found.append((provider_id, COMMANDS_NOT_ALLOWED))
            elif provider.is_remote and not self.allow_remote:
                found.append((provider_id, "remote_not_allowed"))
            elif self.require_zero_retention and not provider.retains_nothing:
                found.append((provider_id, "zero_retention_required"))
            elif not key_available(provider):
                found.append((provider_id, "no_key_available"))
        return tuple(found)

    def select_provider(self) -> tuple[str, ProviderSettings, str | None]:
        """Like ``selected_provider``, with the fallback reason when ``mock`` was chosen.

        The reason is ``no_provider_configured``, ``command_providers_not_allowed``,
        ``remote_not_allowed``, ``zero_retention_required`` or ``no_key_available`` for an
        ``auto`` that fell back, and ``None`` otherwise.
        """
        if self.default_provider != AUTO:
            return self.default_provider, self.providers[self.default_provider], None
        skipped = dict(self.passed_over())
        for provider_id, provider in self.providers.items():
            if provider.kind in _OFFLINE or not provider.enabled or provider_id in skipped:
                continue
            if provider_id in BUILTIN_PROVIDERS and provider.preset == provider_id:
                continue
            return provider_id, provider, None
        # A setting that forbids providers says more than a missing key: the last such one wins.
        settings = [reason for reason in skipped.values() if reason != "no_key_available"]
        reason = (settings or list(skipped.values()) or ["no_provider_configured"])[-1]
        mock = self.providers.get(MOCK)
        return MOCK, mock if mock is not None else ProviderSettings(kind=ProviderKind.MOCK), reason


def key_available(provider: ProviderSettings, env: Mapping[str, str] | None = None) -> bool:
    """Whether the provider's key reference looks resolvable, without reading any value.

    ``env:`` must be set and non-empty, ``file:`` must name an existing file, ``keyring:`` counts
    as present. A provider without a reference needs one only for the hosted kinds. Bedrock has no
    key reference: the access keys of its ``aws_profile``, or the ``AWS_*`` variables, count.
    """
    environ = os.environ if env is None else env
    if provider.identity is not None:
        return _can_sign_in(provider, provider.identity.method, environ)
    if provider.kind is ProviderKind.BEDROCK:
        return aws_credentials(provider.aws_profile, environ) is not None
    refs: tuple[str, ...]
    if provider.api_key:
        refs = (provider.api_key,)
    else:
        refs = effective_key_refs(provider.kind.value, None)
        if not refs:
            return provider.kind.value not in KEY_REQUIRED_KINDS
    return any(_looks_set(ref, environ) for ref in refs)


def _can_sign_in(
    provider: ProviderSettings, method: IdentityMethod, environ: Mapping[str, str]
) -> bool:
    """Whether what the sign-in starts from is here; the cloud itself is not asked."""
    if RULES[method].secret:
        return provider.api_key is not None and _looks_set(provider.api_key, environ)
    if method is IdentityMethod.ASSUME_ROLE:
        return aws_credentials(provider.aws_profile, environ) is not None
    if method is IdentityMethod.SSO:
        profile = provider.aws_profile or "default"
        return sso_login(profile, environ, now=datetime.now(UTC)) is not None
    return True


def _looks_set(ref: str, environ: Mapping[str, str]) -> bool:
    scheme, _, locator = ref.partition(":")
    if scheme == "env":
        return bool(environ.get(locator, "").strip())
    if scheme == "file":
        return Path(locator).expanduser().is_file()
    if scheme == "memory":
        return secret_status(ref).state == "set"
    return scheme == "keyring"


def preset_hosts(llm: LLMSettings) -> tuple[str, ...]:
    """Hosts of enabled providers on their preset's unchanged endpoint (see ``preset_host``)."""
    return tuple(
        sorted(
            {
                host
                for provider in llm.providers.values()
                if provider.enabled and (host := provider.preset_host) is not None
            }
        )
    )
