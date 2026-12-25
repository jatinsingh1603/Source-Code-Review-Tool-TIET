"""The adapter registry: which kind is served by which adapter, and what each one is (E22-01).

Owning epic: E22.

Every member of ``ProviderKind`` has a metadata row (``load_provider_metadata``): its wire format,
whether it runs on this machine and whether it needs a key. A test fails when a kind is added
without a row. How far a kind was verified is read from the recordings
(``tools/docs/gen_provider_page.py``) and never
written here. What a provider retains is in ``data/llm/providers.yaml``
(``codekavach.config.provider_terms``), with the page it was read from.

Adapters are published as ``codekavach.providers`` entry points whose names are the kinds; each
entry point names an ``AdapterSpec`` (callable, returning itself, because the plugin registry
calls the factory it loads). ``build_registry`` refuses two specs for the same kind and names both
entry points.

**A scan uses what the operator allows.** ``resolve_adapter`` finds the entry point through the
plugin registry with the run's ``[plugins]`` settings, as the listings do, so an adapter that
``plugins.disable`` names is refused with a reason and not used behind the operator's back. A
built-in kind is served by CodeKavach's own adapter only; an adapter of another distribution is
chosen with kind ``custom`` and wrapped by ``PluginAdapter`` (ADR-0037).

**Building is the only place a key is resolved.** ``build_adapter`` resolves the provider's key
reference (``codekavach.config.keys``) into a ``SecretStr`` held by the adapter; a missing key is a
``ProviderError`` with a reason code, never a value.
"""

import hashlib
import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Final

from codekavach.config.errors import SecretResolutionError
from codekavach.config.keys import resolve_provider_key
from codekavach.config.models.llm import LLMSettings, ProviderKind, ProviderSettings
from codekavach.config.models.plugins import PluginsSettings
from codekavach.core.log import get_logger
from codekavach.core.plugins.discovery import CORE_DIST, PluginSpec
from codekavach.core.plugins.registry import registry_under
from codekavach.llm.providers.anthropic_api import AnthropicProvider
from codekavach.llm.providers.base import LLMProvider, ProviderCapabilities, ProviderError
from codekavach.llm.providers.bedrock import BedrockProvider
from codekavach.llm.providers.cli_bridge import CliBridgeProvider
from codekavach.llm.providers.gemini_api import GeminiProvider, VertexProvider
from codekavach.llm.providers.http import HttpProvider, account_of, choose_strategy
from codekavach.llm.providers.mock import MockProvider
from codekavach.llm.providers.ollama import OllamaProvider
from codekavach.llm.providers.openai_api import (
    AzureOpenAIProvider,
    AzureResponsesProvider,
    CompatibleResponsesProvider,
    LiteLlmProvider,
    OpenAIChatProvider,
    OpenAIHostedChatProvider,
    OpenAIResponsesProvider,
    XaiProvider,
    XaiResponsesProvider,
)
from codekavach.llm.providers.plugin import PluginAdapter
from codekavach.llm.providers.replay import ReplayProvider
from codekavach.llm.providers.request import RequestSettings

PROVIDERS_GROUP: Final = "codekavach.providers"
_log = get_logger("codekavach.llm.providers")


class DuplicateAdapterError(ValueError):
    """Two adapters claim the same kind."""


@dataclass(frozen=True, slots=True)
class ProviderMetadata:
    """What a kind is, for listings and documentation."""

    kind: str
    display_name: str
    wire_format: str
    local: bool
    needs_key: bool


_METADATA: Final[Mapping[ProviderKind, ProviderMetadata]] = MappingProxyType(
    {
        ProviderKind.ANTHROPIC: ProviderMetadata(
            "anthropic", "Anthropic", "anthropic-messages", False, True
        ),
        ProviderKind.OPENAI: ProviderMetadata(
            "openai", "OpenAI", "openai-responses", False, True
        ),
        ProviderKind.GEMINI: ProviderMetadata(
            "gemini", "Google Gemini", "gemini-generate-content", False, True
        ),
        ProviderKind.XAI: ProviderMetadata(
            "xai", "xAI", "openai-chat", False, True
        ),
        ProviderKind.BEDROCK: ProviderMetadata(
            "bedrock", "AWS Bedrock", "bedrock-converse", False, True
        ),
        ProviderKind.AZURE_OPENAI: ProviderMetadata(
            "azure-openai", "Azure OpenAI", "openai-chat", False, True
        ),
        ProviderKind.OLLAMA: ProviderMetadata(
            "ollama", "Ollama (native)", "ollama-chat", True, False
        ),
        ProviderKind.OPENAI_COMPATIBLE: ProviderMetadata(
            "openai-compatible", "OpenAI-compatible server", "openai-chat", False, False
        ),
        ProviderKind.LITELLM: ProviderMetadata(
            "litellm", "LiteLLM proxy", "openai-chat", False, False
        ),
        ProviderKind.CLI_BRIDGE: ProviderMetadata(
            "cli-bridge", "Command line bridge", "subprocess", False, False
        ),
        ProviderKind.MOCK: ProviderMetadata(
            "mock", "Mock (offline)", "none", True, False
        ),
        ProviderKind.REPLAY: ProviderMetadata(
            "replay", "Replay (recorded)", "none", True, False
        ),
        ProviderKind.VERTEX: ProviderMetadata(
            "vertex", "Google Vertex AI", "gemini-generate-content", False, True
        ),
        ProviderKind.CUSTOM: ProviderMetadata(
            "custom", "Adapter plugin", "plugin", False, False
        ),
    }
)  # fmt: skip


def load_provider_metadata() -> Mapping[str, ProviderMetadata]:
    """One metadata row per ``ProviderKind`` member, by kind value."""
    return MappingProxyType({kind.value: row for kind, row in _METADATA.items()})


# The kinds whose adapter reads ``options.wire_api`` (see ``_openai`` and ``_http``).
_WIRE_CHOICE: Final = frozenset(
    {
        ProviderKind.OPENAI,
        ProviderKind.OPENAI_COMPATIBLE,
        ProviderKind.LITELLM,
        ProviderKind.XAI,
        ProviderKind.AZURE_OPENAI,
    }
)


def wire_format(settings: ProviderSettings) -> str:
    """The wire format the adapter built for ``settings`` speaks (a ``wire_format`` value)."""
    chosen = settings.options.get("wire_api") if settings.kind in _WIRE_CHOICE else None
    return f"openai-{chosen}" if chosen else _METADATA[settings.kind].wire_format


Builder = Callable[[str, ProviderSettings, Any, RequestSettings], LLMProvider]


@dataclass(frozen=True, slots=True)
class AdapterSpec:
    """One adapter kind: its capabilities and how to build it from settings."""

    kind: ProviderKind
    capabilities: ProviderCapabilities
    builder: Builder = field(repr=False)
    entry_point: str = ""

    def __call__(self) -> "AdapterSpec":
        """The spec itself: the plugin registry calls what an entry point names."""
        return self

    def build(
        self,
        provider_id: str,
        settings: ProviderSettings,
        key: Any,
        request: RequestSettings | None = None,
    ) -> LLMProvider:
        """The adapter for ``settings``; without ``request`` the provider's own options apply."""
        return self.builder(
            provider_id, settings, key, request or RequestSettings.resolve(settings)
        )


def _http(cls: type[HttpProvider], responses: type[HttpProvider] | None = None) -> Builder:
    """Builds ``cls``, or ``responses`` when ``options.wire_api`` asks for the Responses API."""

    def build(
        provider_id: str, settings: ProviderSettings, key: Any, request: RequestSettings
    ) -> LLMProvider:
        wire = settings.options.get("wire_api")
        if wire is not None and responses is None:
            raise ProviderError("wire_api_not_supported")
        chosen = responses if wire == "responses" and responses is not None else cls
        return chosen(provider_id, settings, api_key=key, request=request)

    return build


def _openai(
    provider_id: str, settings: ProviderSettings, key: Any, request: RequestSettings
) -> LLMProvider:
    chat = settings.options.get("wire_api") == "chat"
    cls = OpenAIHostedChatProvider if chat else OpenAIResponsesProvider
    return cls(provider_id, settings, api_key=key, request=request)


def _spec(kind: ProviderKind, capabilities: ProviderCapabilities, builder: Builder) -> AdapterSpec:
    return AdapterSpec(kind, capabilities, builder, f"{PROVIDERS_GROUP}:{kind.value}")


def _offline(cls: Any) -> Builder:
    def build(
        provider_id: str, settings: ProviderSettings, key: Any, request: RequestSettings
    ) -> LLMProvider:
        provider: LLMProvider = cls(provider_id, settings, request=request)
        return provider

    return build


def _bridge(
    provider_id: str, settings: ProviderSettings, key: Any, request: RequestSettings
) -> LLMProvider:
    return CliBridgeProvider(provider_id, settings, api_key=key, request=request)


openai_spec = _spec(ProviderKind.OPENAI, OpenAIResponsesProvider.capabilities, _openai)
openai_compatible_spec = _spec(
    ProviderKind.OPENAI_COMPATIBLE,
    OpenAIChatProvider.capabilities,
    _http(OpenAIChatProvider, CompatibleResponsesProvider),
)
xai_spec = _spec(
    ProviderKind.XAI, XaiProvider.capabilities, _http(XaiProvider, XaiResponsesProvider)
)
litellm_spec = _spec(
    ProviderKind.LITELLM,
    LiteLlmProvider.capabilities,
    _http(LiteLlmProvider, CompatibleResponsesProvider),
)
azure_openai_spec = _spec(
    ProviderKind.AZURE_OPENAI,
    AzureOpenAIProvider.capabilities,
    _http(AzureOpenAIProvider, AzureResponsesProvider),
)
anthropic_spec = _spec(
    ProviderKind.ANTHROPIC, AnthropicProvider.capabilities, _http(AnthropicProvider)
)
gemini_spec = _spec(ProviderKind.GEMINI, GeminiProvider.capabilities, _http(GeminiProvider))
vertex_spec = _spec(ProviderKind.VERTEX, VertexProvider.capabilities, _http(VertexProvider))
bedrock_spec = _spec(ProviderKind.BEDROCK, BedrockProvider.capabilities, _http(BedrockProvider))
ollama_spec = _spec(ProviderKind.OLLAMA, OllamaProvider.capabilities, _http(OllamaProvider))
cli_bridge_spec = _spec(ProviderKind.CLI_BRIDGE, CliBridgeProvider.capabilities, _bridge)
mock_spec = _spec(ProviderKind.MOCK, MockProvider.capabilities, _offline(MockProvider))
replay_spec = _spec(ProviderKind.REPLAY, ReplayProvider.capabilities, _offline(ReplayProvider))

BUILTIN_SPECS: Final = (
    anthropic_spec,
    openai_spec,
    gemini_spec,
    xai_spec,
    bedrock_spec,
    azure_openai_spec,
    ollama_spec,
    openai_compatible_spec,
    litellm_spec,
    cli_bridge_spec,
    mock_spec,
    replay_spec,
    vertex_spec,
)


def build_registry(specs: Iterable[AdapterSpec] = BUILTIN_SPECS) -> Mapping[str, AdapterSpec]:
    """The specs by kind value.

    Raises:
        DuplicateAdapterError: two specs claim one kind; the message names both entry points.
    """
    found: dict[str, AdapterSpec] = {}
    for spec in specs:
        previous = found.get(spec.kind.value)
        if previous is not None:
            raise DuplicateAdapterError(
                f"provider kind {spec.kind.value!r} is registered twice: "
                f"{previous.entry_point} and {spec.entry_point}"
            )
        found[spec.kind.value] = spec
    return MappingProxyType(found)


REGISTRY: Final = build_registry()


def resolve_key(provider_id: str, settings: ProviderSettings) -> Any:
    """The provider's key as a ``SecretStr``, or ``None`` when it needs none.

    Raises:
        ProviderError: ``api_key_not_available`` when a key is needed and does not resolve.
    """
    if settings.kind in {ProviderKind.MOCK, ProviderKind.REPLAY, ProviderKind.OLLAMA}:
        return None
    try:
        return resolve_provider_key(provider_id, settings)
    except SecretResolutionError:
        raise ProviderError("api_key_not_available") from None


def resolve_adapter(
    settings: ProviderSettings, plugins: PluginsSettings | None = None
) -> AdapterSpec:
    """The adapter that serves ``settings`` under the ``[plugins]`` settings of the run.

    Raises:
        ProviderError: a reason code, with the entry points or the error class where they help.
    """
    plugins = plugins or PluginsSettings()
    name = settings.adapter_name
    custom = settings.kind is ProviderKind.CUSTOM
    if f"provider:{name}" in plugins.disable:
        raise ProviderError(f"adapter_disabled {name}")
    if custom and not plugins.allow_distributions:
        raise ProviderError("adapter_distribution_not_allowed")
    registry = registry_under(plugins, (PROVIDERS_GROUP,))
    claims = registry.claims(PROVIDERS_GROUP, name)
    if not custom:
        for other in claims[1:]:
            _log.warning(
                "provider_kind_is_not_replaced", kind=name, used=_origin(claims[0]),
                ignored=_origin(other),
            )  # fmt: skip
        if not claims or claims[0].dist_name != CORE_DIST:
            raise ProviderError("adapter_unavailable")
    elif not claims:
        installed = any(spec.name == name for spec in registry.disabled())
        raise ProviderError(
            "adapter_distribution_not_allowed" if installed else f"adapter_unavailable {name}"
        )
    elif len(claims) > 1:
        raise ProviderError("adapter_registered_twice " + " ".join(map(_origin, claims)))
    failure = registry.failure(PROVIDERS_GROUP, name)
    if failure is not None:
        raise ProviderError(f"adapter_not_loaded {name} {failure.error_type}")
    spec = registry.get(PROVIDERS_GROUP, name)
    if not isinstance(spec, AdapterSpec) or spec.kind is not settings.kind:
        raise ProviderError(f"adapter_invalid {name}")
    return spec


def _origin(spec: PluginSpec) -> str:
    """The entry point in one word: ``distribution:name=module:object``."""
    return f"{spec.dist_name}:{spec.name}={spec.target}"


def build_adapter(
    provider_id: str,
    settings: ProviderSettings,
    *,
    model: str | None = None,
    llm: LLMSettings | None = None,
    plugins: PluginsSettings | None = None,
) -> LLMProvider:
    """The adapter for ``settings`` under the global ``llm`` settings (``model`` overrides).

    ``plugins`` are the plugin settings of the run; without them the defaults apply.

    Raises:
        ProviderError: no adapter that may be used (``resolve_adapter``), a missing key or
            unusable settings; the message is a reason code.
    """
    spec = resolve_adapter(settings, plugins)
    if model is not None:
        settings = settings.model_copy(update={"model": model})
    request = RequestSettings.resolve(settings, llm)
    key = resolve_key(provider_id, settings)
    if settings.kind is not ProviderKind.CUSTOM:
        return spec.build(provider_id, settings, key, request)
    try:
        inner = spec.build(provider_id, settings, key, request)
    except ProviderError:
        raise
    except Exception as error:  # noqa: BLE001 - its text may hold the key
        raise ProviderError(f"adapter_failed {type(error).__name__}") from None
    return PluginAdapter(
        inner,
        provider_id,
        spec.capabilities,
        settings.model or "",
        account=account_of(key.get_secret_value() if key is not None else None),
        settings_key=f"{request.key};{_options_key(settings)}",
    )


def _options_key(settings: ProviderSettings) -> str:
    """A digest of the entry's options, which only the plugin knows the meaning of."""
    said = json.dumps(settings.options, sort_keys=True, default=str)
    return f"options={hashlib.sha256(said.encode('utf-8')).hexdigest()[:16]}"


__all__ = [
    "BUILTIN_SPECS",
    "REGISTRY",
    "AdapterSpec",
    "DuplicateAdapterError",
    "ProviderMetadata",
    "build_adapter",
    "build_registry",
    "choose_strategy",
    "load_provider_metadata",
    "resolve_adapter",
    "resolve_key",
]
