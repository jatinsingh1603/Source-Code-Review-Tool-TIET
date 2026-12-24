"""Build the provider a settings entry names (E13-02, E22-01).

Owning epic: E13. Extended by E22: every kind is served through ``registry.build_adapter``.
"""

from codekavach.config.models.llm import LLMSettings, ProviderSettings
from codekavach.config.models.plugins import PluginsSettings
from codekavach.llm.providers.base import LLMProvider
from codekavach.llm.providers.registry import build_adapter


def build_provider(
    provider_id: str,
    settings: ProviderSettings,
    *,
    model: str | None = None,
    llm: LLMSettings | None = None,
    plugins: PluginsSettings | None = None,
) -> LLMProvider:
    """The adapter for ``settings.kind``, with the request settings of ``llm`` (E22-01).

    ``plugins`` are the plugin settings of the run: a disabled adapter is refused.

    Raises:
        ProviderError: the kind has no adapter that may be used, its key does not resolve, or the
            settings are unusable for it; the message is a reason code and nothing else.
    """
    return build_adapter(provider_id, settings, model=model, llm=llm, plugins=plugins)
