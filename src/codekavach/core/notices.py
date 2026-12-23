"""What a reader of a scan must know about its model review, as fixed sentences (E22-01).

Owning epic: E22 (used by E04, E05, E31 and E32).

A notice is a closed code and a sentence made here from configured names: the provider id, the
model and the setting to change. It never holds text from a provider's answer or from the code.
Notices are kept with the scan (``codekavach.core.store.usage``) and shown by the scan command,
its JSON, the server's scan record and the report, so that all four say the same.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

MOCK_FALLBACK: Final = "provider_fallback_mock"
MODEL_NOT_AVAILABLE: Final = "model_not_available"
RESPONSE_STORED: Final = "response_stored_by_provider"

_FALLBACK_REASONS: Final[Mapping[str, str]] = MappingProxyType(
    {
        "no_provider_configured": "no provider is configured",
        "remote_not_allowed": ("the configured provider is remote and llm.allow_remote is false"),
        "zero_retention_required": (
            "llm.require_zero_retention is true and the configured provider is not declared "
            "zero_retention"
        ),
        "no_key_available": "the API key of the configured provider is not set",
    }
)


@dataclass(frozen=True, slots=True)
class Notice:
    """One thing the reader must know: a closed code and a sentence."""

    code: str
    message: str


def fallback_notice(reason: str) -> Notice:
    """Why ``llm.default_provider = "auto"`` chose ``mock``, and what its verdicts are worth."""
    why = _FALLBACK_REASONS.get(reason, reason)
    return Notice(
        MOCK_FALLBACK,
        f"The offline mock provider was used because {why}. Its verdicts are illustrative: no "
        "language model reviewed the code.",
    )


def model_not_available(provider_id: str, model: str) -> Notice:
    """The provider answered that it does not offer the configured model to this key."""
    return Notice(
        MODEL_NOT_AVAILABLE,
        f"Provider {provider_id} does not offer the model {model} to this key. Set "
        f"llm.providers.{provider_id}.model, or --model for one run, to a model it offers.",
    )


def response_stored(provider_id: str) -> Notice:
    """An answer said that the provider stored it although the request asked it not to."""
    return Notice(
        RESPONSE_STORED,
        f"Provider {provider_id} reported that it stored a response (store: true) although the "
        "request asked for store: false. Check its retention terms before you send more.",
    )
