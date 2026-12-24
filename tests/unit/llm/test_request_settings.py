"""Every request setting reaches the request, for every adapter (E22-01).

The last tests walk the settings models: a field that nothing outside the configuration package
reads is a setting that does nothing, and fails here.
"""

import ast
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr

from codekavach.config import Settings
from codekavach.config.models.llm import (
    BudgetSettings,
    DefenceSettings,
    LLMSettings,
    ProviderKind,
    ProviderSettings,
    supported_efforts,
    supported_modes,
)
from codekavach.llm.providers import probe
from codekavach.llm.providers.base import ProviderError
from codekavach.llm.providers.factory import build_provider
from codekavach.llm.providers.registry import REGISTRY
from codekavach.llm.providers.request import DEFAULT_MAX_OUTPUT_TOKENS, RequestSettings
from codekavach.llm.tasks.triage import TriageTask
from tests.support.factories import make_payload

KEY = SecretStr("sk-test-SYNTHETICKEY0000")  # pragma: allowlist secret
SOURCE = Path(__file__).parents[3] / "src" / "codekavach"
TASK = TriageTask()
FIELDS: dict[str, dict[str, Any]] = {
    "anthropic": {},
    "bedrock": {"region": "eu-west-1"},
    "openai": {},
    "azure-openai": {"base_url": "https://x.openai.azure.com"},
    "xai": {},
    "gemini": {},
    "vertex": {"options": {"project": "p", "location": "europe-west4"}},
    "openai-compatible": {"base_url": "https://llm.example.org/v1"},
    "litellm": {"base_url": "https://proxy.example.org"},
    "ollama": {},
}
# setting -> (a value other than the default, where each wire format carries it)
TEMPERATURE = {
    "bedrock": ("inferenceConfig", "temperature"),
    "gemini": ("generationConfig", "temperature"),
    "vertex": ("generationConfig", "temperature"),
    "ollama": ("options", "temperature"),
}
LIMIT = {
    "openai": ("max_output_tokens",),
    "azure-openai": ("max_completion_tokens",),
    "xai": ("max_completion_tokens",),
    "bedrock": ("inferenceConfig", "maxTokens"),
    "gemini": ("generationConfig", "maxOutputTokens"),
    "vertex": ("generationConfig", "maxOutputTokens"),
    "ollama": ("options", "num_predict"),
}
EFFORT = {
    "openai": ("reasoning", "effort"),
    "azure-openai": ("reasoning_effort",),
    "xai": ("reasoning_effort",),
    "openai-compatible": ("reasoning_effort",),
    "litellm": ("reasoning_effort",),
    "gemini": ("generationConfig", "thinkingConfig", "thinkingLevel"),
    "vertex": ("generationConfig", "thinkingConfig", "thinkingLevel"),
    "ollama": ("think",),
    "anthropic": ("output_config", "effort"),
    "bedrock": ("outputConfig", "effort"),
}


@pytest.fixture(autouse=True)
def _aws(monkeypatch: pytest.MonkeyPatch) -> None:
    # pragma: allowlist nextline secret
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
    # pragma: allowlist nextline secret
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "synthetic-secret-access-key")


def provider(kind: str, **options: Any) -> ProviderSettings:
    fields = {"kind": kind, "model": "m-1", **FIELDS[kind]}
    fields["options"] = {**fields.get("options", {}), **options}
    return ProviderSettings.model_validate(fields)


def body(settings: ProviderSettings, llm: LLMSettings) -> dict[str, Any]:
    request = RequestSettings.resolve(settings, llm)
    adapter = REGISTRY[settings.kind].build("p", settings, KEY, request)
    found: dict[str, Any] = json.loads(adapter.prepare(TASK, make_payload()).body)
    return found


def at(document: Any, path: tuple[str, ...]) -> Any:
    for name in path:
        document = document[name]
    return document


@pytest.mark.parametrize("kind", sorted(FIELDS))
def test_the_global_settings_reach_the_body_and_the_provider_options_win(kind: str) -> None:
    llm = LLMSettings.model_validate(
        {"temperature": 0.5, "max_output_tokens": 3000, "reasoning_effort": "high"}
    )
    document = body(provider(kind), llm)
    temperature = TEMPERATURE.get(kind, ("temperature",))
    limit = LIMIT.get(kind, ("max_tokens",))
    assert at(document, temperature) == 0.5
    assert at(document, limit) == 3000
    assert str(at(document, EFFORT[kind])).lower() == "high"

    own = provider(kind, temperature=0.25, max_output_tokens=2000, reasoning_effort="low")
    document = body(own, llm)
    assert at(document, temperature) == 0.25
    assert at(document, limit) == 2000
    assert str(at(document, EFFORT[kind])).lower() == "low"


def test_the_defaults() -> None:
    settings = RequestSettings.resolve(provider("openai"), LLMSettings())
    assert (settings.temperature, settings.reasoning_effort) == (None, None)
    assert (
        settings.max_output_tokens == DEFAULT_MAX_OUTPUT_TOKENS == LLMSettings().max_output_tokens
    )


@pytest.mark.parametrize("kind", sorted(FIELDS))
def test_the_configuration_check_knows_what_each_adapter_supports(kind: str) -> None:
    adapter: Any = REGISTRY[kind].build("p", provider(kind), KEY)
    assert supported_modes(ProviderKind(kind)) == adapter.capabilities.structured_modes
    assert set(supported_efforts(ProviderKind(kind))) == adapter.efforts


def test_an_effort_the_vendor_does_not_have_is_refused() -> None:
    with pytest.raises(ProviderError, match="reasoning_effort_not_supported"):
        body(provider("anthropic", reasoning_effort="minimal"), LLMSettings())


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("temperature", 3),
        ("temperature", "warm"),
        ("max_output_tokens", 1),
        ("max_output_tokens", True),
        ("reasoning_effort", "extreme"),
        ("structured_mode", "xml"),
        ("guided_decoding", "outlines"),
        ("context_window", 10),
        ("wire_api", "soap"),
        ("price_input_per_mtok", -1),
    ],
)
def test_an_option_no_adapter_could_use_is_a_configuration_error(name: str, value: Any) -> None:
    with pytest.raises(ValueError, match=rf"options\.{name} must be"):
        LLMSettings.model_validate(
            {"providers": {"p": {"kind": "openai", "model": "m", "options": {name: value}}}}
        )


@pytest.mark.parametrize(
    ("fields", "reason"),
    [
        ({"kind": "openai", "options": {}}, "is read for kind openai-compatible"),
        ({"options": {"wire_api": "responses"}}, "with the chat wire format only"),
        ({"options": {"structured_mode": "prompt"}}, "needs structured_mode json_schema"),
    ],
)
def test_guided_decoding_is_refused_where_it_would_do_nothing(
    fields: dict[str, Any], reason: str
) -> None:
    entry = {"kind": "openai-compatible", "model": "m", **FIELDS["openai-compatible"], **fields}
    entry["options"] = {**fields["options"], "guided_decoding": "response_format"}
    with pytest.raises(ValueError, match=reason):
        LLMSettings.model_validate({"providers": {"p": entry}})


def test_the_global_structured_output_is_used_and_the_providers_own_wins() -> None:
    llm = LLMSettings.model_validate({"structured_output": "json_object"})
    assert body(provider("openai-compatible"), llm)["response_format"] == {"type": "json_object"}
    own = body(provider("openai-compatible", structured_mode="forced_tool"), llm)
    assert "response_format" not in own and own["tools"]
    auto = RequestSettings.resolve(provider("openai"), LLMSettings())
    assert auto.structured_mode is None  # chosen by the adapter, and stepped down when refused


def test_a_scan_builds_its_provider_with_the_global_settings() -> None:
    llm = LLMSettings.model_validate({"max_output_tokens": 777})
    built = build_provider("p", provider("openai-compatible"), llm=llm)
    document = json.loads(built.prepare(TASK, make_payload()).body)
    assert document["max_tokens"] == 777


def test_the_connection_test_sends_what_a_scan_would_send(monkeypatch: pytest.MonkeyPatch) -> None:
    """``providers test`` with other settings than the scan proves nothing about the scan."""
    seen: list[RequestSettings | None] = []
    original = build_provider

    def spy(provider_id: str, settings: ProviderSettings, **options: Any) -> Any:
        built = original(provider_id, settings, **options)
        seen.append(getattr(built, "_request", None))
        raise ProviderError("stop_here")

    monkeypatch.setattr(probe, "build_provider", spy)
    settings = Settings.model_validate(
        {
            "llm": {
                "max_output_tokens": 777,
                "temperature": 0.5,
                "providers": {"p": {**FIELDS["openai-compatible"], "kind": "openai-compatible",
                                    "model": "m"}},
                "default_provider": "p",
            }
        }
    )  # fmt: skip
    with pytest.raises(ProviderError, match="stop_here"):
        probe.exchange_probe("p", settings)
    assert seen[0] is not None
    assert (seen[0].max_output_tokens, seen[0].temperature) == (777, 0.5)


# --- no setting without a reader ----------------------------------------------------------------

# Read through a property or a method of the settings model, which has to be read in turn.
READ_THROUGH = {
    ("LLMSettings", "review_mode"): "combined_review",
    ("LLMSettings", "review_limit"): "effective_review_limit",
    ("LLMSettings", "default_provider"): "selected_provider",
    ("LLMSettings", "authz_groups"): "authz_room",
    ("LLMSettings", "consensus_models"): "panel",
    ("ProviderSettings", "zero_retention"): "retains_nothing",
    ("ProviderSettings", "trust_tier"): "effective_trust_tier",
    ("ProviderSettings", "price_input_per_mtok"): "prices",
    ("ProviderSettings", "price_output_per_mtok"): "prices",
    ("DefenceSettings", "max_candidates_per_scan"): "effective_review_limit",
}
# Checked when the configuration is loaded, and that check is all they are for.
ONLY_VALIDATION = {("ProviderSettings", "allow_insecure_http")}
# Read by codekavach.config.provider_terms, which every description of a provider goes through.
READ_IN_CONFIG = {("LLMSettings", "provider_terms_file")}
# The kind has no adapter in this build (docs/reference/providers.md says so), so it cannot run.
NO_ADAPTER = {("ProviderSettings", "command")}


def _attributes_read_outside_config() -> set[str]:
    found: set[str] = set()
    for path in SOURCE.rglob("*.py"):
        if path.relative_to(SOURCE).parts[0] == "config":
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Attribute):
                found.add(node.attr)
    return found


def test_every_setting_has_a_reader() -> None:
    read = _attributes_read_outside_config()
    unread = []
    for model in (LLMSettings, ProviderSettings, BudgetSettings, DefenceSettings):
        for name in model.model_fields:
            key = (model.__name__, name)
            if key in ONLY_VALIDATION | READ_IN_CONFIG | NO_ADAPTER:
                continue
            if READ_THROUGH.get(key, name) not in read:
                unread.append(".".join(key))
    assert unread == []


def test_the_exceptions_are_still_exceptions() -> None:
    read = _attributes_read_outside_config()
    for model, name in ONLY_VALIDATION:
        assert name not in read, f"{model}.{name} has a reader now"
