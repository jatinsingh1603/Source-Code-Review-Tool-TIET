"""Rows of the dashboard's Providers page: true wire format, every model, built-in providers."""

from typing import Any

import pytest

from codekavach.config import Settings
from codekavach.config.models.llm import ProviderSettings
from codekavach.llm.providers.probe import ProbeOutcome
from codekavach.llm.providers.registry import REGISTRY, load_provider_metadata, wire_format
from codekavach.server.providers import WIRE, list_providers, offered_models, wire_label
from codekavach.server.providers import test_provider as probe

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def clean(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "OLLAMA_HOST", "CODEKAVACH_OLLAMA_MODEL", "CODEKAVACH_OLLAMA_TRUST_TIER",
        "CODEKAVACH_AGENTROUTER_API_KEY", "CODEKAVACH_AGENTROUTER_API_KEY_FILE",
    ):  # fmt: skip
        monkeypatch.delenv(name, raising=False)


def rows(**providers: dict[str, Any]) -> dict[str, dict[str, Any]]:
    settings = Settings.model_validate({"llm": {"providers": providers}})
    return {row["id"]: row for row in list_providers(settings, None)}


def test_a_plain_openai_provider_speaks_the_responses_api() -> None:
    row = rows(mine={"kind": "openai", "model": "m"})["mine"]
    assert row["wire"] == "OpenAI Responses API"
    assert row["endpoint"] == "https://api.openai.com/v1"
    assert row["host"] == "api.openai.com"


@pytest.mark.parametrize(
    ("provider", "wire"),
    [
        ({"kind": "openai", "options": {"wire_api": "chat"}}, "openai-chat"),
        ({"kind": "openai-compatible", "options": {"wire_api": "responses"}}, "openai-responses"),
        ({"kind": "openai-compatible"}, "openai-chat"),
        ({"kind": "xai", "options": {"wire_api": "responses"}}, "openai-responses"),
        ({"kind": "azure-openai"}, "openai-chat"),
        ({"kind": "ollama"}, "ollama-chat"),
    ],
)
def test_the_wire_format_is_that_of_the_adapter(provider: dict[str, Any], wire: str) -> None:
    settings = ProviderSettings.model_validate({"model": "m", **provider})
    assert wire_format(settings) == wire
    assert wire_label(settings) == WIRE[wire]


@pytest.mark.parametrize("kind", ["openai", "openai-compatible"])
@pytest.mark.parametrize("wire_api", [None, "chat", "responses"])
def test_the_wire_format_agrees_with_the_adapter_that_is_built(
    kind: str, wire_api: str | None
) -> None:
    provider = ProviderSettings.model_validate(
        {
            "kind": kind,
            "model": "m",
            "base_url": "https://llm.example.org/v1",
            "options": {"wire_api": wire_api} if wire_api else {},
        }
    )
    built = REGISTRY[kind].build("p", provider, "synthetic")
    assert ("Responses" in type(built).__name__) == (wire_format(provider) == "openai-responses")


def test_every_wire_format_has_a_label() -> None:
    assert {row.wire_format for row in load_provider_metadata().values()} <= set(WIRE)


@pytest.mark.parametrize(
    ("listed", "models"),
    [
        ("a-1,b-2", ["m", "a-1", "b-2"]),
        (" a-1 , m,, a-1 ", ["m", "a-1"]),
        (None, ["m"]),
    ],
)
def test_models_are_a_comma_separated_option(listed: str | None, models: list[str]) -> None:
    provider = ProviderSettings.model_validate(
        {"kind": "openai", "model": "m", "options": {"models": listed} if listed else {}}
    )
    assert offered_models(provider, "m") == models


def test_built_in_providers_are_shown_before_they_are_enabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OLLAMA_HOST", "http://ollama:11434")
    waiting = rows()["ollama"]
    assert waiting["configured"] is False
    assert waiting["host"] == "ollama"
    assert "CODEKAVACH_OLLAMA_MODEL" in waiting["hint"]
    assert "CODEKAVACH_AGENTROUTER_API_KEY" in rows()["agentrouter"]["hint"]
    monkeypatch.setenv("CODEKAVACH_OLLAMA_MODEL", "qwen2.5-coder:7b")
    ready = rows()["ollama"]
    assert ready["configured"] is True
    assert 'add "ollama" to privacy.egress.provider_host_allowlist' in ready["hint"]
    settings = Settings.model_validate(
        {"privacy": {"egress": {"provider_host_allowlist": ["ollama"]}}}
    )
    listed = {row["id"]: row for row in list_providers(settings, None)}
    assert listed["ollama"]["hint"] is None
    assert ready["models"] == ["qwen2.5-coder:7b"]
    assert ready["trust_tier"] == "private"


def test_a_refused_endpoint_says_which_setting_to_change() -> None:
    lab = {"kind": "ollama", "model": "m", "base_url": "https://ollama:11434",
           "trust_tier": "private"}  # fmt: skip
    row = rows(lab=lab, own={"kind": "openai", "model": "m", "preset": "openai"})
    assert 'add "ollama" to privacy.egress.provider_host_allowlist' in row["lab"]["hint"]
    assert row["own"]["hint"] is None
    # an own server has no vendor terms that somebody could check
    assert row["lab"]["terms"]["verified"] is None


def test_a_failed_probe_names_the_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    def failed(provider_id: str, settings: Settings, **_: Any) -> ProbeOutcome:
        return ProbeOutcome(False, provider_id, "openai", "m", 3, reason_code="model_not_found")

    monkeypatch.setattr("codekavach.llm.providers.probe_provider", failed)
    settings = Settings.model_validate(
        {"llm": {"providers": {"own": {"kind": "openai", "model": "m"}}}}
    )
    answer = probe("own", settings, None)
    assert answer["message"] == "model_not_found" and "llm.providers.own.model" in answer["hint"]


def test_a_command_that_is_not_allowed_says_what_to_set() -> None:
    entry = {"kind": "cli-bridge", "model": "m", "command": ["tool"]}
    row = rows(tool=entry)["tool"]
    assert row["wire"] == "a command on the server"
    assert "llm.allow_command_providers = true" in row["hint"]
    assert "cannot see or limit what that command sends" in row["retention_note"]
    settings = Settings.model_validate(
        {"llm": {"allow_command_providers": True, "providers": {"tool": entry}}}
    )
    allowed = {row["id"]: row for row in list_providers(settings, None)}["tool"]
    assert allowed["hint"] is None and allowed["local"] is False
