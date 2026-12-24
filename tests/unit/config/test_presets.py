"""Every preset works by its name, and nothing chooses one but the person who names it (#242)."""

import re
from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.config.endpoints import endpoint_problem
from codekavach.config.models.llm import (
    BUILTIN_PROVIDERS,
    PRESETS,
    LLMSettings,
    ProviderKind,
    ProviderSettings,
)
from codekavach.config.provider_terms import recorded_provider
from codekavach.core.models import TrustTier

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[3]
IDS = sorted(name for name in PRESETS if "-" not in name)
KEYED = {
    "deepseek": ("https://api.deepseek.com", "DEEPSEEK_API_KEY"),
    "model_studio": (
        "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
        "DASHSCOPE_API_KEY",
    ),
    "zai": ("https://api.z.ai/api/paas/v4", "ZAI_API_KEY"),
    "moonshot": ("https://api.moonshot.ai/v1", "MOONSHOT_API_KEY"),
    "groq": ("https://api.groq.com/openai/v1", "GROQ_API_KEY"),
    "together": ("https://api.together.ai/v1", "TOGETHER_API_KEY"),
    "fireworks": ("https://api.fireworks.ai/inference/v1", "FIREWORKS_API_KEY"),
}
ON_THIS_MACHINE = {
    "vllm": 8000, "sglang": 30000, "llama_cpp": 8080, "localai": 8080, "lmstudio": 1234,
    "ollama": 11434, "ollama_openai": 11434,
}  # fmt: skip


@pytest.fixture(autouse=True)
def clean(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("OLLAMA_HOST", "CODEKAVACH_OLLAMA_MODEL", "CODEKAVACH_OLLAMA_TRUST_TIER"):
        monkeypatch.delenv(name, raising=False)


def named(name: str, **llm: object) -> LLMSettings:
    return LLMSettings.model_validate({"default_provider": name, **llm})


@pytest.mark.parametrize("name", IDS)
def test_a_preset_is_usable_by_its_name(name: str) -> None:
    provider_id, provider = named(name, model="m-1").selected_provider()
    assert (provider_id, provider.preset) == (name, name)
    assert provider.model == (PRESETS[name].model or "m-1")
    assert endpoint_problem(provider, []) is None  # its address needs no allow-list entry


@pytest.mark.parametrize("name", IDS)
def test_a_preset_without_a_model_asks_for_one(name: str) -> None:
    if PRESETS[name].model is not None:
        assert named(name).providers[name].model == PRESETS[name].model
        return
    with pytest.raises(ValueError, match=rf"CK-CFG-033.*llm.providers.{name}.model.*--model"):
        named(name)


def test_auto_never_finds_a_preset(monkeypatch: pytest.MonkeyPatch) -> None:
    for _, variable in KEYED.values():
        monkeypatch.setenv(variable, "synthetic")
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic")
    llm = LLMSettings(model="m-1")
    assert set(llm.providers) == {"mock"} and llm.selected_provider()[0] == "mock"


def test_a_configured_provider_of_the_same_name_is_left_as_it_is() -> None:
    entry = {"kind": "openai-compatible", "base_url": "https://llm.example.test/v1", "model": "own"}
    llm = named("groq", model="m-1", providers={"groq": entry})
    assert (llm.providers["groq"].host, llm.providers["groq"].model) == ("llm.example.test", "own")


@pytest.mark.parametrize("name", sorted(KEYED))
def test_a_hosted_preset_has_its_address_and_key_and_is_public(name: str) -> None:
    url, variable = KEYED[name]
    provider = ProviderSettings.model_validate({"preset": name, "model": "m"})
    assert (str(provider.base_url).rstrip("/"), provider.api_key) == (url, f"env:{variable}")
    assert provider.kind is ProviderKind.OPENAI_COMPATIBLE
    assert provider.effective_trust_tier is TrustTier.PUBLIC


@pytest.mark.parametrize(("name", "port"), sorted(ON_THIS_MACHINE.items()))
def test_a_preset_for_this_machine_is_local(name: str, port: int) -> None:
    provider = ProviderSettings.model_validate({"preset": name, "model": "m"})
    assert provider.base_url is not None
    assert (provider.host, provider.base_url.port) == ("127.0.0.1", port)
    assert not provider.is_remote and provider.api_key is None


@pytest.mark.parametrize("name", IDS)
def test_a_written_address_wins_over_the_preset(name: str) -> None:
    entry = {"preset": name, "model": "m", "base_url": "https://llm.example.test/v1"}
    provider = ProviderSettings.model_validate(entry)
    assert provider.host == "llm.example.test" and provider.preset_host is None


def test_a_service_without_schemas_is_asked_for_json() -> None:
    modes = {name: preset.options.get("structured_mode") for name, preset in PRESETS.items()}
    assert {name for name, mode in modes.items() if mode == "json_object"} == {"deepseek", "zai"}


def test_a_kind_is_not_an_id_and_the_error_says_so() -> None:
    with pytest.raises(ValueError, match=r'CK-CFG-030.*"azure-openai" is a kind'):
        named("azure-openai", model="m")
    with pytest.raises(ValueError, match=r"CK-CFG-030.*a preset \(agentrouter, .*zai\)"):
        named("nope", model="m")


def test_a_stored_scan_by_a_preset_still_names_who_received_it() -> None:
    hosted = recorded_provider("groq", Settings())
    assert hosted is not None and hosted.host == "api.groq.com"
    # that a server on this machine answered would be a guess
    assert recorded_provider("vllm", Settings()) is None


def test_every_id_of_the_guide_resolves_and_every_kind_is_labelled() -> None:
    guide = (ROOT / "docs" / "guide" / "providers.md").read_text(encoding="utf-8")
    found: dict[str, set[str]] = {}
    for header, rows in re.findall(r"^\| (Id|Kind) \|.*\n\|[-| ]+\n((?:\|.*\n)+)", guide, re.M):
        cells = [line.split("|")[1] for line in rows.splitlines()]
        found.setdefault(header, set()).update(
            name for cell in cells for name in re.findall(r"`([^`]+)`", cell)
        )
    assert found["Id"] == {"mock", "replay", *IDS} - {"replay"}
    assert found["Kind"] <= {kind.value for kind in ProviderKind}
    assert set(BUILTIN_PROVIDERS) <= found["Id"]
