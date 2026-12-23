"""``OLLAMA_HOST`` gives a usable ``ollama`` provider (E22-02, #242, ADR-0012)."""

from typing import Any

import pytest

from codekavach.config import Settings
from codekavach.config.endpoints import EndpointProblem, endpoint_problem
from codekavach.config.env_source import env_layer
from codekavach.config.models.llm import (
    builtin_hint,
    builtin_provider,
    ollama_base_url,
)
from codekavach.core.models import TrustTier

pytestmark = pytest.mark.unit
MODEL = "qwen2.5-coder:7b"


@pytest.fixture(autouse=True)
def clean(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("OLLAMA_HOST", "CODEKAVACH_OLLAMA_MODEL", "CODEKAVACH_OLLAMA_TRUST_TIER"):
        monkeypatch.delenv(name, raising=False)


def settings(monkeypatch: pytest.MonkeyPatch, *hosts: str, **env: str) -> Settings:
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return Settings.model_validate(
        {"privacy": {"egress": {"provider_host_allowlist": list(hosts)}}}
    )


@pytest.mark.parametrize(
    ("raw", "url"),
    [
        ("", "http://127.0.0.1:11434"),
        ("ollama", "http://ollama:11434"),
        ("10.0.0.5:9000", "http://10.0.0.5:9000"),
        (":9000", "http://127.0.0.1:9000"),
        ("0.0.0.0", "http://127.0.0.1:11434"),  # noqa: S104 - Ollama's listen address
        ("[::]:11434", "http://127.0.0.1:11434"),
        ("[fd00::5]", "http://[fd00::5]:11434"),
        ("http://ollama:11434/", "http://ollama:11434"),
        ("http://ollama", "http://ollama:80"),
        ("https://llm.example.org/ollama/", "https://llm.example.org:443/ollama"),
        (' "ollama:11434" ', "http://ollama:11434"),
        ("ftp://ollama", None),
        ("http://user:pass@ollama", None),
        ("ollama:notaport", None),
        ("a b", None),
        ("http://ollama?x=1", None),
        ("[::1", None),
        ("0x7f.1", "http://127.0.0.1:11434"),
        ("999.1.1.1", None),  # no address, and pydantic refuses it: it must not stop a start
    ],
)
def test_the_address_is_read_as_ollama_reads_it(raw: str, url: str | None) -> None:
    assert ollama_base_url(raw) == url


def test_the_container_settings_give_a_provider_that_may_send(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """What docker-compose.yml sets; the airgapped profile forbids remote providers."""
    found = settings(
        monkeypatch,
        "ollama",
        OLLAMA_HOST="http://ollama:11434",
        CODEKAVACH_OLLAMA_MODEL=MODEL,
        CODEKAVACH_OLLAMA_TRUST_TIER="local",
    )
    provider = found.llm.providers["ollama"]
    assert (provider.host, provider.model, provider.is_remote) == ("ollama", MODEL, False)
    assert endpoint_problem(provider, found.privacy.egress.provider_host_allowlist) is None
    assert endpoint_problem(provider, []) is EndpointProblem.HOST


@pytest.mark.parametrize(
    ("host", "tier", "insecure"),
    [
        ("127.0.0.1", TrustTier.LOCAL, False),
        ("http://ollama:11434", TrustTier.PRIVATE, True),
        ("192.168.1.7", TrustTier.PRIVATE, True),
        ("https://192.168.1.7", TrustTier.PRIVATE, False),
        ("https://ollama.example.org", TrustTier.PUBLIC, False),
    ],
)
def test_the_tier_follows_the_address(
    monkeypatch: pytest.MonkeyPatch, host: str, tier: TrustTier, insecure: bool
) -> None:
    found = settings(monkeypatch, OLLAMA_HOST=host, CODEKAVACH_OLLAMA_MODEL=MODEL)
    provider = found.llm.providers["ollama"]
    assert (provider.effective_trust_tier, provider.allow_insecure_http) == (tier, insecure)


@pytest.mark.parametrize(
    "env",
    [
        {"OLLAMA_HOST": "ollama"},
        {"CODEKAVACH_OLLAMA_MODEL": MODEL},
        {"OLLAMA_HOST": "ftp://x", "CODEKAVACH_OLLAMA_MODEL": MODEL},
        {"OLLAMA_HOST": " ", "CODEKAVACH_OLLAMA_MODEL": " "},
        {"OLLAMA_HOST": "999.1.1.1", "CODEKAVACH_OLLAMA_MODEL": MODEL},
        {"OLLAMA_HOST": "ollama", "CODEKAVACH_OLLAMA_TRUST_TIER": "mine"},
    ],
)
def test_half_a_configuration_adds_nothing_and_breaks_nothing(
    monkeypatch: pytest.MonkeyPatch, env: dict[str, str]
) -> None:
    assert "ollama" not in settings(monkeypatch, **env).llm.providers
    hint = builtin_hint("ollama")
    assert hint is not None
    assert "OLLAMA_HOST" in hint
    assert "CODEKAVACH_OLLAMA_MODEL" in hint
    assert builtin_provider("ollama").host is not None


def test_naming_it_works_with_a_model_for_the_run_and_fails_without(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OLLAMA_HOST", "127.0.0.1:11500")
    llm: dict[str, Any] = {"default_provider": "ollama", "model": MODEL}
    provider = Settings.model_validate({"llm": llm}).llm.providers["ollama"]
    assert (str(provider.base_url), provider.model) == ("http://127.0.0.1:11500/", MODEL)
    with pytest.raises(ValueError, match=r"CK-CFG-033.*ollama\.model"):
        Settings.model_validate({"llm": {"default_provider": "ollama"}})


def test_a_configured_entry_wins_and_auto_never_picks_the_built_in_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    found = settings(monkeypatch, OLLAMA_HOST="127.0.0.1", CODEKAVACH_OLLAMA_MODEL=MODEL)
    assert found.llm.select_provider()[0] == "mock"
    own = {"llm": {"providers": {"ollama": {"kind": "ollama", "model": "own"}}}}
    assert Settings.model_validate(own).llm.providers["ollama"].model == "own"


def test_a_wrong_tier_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError, match=r"CODEKAVACH_OLLAMA_TRUST_TIER.*local, private or public"):
        settings(
            monkeypatch,
            OLLAMA_HOST="ollama",
            CODEKAVACH_OLLAMA_MODEL=MODEL,
            CODEKAVACH_OLLAMA_TRUST_TIER="mine",
        )


def test_the_process_variables_are_known() -> None:
    names = {"CODEKAVACH_OLLAMA_MODEL": MODEL, "CODEKAVACH_OLLAMA_TRUST_TIER": "local"}
    assert env_layer(names) == (None, [])
