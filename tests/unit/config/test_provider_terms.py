"""What each provider keeps: a dated record for every kind and preset, and honest wording."""

from datetime import date
from pathlib import Path
from typing import Any

import pytest
import yaml

from codekavach.config import Settings
from codekavach.config.endpoints import EndpointProblem, endpoint_hint, endpoint_problem
from codekavach.config.errors import ConfigError, ConfigIssue
from codekavach.config.models.llm import AGGREGATOR_KINDS, PRESETS, ProviderKind, ProviderSettings
from codekavach.config.provider_terms import (
    describe_provider,
    recipient_of,
    retention_basis,
    shipped_terms,
    terms_of,
)
from codekavach.config.release_data import PROVIDER_TERMS, data_file
from codekavach.config.validate import semantic_checks
from codekavach.core.models import TrustTier

OWN = """
schema_version: 1
providers:
  primary:
    operator: Anthropic
    hosting: vendor
    retention_days: 0
    training: "no"
    note: Addendum of the contract
    checked: 2026-12-01
"""


def provider(**values: Any) -> ProviderSettings:
    return ProviderSettings.model_validate({"model": "m", **values})


def told(settings: Settings | None = None, **values: Any) -> str:
    return describe_provider("primary", provider(**values), settings or Settings())[0]


def test_every_kind_and_every_preset_has_an_entry() -> None:
    shipped = shipped_terms()
    assert set(shipped.kinds) == {kind.value for kind in ProviderKind}
    assert set(shipped.presets) == set(PRESETS)


def test_each_fact_has_the_page_it_was_read_from() -> None:
    raw = yaml.safe_load(data_file(PROVIDER_TERMS).read_text(encoding="utf-8"))
    for name, entry in {**raw["kinds"], **raw["presets"]}.items():
        facts = {"retention_days", "training", "zero_retention"} & set(entry)
        if facts:
            assert entry["docs_url"].startswith("https://"), name
            assert isinstance(entry["checked"], date), name


def test_the_intermediaries_of_the_code_and_of_the_record_agree() -> None:
    shipped = shipped_terms()
    by_record = {ProviderKind(name) for name, terms in shipped.kinds.items() if terms.aggregator}
    assert by_record == AGGREGATOR_KINDS
    presets = {name for name, terms in shipped.presets.items() if terms.aggregator}
    assert presets == {"agentrouter", "agentrouter_claude", "agentrouter_codex", "openrouter"}


def test_a_preset_with_a_vendor_host_is_found_by_that_host() -> None:
    for name, preset in PRESETS.items():
        found = terms_of("p", provider(preset=name))
        if preset.kind is not ProviderKind.OPENAI_COMPATIBLE or name == "openrouter":
            assert found == shipped_terms().presets[name], name


def test_agentrouter_is_an_unverified_additional_processor() -> None:
    text, facts = describe_provider("agentrouter", provider(preset="agentrouter"), Settings())
    assert "in addition to the vendor of the model and is an additional data processor" in text
    assert "Terms not verified" in text
    assert "answers only the clients on its own list" in text and "Codex" not in text
    assert "OpenAI" not in text
    assert (facts["aggregator"], facts["verified"], facts["retention_days"]) == (
        True, False, "unknown",
    )  # fmt: skip


def test_a_kind_is_not_described_with_its_vendors_terms_at_another_host() -> None:
    text = told(kind="openai", base_url="https://gateway.example.org/v1")
    assert "OpenAI" not in text and "Terms not verified" in text
    assert "OpenAI keeps requests and answers for up to 30 days" in told(kind="openai")
    # and a compatible client that talks to the vendor gets the vendor's terms
    assert "Hosted by OpenAI" in told(
        kind="openai-compatible", base_url="https://api.openai.com/v1"
    )


def test_zero_retention_says_what_is_left_out_and_what_the_operator_declared() -> None:
    text = told(kind="anthropic")
    assert "Zero retention is possible after approval; not covered: Claude Opus 5.6" in text
    assert "Your configuration declares" not in text
    assert "Your configuration declares zero retention" in told(
        kind="anthropic", zero_retention=True
    )


def test_a_provider_that_keeps_everything_here_has_no_terms_to_check() -> None:
    assert told(kind="mock") == "Answers on this machine; nothing is sent to a provider."
    text, facts = describe_provider("primary", provider(kind="ollama"), Settings())
    assert text == "Runs on this machine; nothing is retained by a third party."
    assert facts["verified"] is None
    away = told(
        kind="ollama", base_url="http://10.0.0.5:11434", trust_tier="private",
        allow_insecure_http=True,
    )  # fmt: skip
    assert "Your own server at 10.0.0.5" in away and "this machine" not in away


def test_a_proxy_on_this_machine_is_local_only_when_the_operator_says_so() -> None:
    proxy = provider(kind="litellm", base_url="http://127.0.0.1:4000")
    assert proxy.effective_trust_tier is TrustTier.PUBLIC and proxy.is_remote
    problem = endpoint_problem(proxy, [])
    assert problem is not None
    assert 'trust_tier = "local" only when' in endpoint_hint(problem, "proxy", proxy)
    named = provider(kind="litellm", base_url="http://127.0.0.1:4000", trust_tier="local")
    assert not named.is_remote and endpoint_problem(named, []) is None
    assert "additional data processor" in told(
        kind="litellm", base_url="http://127.0.0.1:4000", trust_tier="local"
    )


def problems(settings: Settings) -> list[ConfigIssue]:
    return semantic_checks(settings, {}, project_root=Path("/nowhere"))


def settings_with(path: Path, **primary: Any) -> Settings:
    entry = {"kind": "anthropic", "model": "m", **primary}
    llm = {"provider_terms_file": str(path), "providers": {"primary": entry}}
    return Settings.model_validate({"llm": llm})


def test_the_operators_file_replaces_an_entry(tmp_path: Path) -> None:
    path = tmp_path / "terms.yaml"
    path.write_text(OWN, encoding="utf-8")
    settings = settings_with(path)
    text = told(settings, kind="anthropic")
    assert "Anthropic keeps no requests or answers" in text
    assert "Addendum of the contract. Read on 2026-12-01." in text
    assert "30 days" not in text
    assert recipient_of("primary", settings) == text


@pytest.mark.parametrize(
    ("content", "words"),
    [
        ("schema_version: 1\nproviders: {p: {operator: X}}\n", "hosting"),
        ("schema_version: 1\nkinds: {xai: {operator: X, hosting: vendor, retention_days: 3}}\n",
         "need the date"),
        ("a: [", "not valid YAML"),
        ("schema_version: 1\nkinds: {antropic: {operator: X, hosting: vendor}}\n",
         "kinds has no antropic"),
        ("schema_version: 1\npresets: {mine: {operator: X, hosting: vendor}}\n",
         "presets has no mine"),
        ("schema_version: 1\npresets: {openai: {same_as: [x]}}\n", "presets.openai"),
    ],
)  # fmt: skip
def test_a_file_that_cannot_be_used_is_a_configuration_error(
    tmp_path: Path, content: str, words: str
) -> None:
    path = tmp_path / "terms.yaml"
    path.write_text(content, encoding="utf-8")
    settings = settings_with(path)
    issues = problems(settings)
    assert [issue.key for issue in issues] == ["llm.provider_terms_file"]
    assert words in issues[0].message
    with pytest.raises(ConfigError):
        told(settings, kind="anthropic")
    assert "cannot be used" in str(recipient_of("primary", settings))


@pytest.mark.parametrize(("section", "name"), [("kinds", "anthropic"), ("presets", "agentrouter")])
def test_an_entry_by_kind_or_preset_replaces_the_shipped_one(
    tmp_path: Path, section: str, name: str
) -> None:
    """It names no hosts, so it is about the hosts of the shipped entry, and about no other."""
    path = tmp_path / "terms.yaml"
    entry = "{operator: Contract Ltd, hosting: vendor, retention_days: 0, checked: 2026-12-01}"
    path.write_text(f"schema_version: 1\n{section}: {{{name}: {entry}}}\n", encoding="utf-8")
    settings = settings_with(path)
    own = provider(**{"kind" if section == "kinds" else "preset": name})
    assert "Contract Ltd keeps no requests" in describe_provider("p", own, settings)[0]
    away = provider(kind=own.kind, base_url="https://gateway.example.org")
    assert "Contract Ltd" not in describe_provider("p", away, settings)[0]


def test_a_local_tier_does_not_turn_a_vendor_into_this_machine() -> None:
    claimed = provider(kind="openai", trust_tier="local")
    text, facts = describe_provider("p", claimed, Settings())
    assert "Hosted by OpenAI: payloads leave the machine" in text and facts["verified"] is True
    assert endpoint_problem(claimed, []) is EndpointProblem.HOST
    named = told(kind="openai-compatible", base_url="https://box.example.org", trust_tier="local")
    assert named == "Runs at box.example.org, which your trust tier declares to be this machine."


def test_a_relative_path_is_refused() -> None:
    with pytest.raises(ValueError, match="must be an absolute path"):
        settings_with(Path("terms.yaml"))


def test_an_intermediary_of_the_file_needs_a_tier_at_a_local_address(tmp_path: Path) -> None:
    path = tmp_path / "terms.yaml"
    path.write_text(
        "schema_version: 1\nproviders: {primary: {operator: Gate, hosting: aggregator}}\n",
        encoding="utf-8",
    )
    local = {"kind": "openai-compatible", "base_url": "http://127.0.0.1:9000/v1"}
    issues = problems(settings_with(path, **local))
    assert [issue.key for issue in issues] == ["llm.providers.primary.trust_tier"]
    assert problems(settings_with(path, **local, trust_tier="local")) == []


def test_a_scan_that_stayed_here_names_no_recipient() -> None:
    assert recipient_of("mock", Settings()) is None
    assert "gone is not in the configuration any more" in str(recipient_of("gone", Settings()))
    assert "additional data processor" in str(recipient_of("agentrouter", Settings()))
    own = {"kind": "ollama", "model": "m", "base_url": "https://gpu.internal",
           "trust_tier": "private"}  # fmt: skip
    settings = Settings.model_validate({"llm": {"providers": {"own": own}}})
    assert "Your own server at gpu.internal" in str(recipient_of("own", settings))


@pytest.mark.parametrize(
    ("values", "basis"),
    [
        ({"kind": "mock"}, "local"),
        ({"kind": "openai-compatible", "base_url": "http://127.0.0.1:1234/v1"}, "local"),
        ({"kind": "ollama", "base_url": "https://gpu.internal", "trust_tier": "private"},
         "own_server"),
        ({"kind": "anthropic", "zero_retention": True}, "declared"),
        ({"kind": "anthropic"}, "vendor_terms"),
        ({"kind": "anthropic", "trust_tier": "local"}, "vendor_terms"),
        ({"kind": "openai", "preset": "agentrouter"}, "unverified"),
        ({"kind": "openai-compatible", "base_url": "https://models.example.com"}, "unverified"),
    ],
)  # fmt: skip
def test_the_ground_for_what_is_known_about_retention(values: dict[str, Any], basis: str) -> None:
    settings = Settings.model_validate({"llm": {"providers": {"used": {"model": "m", **values}}}})
    assert retention_basis("used", settings) == basis
    assert retention_basis("removed-since", settings) == "unverified"
