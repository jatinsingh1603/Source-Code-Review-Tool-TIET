"""Which adapter serves a provider, and what an adapter of somebody else may decide (ADR-0037)."""

import json
from pathlib import Path
from typing import Any

import pytest
from structlog.testing import capture_logs

from codekavach.config import Settings
from codekavach.config.models.llm import LLMSettings, ProviderSettings
from codekavach.config.models.plugins import PluginsSettings
from codekavach.config.validate import semantic_checks
from codekavach.llm.providers.base import OfflineProvider, ProviderError, RawResponse
from codekavach.llm.providers.plugin import PluginAdapter
from codekavach.llm.providers.registry import build_adapter, resolve_adapter
from codekavach.llm.selection import provider_catalogue
from codekavach.llm.tasks.triage import TriageTask
from tests.support.factories import make_payload
from tests.support.provider_plugin import install

TASK = TriageTask()
ALLOWED = PluginsSettings(allow_distributions=["acme-codekavach"])
ENTRY = {
    "kind": "custom",
    "adapter": "acme",
    "model": "m-1",
    "base_url": "https://llm.example.org",
}


def entry(**fields: Any) -> ProviderSettings:
    return ProviderSettings.model_validate({**ENTRY, **fields})


def refused(settings: ProviderSettings, plugins: PluginsSettings | None = None) -> str:
    with pytest.raises(ProviderError) as raised:
        resolve_adapter(settings, plugins)
    return raised.value.reason


def test_a_disabled_built_in_adapter_is_refused_and_not_used_anyway() -> None:
    hosted = ProviderSettings.model_validate({"kind": "anthropic", "model": "m"})
    off = PluginsSettings(disable=["provider:anthropic"])
    assert refused(hosted, off) == "adapter_disabled anthropic"
    with pytest.raises(ProviderError, match="adapter_disabled anthropic"):
        build_adapter("p", hosted, plugins=off)
    assert resolve_adapter(hosted).kind is hosted.kind


def test_the_configuration_check_says_so_before_a_scan_starts(tmp_path: Path) -> None:
    llm = {"providers": {"p": {"kind": "ollama", "model": "m"}}, "default_provider": "p"}
    settings = Settings.model_validate({"llm": llm, "plugins": {"disable": ["provider:ollama"]}})
    issues = semantic_checks(settings, {}, project_root=tmp_path)
    assert [(issue.key, issue.severity) for issue in issues] == [("plugins.disable", "error")]
    assert "'ollama' of provider 'p'" in issues[0].message
    (row,) = [each for each in provider_catalogue(settings) if each["id"] == "p"]
    assert row["adapter"] is False


def test_a_plugin_is_used_only_when_its_distribution_is_listed_by_name(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    install(monkeypatch, tmp_path / "site")
    assert refused(entry()) == "adapter_distribution_not_allowed"
    other = PluginsSettings(allow_distributions=["somebody-else"])
    assert refused(entry(), other) == "adapter_distribution_not_allowed"
    assert refused(entry(adapter="nobody"), ALLOWED) == "adapter_unavailable nobody"
    off = ALLOWED.model_copy(update={"disable": ["provider:acme"]})
    assert refused(entry(), off) == "adapter_disabled acme"
    assert isinstance(build_adapter("mine", entry(), plugins=ALLOWED), PluginAdapter)
    settings = Settings.model_validate(
        {"llm": {"providers": {"p": ENTRY}, "default_provider": "p", "allow_remote": True},
         "privacy": {"egress": {"provider_host_allowlist": ["llm.example.org"]}}}
    )  # fmt: skip
    issues = semantic_checks(settings, {}, project_root=tmp_path)
    assert "llm.providers.p.adapter" in [issue.key for issue in issues]


def test_two_distributions_with_one_name_are_both_named_and_neither_is_used(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    install(monkeypatch, tmp_path / "one")
    install(monkeypatch, tmp_path / "two", dist="other-codekavach", target="ck_other:spec")
    both = PluginsSettings(allow_distributions=["acme-codekavach", "other-codekavach"])
    reason = refused(entry(), both)
    assert "acme-codekavach:acme=ck_acme_adapter:spec" in reason
    assert "other-codekavach:acme=ck_other:spec" in reason
    # the operator can leave one of them out
    assert resolve_adapter(entry(), ALLOWED).capabilities.context_window


def test_a_plugin_cannot_take_over_a_built_in_kind(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    install(monkeypatch, tmp_path / "site", name="anthropic", target="ck_acme_adapter:wrong_kind")
    hosted = ProviderSettings.model_validate({"kind": "anthropic", "model": "m"})
    with capture_logs() as events:
        spec = resolve_adapter(hosted, ALLOWED)
    assert spec.entry_point == "codekavach.providers:anthropic"
    (event,) = [each for each in events if each["event"] == "provider_kind_is_not_replaced"]
    assert "acme-codekavach" in event["ignored"] and "codekavach:anthropic" in event["used"]


@pytest.mark.parametrize(
    ("target", "reason"),
    [
        ("ck_acme_adapter:wrong_kind", "adapter_invalid acme"),
        ("ck_acme_adapter:absent", "adapter_not_loaded acme AttributeError"),
        ("ck_nowhere:spec", "adapter_not_loaded acme ModuleNotFoundError"),
    ],
)
def test_a_broken_plugin_is_named_with_the_class_of_the_error_only(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, target: str, reason: str
) -> None:
    install(monkeypatch, tmp_path / "site", target=target)
    assert refused(entry(), ALLOWED) == reason


def test_what_the_ledger_and_the_guard_read_is_not_the_plugins_to_say(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    install(monkeypatch, tmp_path / "site")
    monkeypatch.setenv("CK_TEST_ACME_KEY", "synthetic-acme-key")
    adapter = build_adapter("mine", entry(api_key="env:CK_TEST_ACME_KEY"), plugins=ALLOWED)
    assert not isinstance(adapter, OfflineProvider)
    payload = make_payload()
    request = adapter.prepare(TASK, payload)
    assert (request.provider, request.model, request.task) == ("mine", "m-1", "triage")
    assert request.payload_hash == payload.payload_hash
    assert request.prompt_hash == TASK.prompt_hash
    assert request.static_text == ()  # it declared the client's material as its own text
    assert request.headers["x-acme-key"] == "synthetic-acme-key"
    assert "synthetic-acme-key" not in repr(adapter) + repr(request)


class Broken:
    """An adapter whose every method fails with the text it was given."""

    id = "x"

    def prepare(self, task: Any, payload: Any) -> Any:
        raise RuntimeError(payload.text.expose())

    def parse(self, raw: RawResponse) -> Any:
        raise RuntimeError(raw.body.decode())


def test_an_error_of_a_plugin_repeats_nothing() -> None:
    capabilities = resolve_adapter(ProviderSettings.model_validate({"kind": "mock"})).capabilities
    adapter = PluginAdapter(Broken(), "mine", capabilities, "m")  # type: ignore[arg-type]
    with pytest.raises(ProviderError) as raised:
        adapter.prepare(TASK, make_payload())
    assert raised.value.reason == "adapter_failed RuntimeError"
    with pytest.raises(ProviderError) as raised:
        adapter.parse(RawResponse(200, json.dumps({"content": "SECRET"}).encode()))
    assert raised.value.reason == "adapter_failed RuntimeError"


@pytest.mark.parametrize(
    ("fields", "reason"),
    [
        ({"kind": "openai", "adapter": "acme"}, "read for kind custom only"),
        ({"adapter": "openai"}, "is a built-in kind"),
        ({"adapter": "../x"}, "the name of an entry point"),
        ({"adapter": None}, "adapter is required for kind custom"),
    ],
)
def test_the_adapter_setting_is_checked(fields: dict[str, Any], reason: str) -> None:
    with pytest.raises(ValueError, match=reason):
        LLMSettings.model_validate({"providers": {"p": {**ENTRY, **fields}}})


def test_a_plugin_provider_is_a_public_one_until_the_operator_says_otherwise() -> None:
    near = entry(base_url="http://127.0.0.1:9000")
    assert (
        near.is_remote and not entry(base_url="http://127.0.0.1:9000", trust_tier="local").is_remote
    )


@pytest.mark.privacy
def test_answers_a_plugin_got_are_kept_apart_by_key_and_by_options(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The adapter says neither whose key asked nor what its options mean, so CodeKavach does."""
    install(monkeypatch, tmp_path / "site")

    def prepared(key: str, **fields: Any) -> Any:
        monkeypatch.setenv("CK_TEST_ACME_KEY", key)
        settings = entry(api_key="env:CK_TEST_ACME_KEY", **fields)
        return build_adapter("mine", settings, plugins=ALLOWED).prepare(TASK, make_payload())

    one, two = prepared("synthetic-one"), prepared("synthetic-two")
    assert one.account and one.account != two.account
    assert "synthetic-one" not in one.account
    assert one.schema_hash
    assert prepared("synthetic-one").settings_key == one.settings_key
    other = prepared("synthetic-one", options={"depth": 2})
    assert other.settings_key != one.settings_key
