"""Which provider a run uses, and why it fell back to ``mock`` (E22-01)."""

from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from codekavach.config import Settings
from codekavach.llm.selection import ProviderNotConfigured, select_provider

KEY = "CODEKAVACH_TEST_PROVIDER_KEY"
REMOTE: dict[str, Any] = {
    "kind": "openai",
    "model": "m",
    "api_key": f"env:{KEY}",
}
LOCAL: dict[str, Any] = {"kind": "ollama", "model": "m"}


def _settings(providers: dict[str, Any], *, allow_remote: bool = True) -> Settings:
    return Settings.model_validate({"llm": {"providers": providers, "allow_remote": allow_remote}})


@pytest.mark.parametrize(
    ("providers", "allow_remote", "has_key", "chosen", "reason"),
    [
        ({}, True, False, "mock", "no_provider_configured"),
        ({"r": REMOTE}, False, True, "mock", "remote_not_allowed"),
        ({"r": REMOTE}, True, False, "mock", "no_key_available"),
        ({"r": REMOTE}, True, True, "r", None),
        ({"r": {**REMOTE, "enabled": False}}, True, True, "mock", "no_provider_configured"),
        ({"l": LOCAL}, False, False, "l", None),
    ],
)
def test_the_automatic_choice(  # noqa: PLR0917 - one column per input
    monkeypatch: pytest.MonkeyPatch,
    providers: dict[str, Any],
    allow_remote: bool,
    has_key: bool,
    chosen: str,
    reason: str | None,
) -> None:
    if has_key:
        monkeypatch.setenv(KEY, "test-value")
    else:
        monkeypatch.delenv(KEY, raising=False)
    selected = select_provider(_settings(providers, allow_remote=allow_remote))
    assert (selected.provider_id, selected.fallback_reason) == (chosen, reason)


def test_an_unknown_id_is_named_with_the_configured_ones() -> None:
    with pytest.raises(ProviderNotConfigured, match="nope") as caught:
        select_provider(_settings({"r": REMOTE}), requested="nope")
    assert "r" in caught.value.configured


PROVIDER = st.builds(
    lambda base, enabled: {**base, "enabled": enabled},
    st.sampled_from([REMOTE, LOCAL]),
    st.booleans(),
)


@given(st.dictionaries(st.sampled_from(["a", "b", "c"]), PROVIDER), st.booleans())
@settings(max_examples=50, deadline=None)
def test_no_remote_provider_is_chosen_when_remote_is_off(
    providers: dict[str, Any], allow_remote: bool
) -> None:
    selected = select_provider(_settings(providers, allow_remote=allow_remote))
    assert allow_remote or not selected.settings.is_remote


def test_a_hosted_provider_without_zero_retention_is_skipped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(KEY, "test-value")
    settings_ = Settings.model_validate(
        {"llm": {"providers": {"r": REMOTE}, "require_zero_retention": True}}
    )
    selected = select_provider(settings_)
    assert (selected.provider_id, selected.fallback_reason) == ("mock", "zero_retention_required")


def test_a_declared_zero_retention_provider_is_chosen(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(KEY, "test-value")
    providers = {"r": REMOTE, "z": {**REMOTE, "zero_retention": True}}
    settings_ = Settings.model_validate(
        {"llm": {"providers": providers, "require_zero_retention": True}}
    )
    assert select_provider(settings_).provider_id == "z"


def test_a_local_provider_needs_no_declaration() -> None:
    settings_ = Settings.model_validate(
        {"llm": {"providers": {"l": LOCAL}, "require_zero_retention": True}}
    )
    assert select_provider(settings_).provider_id == "l"
