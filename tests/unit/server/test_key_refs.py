"""Which secret references a provider key and a tenant's vault key may name."""

from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from codekavach.config.keys import held_secret
from codekavach.server.config import ServerConfig
from codekavach.server.db.models import SettingRow
from codekavach.server.key_refs import (
    OPERATOR_REF,
    PROVIDER_KEY_REFS_ENV,
    VAULT_KEY_REFS_ENV,
    KeyRefNotAllowedError,
    check_provider_key_ref,
    check_vault_key_ref,
    public_ref,
)
from codekavach.server.provider_keys import load_server_settings
from codekavach.server.state import SETTINGS_KEY, ProviderIncompleteError, ServerState


@pytest.fixture
def config(tmp_path: Path) -> ServerConfig:
    return ServerConfig(data_dir=tmp_path / "data", ui_dir=None, workers=1, seed=False)


@pytest.mark.parametrize(
    ("provider", "reference"),
    [
        ("agentrouter", "env:CODEKAVACH_AGENTROUTER_API_KEY"),
        ("openai", "env:OPENAI_API_KEY"),
        ("gemini", "env:GOOGLE_API_KEY"),
        ("openrouter", "env:OPENROUTER_API_KEY"),
    ],
)
def test_the_documented_variable_of_a_provider_is_allowed(
    config: ServerConfig, provider: str, reference: str
) -> None:
    check_provider_key_ref(reference, provider, config)


def test_a_value_held_for_a_running_scan_cannot_be_named(config: ServerConfig) -> None:
    with held_secret("synthetic-held-value") as reference:
        with pytest.raises(KeyRefNotAllowedError):
            check_provider_key_ref(reference, "openai", config)
        with pytest.raises(KeyRefNotAllowedError):
            check_vault_key_ref(reference, config)


@pytest.mark.parametrize(
    ("provider", "reference"),
    [
        ("openai", "env:CODEKAVACH_SERVER_VAULT_PASSPHRASE"),
        ("openai", "env:CODEKAVACH_SERVER_KEY"),
        ("openai", "env:CODEKAVACH_ADMIN_PASSWORD"),
        ("openai", "env:CODEKAVACH_GOOGLE_CLIENT_SECRET"),
        ("openai", "env:CODEKAVACH_OIDC_CLIENT_SECRET_FILE"),
        ("openai", "env:PATH"),
        ("openai", "file:/etc/passwd"),
        ("openai", "keyring:codekavach-vault/some-vault"),
        ("agentrouter", "env:OPENAI_API_KEY"),  # another vendor's key is a leak of its own
        ("no-such-provider", "env:OPENAI_API_KEY"),
    ],
)
def test_any_other_reference_is_refused(
    config: ServerConfig, provider: str, reference: str
) -> None:
    with pytest.raises(KeyRefNotAllowedError) as caught:
        check_provider_key_ref(reference, provider, config)
    assert reference.partition(":")[2] not in str(caught.value).replace(PROVIDER_KEY_REFS_ENV, "")


def test_the_operator_allows_references_and_a_directory_of_secret_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    outside = tmp_path / "outside.key"
    outside.write_text("x", encoding="utf-8")
    (secrets / "link.key").symlink_to(outside)
    monkeypatch.setenv(PROVIDER_KEY_REFS_ENV, f"env:TEAM_LLM_KEY, file:{secrets}/")
    config = ServerConfig(data_dir=tmp_path / "data", ui_dir=None, seed=False)
    check_provider_key_ref("env:TEAM_LLM_KEY", "openai", config)
    check_provider_key_ref(f"file:{secrets}/openai.key", "openai", config)
    for escape in (f"{secrets}/../outside.key", f"{secrets}/link.key", str(secrets)):
        with pytest.raises(KeyRefNotAllowedError):
            check_provider_key_ref(f"file:{escape}", "openai", config)


def test_a_server_secret_is_refused_even_when_a_list_names_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = tmp_path / "data"
    client_secret = tmp_path / "oidc-secret"
    monkeypatch.setenv("CODEKAVACH_OIDC_CLIENT_SECRET_FILE", str(client_secret))
    monkeypatch.setenv(
        PROVIDER_KEY_REFS_ENV,
        f"env:CODEKAVACH_SERVER_KEY,file:{tmp_path}/,file:{data}/server.key",
    )
    monkeypatch.setenv(VAULT_KEY_REFS_ENV, "env:ACME_VAULT_KEY,env:CODEKAVACH_SERVER_KEY")
    config = ServerConfig(data_dir=data, ui_dir=None, seed=False)
    for reference in (
        "env:CODEKAVACH_SERVER_KEY",
        f"file:{data}/server.key",
        f"file:{tmp_path}/elsewhere/../data/vault.passphrase",
        f"file:{client_secret}",
    ):
        with pytest.raises(KeyRefNotAllowedError):
            check_provider_key_ref(reference, "openai", config)
    with pytest.raises(KeyRefNotAllowedError):
        check_vault_key_ref("env:CODEKAVACH_SERVER_KEY", config)


def test_a_vault_key_reference_needs_the_operators_list_and_is_never_a_provider_key(
    config: ServerConfig,
) -> None:
    with pytest.raises(KeyRefNotAllowedError):
        check_vault_key_ref("env:ACME_VAULT_KEY", config)
    config.vault_key_refs = ("env:ACME_VAULT_KEY",)
    config.provider_key_refs = ("env:ACME_VAULT_KEY",)
    check_vault_key_ref("env:ACME_VAULT_KEY", config)
    with pytest.raises(KeyRefNotAllowedError):
        check_provider_key_ref("env:ACME_VAULT_KEY", "openai", config)


def test_a_malformed_entry_of_the_list_stops_the_server(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(PROVIDER_KEY_REFS_ENV, "TEAM_LLM_KEY")
    with pytest.raises(ValueError, match=PROVIDER_KEY_REFS_ENV):
        ServerConfig(data_dir=tmp_path, ui_dir=None, seed=False)


def test_a_stored_reference_that_is_not_allowed_is_ignored_on_load(config: ServerConfig) -> None:
    state = ServerState(config)
    try:
        with state.db.transaction() as session:
            session.add(
                SettingRow(
                    key=SETTINGS_KEY,
                    value={
                        "provider_key_refs": {
                            "openai": "env:CODEKAVACH_SERVER_VAULT_PASSPHRASE",
                            "anthropic": "env:ANTHROPIC_API_KEY",
                        }
                    },
                )
            )
        assert state.get_settings()["provider_key_refs"] == {"anthropic": "env:ANTHROPIC_API_KEY"}
    finally:
        state.close()


def _providers(state: ServerState) -> dict[str, Any]:
    """The providers of a scan's configuration, loaded as a scan loads them."""
    return dict(load_server_settings(state, state.provider_overrides()).llm.providers)


def test_a_reference_alone_cannot_make_the_configuration_invalid(config: ServerConfig) -> None:
    """A provider without a model stopped every scan and the providers page of the server."""
    state = ServerState(config)
    refs = {"openai": "env:OPENAI_API_KEY"}
    try:
        with pytest.raises(
            ProviderIncompleteError, match="CODEKAVACH_LLM__PROVIDERS__OPENAI__MODEL"
        ):
            state.put_settings({"provider_key_refs": refs})
        assert state.get_settings()["provider_key_refs"] == {}
        # As an older release stored it: left out, and everything else still loads.
        with state.db.transaction() as session:
            session.add(SettingRow(key=SETTINGS_KEY, value={"provider_key_refs": refs}))
        assert "openai" not in _providers(state)
        # The default provider with the default model is complete.
        chosen = {"default_provider": "openai", "default_model": "gpt-test"}
        state.put_settings({**chosen, "provider_key_refs": refs})
        found = _providers(state)["openai"]
        assert (found.model, found.api_key) == ("gpt-test", "env:OPENAI_API_KEY")
        state.put_settings({"default_provider": "mock", "default_model": None})
        assert "openai" not in _providers(state)
    finally:
        state.close()


def test_a_reference_reaches_a_provider_the_operator_configured(
    config: ServerConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CODEKAVACH_LLM__PROVIDERS__CLAUDE__PRESET", "anthropic")
    monkeypatch.setenv("CODEKAVACH_LLM__PROVIDERS__CLAUDE__MODEL", "claude-test")
    config.provider_key_refs = ("env:TEAM_LLM_KEY",)
    state = ServerState(config)
    try:
        state.put_settings({"provider_key_refs": {"claude": "env:TEAM_LLM_KEY"}})
        found = _providers(state)["claude"]
        assert (found.model, found.api_key) == ("claude-test", "env:TEAM_LLM_KEY")
        with pytest.raises(ProviderIncompleteError):  # nothing on this server has that name
            state.put_settings({"provider_key_refs": {"nobody": "env:TEAM_LLM_KEY"}})
    finally:
        state.close()


def test_only_documented_variables_are_shown_to_everyone() -> None:
    assert public_ref("env:OPENAI_API_KEY") == "env:OPENAI_API_KEY"
    assert public_ref("env:CODEKAVACH_AGENTROUTER_API_KEY") == "env:CODEKAVACH_AGENTROUTER_API_KEY"
    for private in ("env:TEAM_LLM_KEY", "file:/run/secrets/openai", "keyring:codekavach/openai"):
        assert public_ref(private) == OPERATOR_REF
