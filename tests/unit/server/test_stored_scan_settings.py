"""A stored scan opens after its provider was removed from the server (#242)."""

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("fastapi")

from codekavach.config import ConfigError, load_settings
from codekavach.config.snapshot import build_snapshot, write_snapshot
from codekavach.core.store.layout import StateLayout
from codekavach.server.results import ScanPaths, load_scan_settings, remember_provider, scan_env
from codekavach.server.routers.scans import _scan_settings

pytestmark = pytest.mark.unit


def _stored(tmp_path: Path, overrides: dict[str, object]) -> ScanPaths:
    paths = ScanPaths(tmp_path / "scan")
    paths.source.mkdir(parents=True)
    paths.settings_json.write_text(json.dumps(overrides), encoding="utf-8")
    return paths


def test_the_settings_of_a_scan_are_read_without_the_provider_it_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    llm = {"enabled": True, "default_provider": "ollama"}
    paths = _stored(tmp_path, {"privacy": {"level": "L3"}, "llm": llm})
    monkeypatch.setenv("OLLAMA_HOST", "127.0.0.1")
    monkeypatch.setenv("CODEKAVACH_OLLAMA_MODEL", "m")
    then = load_scan_settings(paths, tmp_path / "home", "CK_TEST_PASS")
    assert then.llm.default_provider == "ollama"
    monkeypatch.delenv("CODEKAVACH_OLLAMA_MODEL")
    now = load_scan_settings(paths, tmp_path / "home", "CK_TEST_PASS")
    assert (now.llm.enabled, str(now.privacy.level.value)) == (False, "L3")


def test_another_error_in_the_settings_is_still_an_error(tmp_path: Path) -> None:
    paths = _stored(tmp_path, {"privacy": {"level": "L9"}, "llm": {"default_provider": "gone"}})
    with pytest.raises(ConfigError):
        load_scan_settings(paths, tmp_path / "home", "CK_TEST_PASS")


def test_a_scan_by_the_built_in_ollama_keeps_the_server_it_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    llm = {"enabled": True, "default_provider": "ollama"}
    egress = {"provider_host_allowlist": ["10.0.0.5"]}
    paths = _stored(tmp_path, {"privacy": {"egress": egress}, "llm": llm})
    monkeypatch.setenv("OLLAMA_HOST", "10.0.0.5")
    monkeypatch.setenv("CODEKAVACH_OLLAMA_MODEL", "m-1")
    then = load_scan_settings(paths, tmp_path / "home", "CK_TEST_PASS")
    remember_provider(paths, then)

    def reread() -> tuple[str | None, str | None, str]:
        found = load_scan_settings(paths, tmp_path / "home", "CK_TEST_PASS")
        provider = found.llm.selected_provider()[1]
        return provider.host, provider.model, provider.effective_trust_tier.value

    # the variables are gone, then name another server; the scan went to the first one
    monkeypatch.delenv("CODEKAVACH_OLLAMA_MODEL")
    monkeypatch.delenv("OLLAMA_HOST")
    assert reread() == ("10.0.0.5", "m-1", "private")
    monkeypatch.setenv("OLLAMA_HOST", "127.0.0.1")
    monkeypatch.setenv("CODEKAVACH_OLLAMA_MODEL", "m-2")
    assert reread() == ("10.0.0.5", "m-1", "private")


def test_nothing_is_remembered_about_a_configured_provider(tmp_path: Path) -> None:
    paths = _stored(tmp_path, {"llm": {"default_provider": "mock"}})
    remember_provider(paths, load_scan_settings(paths, tmp_path / "home", "CK_TEST_PASS"))
    assert not paths.provider_json.exists()


def test_a_report_names_the_address_the_scan_used(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A configured provider that was moved since the scan: its payloads went to the first host."""
    entry = {"kind": "openai-compatible", "model": "m"}
    paths = _stored(tmp_path, {"llm": {"default_provider": "lab", "providers": {"lab": entry}}})
    monkeypatch.setenv("CODEKAVACH_LLM__PROVIDERS__LAB__BASE_URL", "https://one.example.test/v1")
    monkeypatch.setenv(
        "CODEKAVACH_PRIVACY__EGRESS__PROVIDER_HOST_ALLOWLIST", "one.example.test,two.example.test"
    )
    env = scan_env(tmp_path / "home", "CK_TEST_PASS")
    stored = json.loads(paths.settings_json.read_text(encoding="utf-8"))
    loaded = load_settings(target=paths.source, env=env, cli_overrides=stored)
    core_id = "scan_01MAK4G5T7PG8A2MPHDJ8RS92F"
    snapshot = StateLayout(paths.state_dir).snapshot_path(core_id)
    snapshot.parent.mkdir(parents=True)
    write_snapshot(build_snapshot(loaded, codekavach_version="0"), snapshot)
    monkeypatch.setenv("CODEKAVACH_LLM__PROVIDERS__LAB__BASE_URL", "https://two.example.test/v1")
    state: Any = SimpleNamespace(
        config=SimpleNamespace(home_dir=tmp_path / "home"), passphrase_env="CK_TEST_PASS"
    )
    row: Any = SimpleNamespace(id="scn_moved", core_scan_id=core_id)
    then = _scan_settings(state, row, paths)
    assert then.llm.providers["lab"].host == "one.example.test"
