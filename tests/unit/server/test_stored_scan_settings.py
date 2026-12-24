"""A stored scan opens after its provider was removed from the server (#242)."""

import json
from pathlib import Path

import pytest

pytest.importorskip("fastapi")

from codekavach.config import ConfigError
from codekavach.server.results import ScanPaths, load_scan_settings, remember_provider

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
