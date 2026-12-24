"""``llm.local_provider``: only a provider whose answers stay on the client's network (ADR-0038)."""

from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from codekavach.config import Settings
from codekavach.config.models.llm import RoutingMode
from codekavach.config.validate import semantic_checks

HOUSE = {"kind": "ollama", "model": "m"}
VENDOR = {"preset": "anthropic", "kind": "anthropic", "model": "m"}
BOX = "https://gpu.lab.example/v1"
LAN = {"kind": "openai-compatible", "model": "m", "base_url": BOX, "trust_tier": "local"}


def _settings(llm: dict[str, Any], **more: Any) -> Settings:
    providers = {"house": HOUSE, "vendor": VENDOR, "lan": LAN}
    return Settings.model_validate({"llm": {"providers": providers, **llm}, **more})


def _codes(settings: Settings) -> list[str]:
    found = semantic_checks(settings, {}, project_root=Path("/work/repo"))
    return [issue.code.value for issue in found]


def test_it_is_off_unless_named() -> None:
    settings = _settings({})
    assert settings.llm.local_review() is None
    assert settings.llm.routing is RoutingMode.BY_LEVEL
    named = _settings({"local_provider": "house"}).llm.local_review()
    assert named is not None
    assert named[0] == "house"
    assert _settings({"local_provider": "house", "enabled": False}).llm.local_review() is None


@pytest.mark.parametrize(
    ("llm", "words"),
    [
        ({"local_provider": "nobody"}, "must be a key of llm.providers"),
        ({"local_provider": "vendor"}, "needs trust_tier local"),
        ({"routing": "local_first"}, "needs llm.local_provider"),
        (
            {"local_provider": "off", "providers": {"off": {**HOUSE, "enabled": False}}},
            "names a disabled one",
        ),
        (
            {
                "local_provider": "tool",
                "providers": {
                    "tool": {
                        "kind": "cli-bridge",
                        "model": "m",
                        "command": ["ask"],
                        "trust_tier": "local",
                    }
                },
            },
            "cannot be of kind cli-bridge",
        ),
    ],
)
def test_one_that_may_pass_code_on_is_refused(llm: dict[str, Any], words: str) -> None:
    with pytest.raises(ValidationError, match=words):
        _settings(llm)


def test_its_host_must_be_allowed_like_any_other() -> None:
    chosen = {"local_provider": "lan"}
    assert _codes(_settings(chosen)) == ["CK-CFG-034"]
    listed = {"egress": {"provider_host_allowlist": ["gpu.lab.example"]}}
    assert _codes(_settings(chosen, privacy=listed)) == []


def test_level_l0_with_a_hosted_default_is_possible_with_it() -> None:
    hosted = {"default_provider": "vendor"}
    assert _codes(_settings(hosted, privacy={"level": "L0"})) == ["CK-CFG-032"]
    both = {**hosted, "local_provider": "house"}
    assert _codes(_settings(both, privacy={"level": "L0"})) == []


def test_a_project_file_cannot_name_or_switch_it() -> None:
    schema = Settings.model_json_schema()["$defs"]["LLMSettings"]["properties"]
    for key in ("local_provider", "routing"):
        assert schema[key].get("x-codekavach-restricted") or "restricted" in str(schema[key])
