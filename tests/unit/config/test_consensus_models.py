"""``llm.consensus_models``: who may judge a finding besides the selected provider (ADR-0046)."""

from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from codekavach.config import Settings
from codekavach.config.validate import semantic_checks
from codekavach.core.models.enums import TrustTier

HOUSE = {"kind": "ollama", "model": "m"}
VENDOR = {"preset": "anthropic", "kind": "anthropic", "model": "m"}
OTHER = {"preset": "openai", "kind": "openai", "model": "n"}


def _settings(llm: dict[str, Any], **more: Any) -> Settings:
    providers = {"house": HOUSE, "vendor": VENDOR, "other": OTHER, **llm.pop("providers", {})}
    chosen = {"default_provider": "vendor", "providers": providers, **llm}
    return Settings.model_validate({"llm": chosen, **more})


def _codes(settings: Settings) -> list[tuple[str, str | None]]:
    found = semantic_checks(settings, {}, project_root=Path("/work/repo"))
    return [(issue.code.value, issue.key) for issue in found]


def test_it_is_empty_unless_named() -> None:
    assert _settings({}).llm.consensus_models == ()
    assert _settings({}).llm.panel() == ()
    named = _settings({"consensus_models": ["house", "vendor", "other"]})
    assert [name for name, _ in named.llm.panel()] == ["house", "other"]  # vendor is asked anyway
    assert set(named.llm.recipient_tiers()) == {TrustTier.PUBLIC, TrustTier.LOCAL}
    assert _settings({"consensus_models": ["house"], "enabled": False}).llm.panel() == ()


@pytest.mark.parametrize(
    ("llm", "words"),
    [
        ({"consensus_models": ["nobody"]}, "must be a key of llm.providers"),
        ({"consensus_models": ["house", "house"]}, "a second time"),
        ({"consensus_models": ["house"], "local_provider": "house"}, "names llm.local_provider"),
        (
            {"consensus_models": ["off"], "providers": {"off": {**HOUSE, "enabled": False}}},
            "names a disabled one",
        ),
        ({"consensus_models": ["house", "vendor", "other", "mock"]}, "at most 3"),
    ],
)
def test_a_list_that_cannot_be_asked_is_refused(llm: dict[str, Any], words: str) -> None:
    with pytest.raises(ValidationError, match=words):
        _settings(llm)


def test_what_the_operator_forbids_holds_for_every_judge() -> None:
    local = {"default_provider": "house", "consensus_models": ["vendor"]}
    assert _codes(_settings(dict(local))) == []
    assert _codes(_settings({**local, "allow_remote": False})) == [
        ("CK-CFG-031", "llm.allow_remote")
    ]
    assert _codes(_settings({**local, "require_zero_retention": True})) == [
        ("CK-CFG-031", "llm.require_zero_retention")
    ]


def test_a_hosted_judge_cannot_be_named_at_l0() -> None:
    local = {"default_provider": "house", "consensus_models": ["vendor"]}
    level = {"privacy": {"level": "L0"}}
    assert _codes(_settings(dict(local), **level)) == [("CK-CFG-032", "privacy.level")]
    assert _codes(_settings({**local, "consensus_models": []}, **level)) == []


def test_a_project_file_cannot_name_one() -> None:
    schema = Settings.model_json_schema()["$defs"]["LLMSettings"]["properties"]
    assert "restricted" in str(schema["consensus_models"])
