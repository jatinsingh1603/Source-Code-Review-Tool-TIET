import re
import tomllib
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from codekavach.config import Settings
from codekavach.config.models.privacy import (
    DEFAULT_NEVER_SEND,
    EgressSettings,
    PathRule,
    PrivacySettings,
    VaultSettings,
)
from codekavach.core.models import PrivacyLevel, TrustTier

EXAMPLE = """
[privacy]
level = "L3"
domain_terms = ["kavachbank", "interest-accrual"]

[[privacy.paths]]
pattern = "src/engine/fees/**"
level = "L4"

[[privacy.paths]]
pattern = "config/keys/**"
never_send = true
"""


def message(error: ValidationError) -> str:
    details = error.errors()[0]
    return str(details.get("ctx", {}).get("error", details["msg"]))


def test_defaults() -> None:
    privacy = Settings().privacy
    assert privacy.level is PrivacyLevel.L3
    assert privacy.min_level is PrivacyLevel.L1
    assert privacy.provider_tier_levels == {
        TrustTier.LOCAL: PrivacyLevel.L1,
        TrustTier.PRIVATE: PrivacyLevel.L2,
        TrustTier.PUBLIC: PrivacyLevel.L3,
    }
    assert privacy.paths == []
    assert privacy.never_send == DEFAULT_NEVER_SEND
    assert privacy.domain_terms == []
    assert privacy.domain_terms_file is None
    assert privacy.public_allowlist_extra == []
    assert privacy.vault.key_source == "keyring"
    assert privacy.vault.passphrase is None
    assert privacy.floor_for_tier(TrustTier.PUBLIC) is PrivacyLevel.L3


def test_partial_tier_map_is_completed() -> None:
    privacy = PrivacySettings.model_validate({"provider_tier_levels": {"public": "L4"}})
    assert privacy.provider_tier_levels[TrustTier.PUBLIC] is PrivacyLevel.L4
    assert privacy.provider_tier_levels[TrustTier.LOCAL] is PrivacyLevel.L1


def test_example_and_floor_violation() -> None:
    data = tomllib.loads(EXAMPLE)
    settings = Settings.model_validate(data)
    assert settings.privacy.paths[0].level is PrivacyLevel.L4
    data["privacy"]["min_level"] = "L3"
    data["privacy"]["paths"][0]["level"] = "L2"
    with pytest.raises(ValidationError) as info:
        Settings.model_validate(data)
    assert message(info.value).startswith("[CK-CFG-037]")


def test_level_below_min_level() -> None:
    with pytest.raises(ValidationError) as info:
        PrivacySettings.model_validate({"level": "L2", "min_level": "L3"})
    assert message(info.value).startswith("[CK-CFG-037]")


def test_weak_tier_level_is_not_an_error() -> None:
    privacy = PrivacySettings.model_validate(
        {"min_level": "L3", "provider_tier_levels": {"local": "L1"}}
    )
    assert privacy.floor_for_tier(TrustTier.LOCAL) is PrivacyLevel.L3


@pytest.mark.parametrize(
    "rule",
    [
        {"pattern": "a/**", "level": "L3", "never_send": True},
        {"pattern": "a/**"},
        {"pattern": "/abs/**", "level": "L3"},
        {"pattern": "../x", "level": "L3"},
        {"pattern": "a/../b", "level": "L3"},
        {"pattern": "C:/x", "level": "L3"},
        {"pattern": "a\\b", "level": "L3"},
        {"pattern": "", "level": "L3"},
        {"pattern": "x" * 257, "level": "L3"},
    ],
)
def test_invalid_path_rules(rule: dict[str, Any]) -> None:
    with pytest.raises(ValidationError) as info:
        PrivacySettings.model_validate({"paths": [rule]})
    assert message(info.value).startswith("[CK-CFG-039]")


def test_invalid_never_send_pattern() -> None:
    with pytest.raises(ValidationError) as info:
        PrivacySettings.model_validate({"never_send": ["/etc/**"]})
    assert message(info.value).startswith("[CK-CFG-039]")


def test_too_many_rules() -> None:
    rules = [{"pattern": f"p{i}/**", "level": "L3"} for i in range(501)]
    with pytest.raises(ValidationError):
        PrivacySettings.model_validate({"paths": rules})


def test_vault_passphrase_required() -> None:
    with pytest.raises(ValidationError) as info:
        PrivacySettings.model_validate({"vault": {"key_source": "passphrase"}})
    assert message(info.value).startswith("[CK-CFG-033]")
    ok = PrivacySettings.model_validate(
        {"vault": {"key_source": "passphrase", "passphrase": "env:CODEKAVACH_VAULT_PASSPHRASE"}}
    )
    assert ok.vault.passphrase == "env:CODEKAVACH_VAULT_PASSPHRASE"


@pytest.mark.parametrize("name", ["a", "1abc", "has-dash", "x" * 65])
def test_public_allowlist_extra_rejects(name: str) -> None:
    with pytest.raises(ValidationError):
        PrivacySettings.model_validate({"public_allowlist_extra": [name]})


def test_public_allowlist_extra_accepts() -> None:
    names = ["getAccount", "_private", "$el"]
    assert (
        PrivacySettings.model_validate({"public_allowlist_extra": names}).public_allowlist_extra
        == names
    )


def test_markers() -> None:
    defs = Settings.model_json_schema()["$defs"]
    privacy = defs["PrivacySettings"]["properties"]
    assert privacy["domain_terms"]["x-ck-sensitive"] is True
    assert privacy["domain_terms"]["x-ck-merge"] == "union"
    assert privacy["never_send"]["x-ck-merge"] == "union"
    assert privacy["public_allowlist_extra"]["x-ck-restricted"] is True
    vault = defs["VaultSettings"]["properties"]
    assert vault["key_source"]["x-ck-restricted"] is True
    assert vault["passphrase"]["x-ck-restricted"] is True


def test_consent_is_not_a_setting() -> None:
    with pytest.raises(ValidationError) as info:
        Settings.model_validate({"privacy": {"egress_acknowledged": True}})
    assert info.value.errors()[0]["type"] == "extra_forbidden"
    with pytest.raises(ValidationError) as info:
        Settings.model_validate({"egress": {"acknowledged": True}})
    assert info.value.errors()[0]["type"] == "extra_forbidden"


def test_no_off_switch_fields() -> None:
    forbidden = re.compile(r"disable|skip|bypass|unsafe|allow_raw|consent|acknowledg")
    for model in (PrivacySettings, PathRule, VaultSettings):
        for name in model.model_fields:
            assert not forbidden.search(name), f"{model.__name__}.{name}"


# properties

_level = st.sampled_from(list(PrivacyLevel))


@given(
    _level,
    _level,
    st.dictionaries(st.sampled_from(list(TrustTier)), _level),
    st.lists(_level, max_size=5),
)
def test_validation_iff_levels_meet_floor(
    level: PrivacyLevel,
    min_level: PrivacyLevel,
    tiers: dict[TrustTier, PrivacyLevel],
    path_levels: list[PrivacyLevel],
) -> None:
    data = {
        "level": level.value,
        "min_level": min_level.value,
        "provider_tier_levels": {tier.value: value.value for tier, value in tiers.items()},
        "paths": [
            {"pattern": f"p{i}/**", "level": value.value} for i, value in enumerate(path_levels)
        ],
    }
    expected_ok = level.at_least(min_level) and all(p.at_least(min_level) for p in path_levels)
    try:
        privacy = PrivacySettings.model_validate(data)
    except ValidationError:
        assert not expected_ok
        return
    assert expected_ok
    for tier in TrustTier:
        assert privacy.floor_for_tier(tier).at_least(min_level)


EGRESS_DEFAULTS: dict[str, object] = {
    "max_payload_bytes": 262_144,
    "aggregation_budget_pct": 100.0,
    "lifetime_budget_pct": None,
    "aggregation_scope": "scan",
    "aggregation_unit": "symbol",
    "provider_budget_pct": {},
    "exposure_retention_days": None,
    "rate_per_minute": 60,
    "provider_host_allowlist": [],
    "encrypt_at_rest": True,
    "ticket_ttl_seconds": 60,
    "scanner_timeout_seconds": 5.0,
    "proxy_url": None,
    "proxy_trust": "none",
}


def test_the_egress_defaults_are_the_documented_ones() -> None:
    assert PrivacySettings().egress.model_dump() == EGRESS_DEFAULTS


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("max_payload_bytes", 0),
        ("max_payload_bytes", 16_777_217),
        ("aggregation_budget_pct", 0.0),
        ("aggregation_budget_pct", 100.1),
        ("rate_per_minute", 0),
        ("ticket_ttl_seconds", 0),
        ("ticket_ttl_seconds", 3_601),
        ("scanner_timeout_seconds", 0.0),
        ("scanner_timeout_seconds", 60.1),
    ],
)
def test_an_egress_limit_outside_its_bounds_is_refused(key: str, value: float) -> None:
    with pytest.raises(ValidationError):
        PrivacySettings.model_validate({"egress": {key: value}})


@pytest.mark.parametrize(
    "key", ["disable_scanners", "scanners", "skip_guard", "enabled", "consent", "allow_all"]
)
def test_the_egress_section_has_no_key_that_switches_a_check_off(key: str) -> None:
    with pytest.raises(ValidationError):
        PrivacySettings.model_validate({"egress": {key: True}})


@pytest.mark.parametrize(
    "host", ["api.example.test", "internal-llm", "10.0.0.8", "2001:db8::1", "*.example.test"]
)
def test_an_allow_list_entry_names_a_host(host: str) -> None:
    settings = PrivacySettings.model_validate({"egress": {"provider_host_allowlist": [host]}})
    assert settings.egress.provider_host_allowlist == [host]


@pytest.mark.parametrize(
    "host", ["*", "*.com", "https://api.example.test", "api.example.test/v1", "a b", "-bad"]
)
def test_an_allow_list_entry_cannot_be_a_formality(host: str) -> None:
    with pytest.raises(ValidationError):
        PrivacySettings.model_validate({"egress": {"provider_host_allowlist": [host]}})


@pytest.mark.parametrize(
    "value",
    [
        "ftp://proxy.example.com:3128",
        "http://" + "user" + ":" + "x" + "@proxy.example.com:3128",
        "http://proxy.example.com:3128/path",
        "http://proxy.example.com:3128?x=1",
        "proxy.example.com:3128",
        "http://",
    ],
)
def test_a_proxy_url_with_credentials_a_path_or_another_scheme_is_refused(value: str) -> None:
    with pytest.raises(ValueError, match="proxy_url"):
        EgressSettings(proxy_url=value)


def test_an_explicit_proxy_is_accepted_and_trust_is_a_closed_set() -> None:
    egress = EgressSettings(proxy_url="http://proxy.example.com:3128", proxy_trust="inspect")
    assert egress.proxy_url == "http://proxy.example.com:3128"
    with pytest.raises(ValueError, match="proxy_trust"):
        EgressSettings(proxy_trust="trusted")  # type: ignore[arg-type]
