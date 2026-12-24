"""The policy section ``findings`` switches the limits on suppressions on (ADR-0029)."""

from typing import Any

import pytest

from codekavach.config import Settings
from codekavach.config.orgpolicy.enforce import clamp_policy, locked_keys_of
from codekavach.config.orgpolicy.model import FindingRules, OrgPolicy
from tests.support.config import ConfigSandbox, to_toml

BASE = {"policy_version": 1, "organisation": "Example Bank Ltd"}
DEFAULTS = Settings().model_dump(mode="json")


def policy(mode: str = "reject", **rules: Any) -> OrgPolicy:
    return OrgPolicy.model_validate({**BASE, "enforcement": mode, "findings": rules})


def limited(policy: OrgPolicy, **aggregate: Any) -> tuple[dict[str, Any], set[str]]:
    data = {**DEFAULTS, "aggregate": {**DEFAULTS["aggregate"], **aggregate}}
    outcome = clamp_policy(data, policy)
    assert outcome.remaining == [] and outcome.clamps == []
    Settings.model_validate(outcome.data)
    return outcome.data["aggregate"], outcome.changed


@pytest.mark.parametrize("mode", ["reject", "clamp"])
@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("forbid_wildcard_suppression", True),
        ("forbid_inline_suppression", True),
        ("forbid_project_baseline", True),
        ("max_suppression_days", 90),
    ],
)
def test_every_rule_reaches_its_setting_in_both_modes(mode: str, name: str, value: Any) -> None:
    rules = policy(mode, **{name: value})
    section, changed = limited(rules)
    assert section[name] == value
    assert changed == {f"aggregate.{name}"} == locked_keys_of(rules)


def test_every_rule_has_a_setting_of_the_same_name() -> None:
    on_the_server = {"approve_dismissals_from"}  # a rule for people, not for a scan
    assert set(FindingRules.model_fields) - on_the_server <= set(DEFAULTS["aggregate"])


def test_a_policy_only_tightens() -> None:
    loose = policy(forbid_inline_suppression=False, max_suppression_days=365)
    section, changed = limited(loose, forbid_inline_suppression=True, max_suppression_days=30)
    assert section["forbid_inline_suppression"] is True
    assert section["max_suppression_days"] == 30
    assert changed == set()
    assert locked_keys_of(loose) == {"aggregate.max_suppression_days"}


def test_the_strictest_of_several_policies_wins() -> None:
    data = DEFAULTS
    for rules in (
        policy(max_suppression_days=180),
        policy(max_suppression_days=30, forbid_wildcard_suppression=True),
        policy(max_suppression_days=365, forbid_wildcard_suppression=False),
    ):
        data = clamp_policy(data, rules).data
    assert data["aggregate"]["max_suppression_days"] == 30
    assert data["aggregate"]["forbid_wildcard_suppression"] is True


@pytest.mark.parametrize("days", [0, -1, 3651])
def test_a_longest_time_that_makes_no_sense_is_refused(days: int) -> None:
    with pytest.raises(ValueError, match="max_suppression_days"):
        policy(max_suppression_days=days)


def test_no_layer_can_take_the_limit_off(config_sandbox: ConfigSandbox) -> None:
    config_sandbox.write_policy(to_toml({**BASE, "findings": {"max_suppression_days": 30}}))
    config_sandbox.env["CODEKAVACH_AGGREGATE__MAX_SUPPRESSION_DAYS"] = "3000"
    loaded = config_sandbox.load()
    assert loaded.settings.aggregate.max_suppression_days == 30
