"""The policy section ``gate`` adds rules and switches the limits of ``[gate]`` on (ADR-0047)."""

from typing import Any

import pytest

from codekavach.config import Settings
from codekavach.config.orgpolicy.enforce import clamp_policy, locked_keys_of
from codekavach.config.orgpolicy.model import OrgPolicy
from tests.support.config import ConfigSandbox, to_toml

BASE = {"policy_version": 1, "organisation": "Example Bank Ltd"}
RULE = {"mode": "block", "cwe": [89], "name": "SQL blocks"}


def policy(mode: str = "reject", **gate: Any) -> OrgPolicy:
    return OrgPolicy.model_validate({**BASE, "enforcement": mode, "gate": gate})


def gated(policy: OrgPolicy, **gate: Any) -> Settings:
    data = Settings.model_validate({"gate": gate}).model_dump(mode="json")
    outcome = clamp_policy(data, policy)
    assert outcome.remaining == [] and outcome.clamps == []
    return Settings.model_validate(outcome.data)


@pytest.mark.parametrize("mode", ["reject", "clamp"])
def test_the_rules_of_the_policy_join_the_others_with_their_owner(mode: str) -> None:
    mine = {"mode": "monitor", "cwe": [89], "source": "user"}
    rules = gated(policy(mode, rules=[RULE]), rules=[mine]).gate.rules
    assert [(r.source, r.owner, r.mode.value) for r in rules] == [
        ("user", "", "monitor"),
        ("policy", "Example Bank Ltd", "block"),
    ]


def test_a_rule_of_the_policy_is_added_once() -> None:
    rules = policy(rules=[RULE])
    once = gated(rules)
    twice = clamp_policy(once.model_dump(mode="json"), rules)
    assert twice.changed == set()
    assert Settings.model_validate(twice.data).gate == once.gate


@pytest.mark.parametrize(
    ("name", "strict", "loose"),
    [
        ("allow_decisions", False, True),
        ("fail_on_blocked_payloads", True, False),
        ("fail_on_ledger", True, False),
        ("require_level", "L4", "L1"),
    ],
)
def test_a_limit_of_the_policy_is_only_ever_switched_on(name: str, strict: Any, loose: Any) -> None:
    def value(settings: Settings) -> Any:
        return settings.gate.model_dump(mode="json")[name]

    assert value(gated(policy(**{name: strict}), **{name: loose})) == strict
    assert value(gated(policy(**{name: loose}), **{name: strict})) == strict
    assert f"gate.{name}" in locked_keys_of(policy(**{name: strict}))


def test_who_wrote_a_rule_is_not_up_to_its_file(config_sandbox: ConfigSandbox) -> None:
    forged = {**RULE, "mode": "monitor", "source": "policy", "owner": "Example Bank Ltd"}
    config_sandbox.write_user(to_toml({"gate": {"rules": [forged]}}))
    config_sandbox.write_project(to_toml({"gate": {"rules": [forged]}}))

    def sources(**options: Any) -> list[tuple[str | None, str]]:
        rules = config_sandbox.load(**options).settings.gate.rules
        return [(rule.source, rule.owner) for rule in rules]

    assert sources() == [("user", ""), ("untrusted", "")]
    assert sources(trust_project_config=True) == [("user", ""), ("project", "")]


@pytest.mark.parametrize("trusted", [True, False])
def test_a_project_rule_joins_the_operators_rule_and_does_not_replace_it(
    config_sandbox: ConfigSandbox, trusted: bool
) -> None:
    config_sandbox.write_user(to_toml({"gate": {"rules": [RULE]}}))
    milder = {"mode": "monitor", "cwe": [89], "name": "SQL is only noted"}
    config_sandbox.write_project(to_toml({"gate": {"rules": [milder]}}))
    rules = config_sandbox.load(trust_project_config=trusted).settings.gate.rules
    assert [(r.source, r.mode.value) for r in rules] == [
        ("user", "block"),
        ("project" if trusted else "untrusted", "monitor"),
    ]
