"""What a finding does by the rules of every source and the decisions of the team (ADR-0047)."""

from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from itertools import permutations
from typing import Any, get_args

import pytest
from pydantic import ValidationError

from codekavach.config.models.gate import MATCHERS, GateRule, GateSettings, RuleSource
from codekavach.core.models import Severity
from codekavach.core.models.gate import (
    MAX_DECISION_DAYS,
    DecisionFile,
    FindingGate,
    FindingMode,
    TeamDecision,
)
from codekavach.risk.gate import Facts, decide, matches, with_gates
from tests.support.factories import make_finding

TODAY = date(2026, 12, 24)
FINGERPRINT = f"ckfp1:{7:032x}"
FACTS = Facts(
    rule_ids=("taint.http_param.sql", "B608"),
    engines=("codekavach-taint", "bandit"),
    cwe=(89,),
    path="services/pay/db.py",
    severity=Severity.HIGH,
    confidence="medium",
    change="introduced",
    fingerprints=(FINGERPRINT,),
)
STRICTNESS = ("monitor", "comment", "block")


def rule(mode: str, source: RuleSource | None = "project", **conditions: Any) -> GateRule:
    given = conditions or {"cwe": [89]}
    return GateRule.model_validate({"mode": mode, "source": source, **given})


def decision(number: int = 1, **changes: Any) -> TeamDecision:
    return TeamDecision.model_validate(
        {
            "id": f"dec_{number:08d}",
            "kind": "rule",
            "reason": "framework_protects",
            "cwe": 89,
            "rule": "taint.http_param.sql",
            "path": "services/**",
            "author": "asha",
            "approver": "ravi",
            "approved_at": datetime(2026, 12, 1, tzinfo=UTC),
            "expires": date(2027, 2, 1),
            **changes,
        }
    )


def said(
    *rules: GateRule,
    decisions: tuple[TeamDecision, ...] = (),
    fail_on: Any = Severity.HIGH,
    facts: Facts = FACTS,
    allowed: bool = True,
) -> FindingGate | None:
    settings = GateSettings(rules=list(rules), allow_decisions=allowed)
    return decide(facts, settings, fail_on, decisions, today=TODAY)


def mode_of(gate: FindingGate | None) -> str:
    assert gate is not None
    return gate.mode.value


# Precedence


@pytest.mark.parametrize("policy", STRICTNESS)
@pytest.mark.parametrize("project", STRICTNESS)
@pytest.mark.parametrize("line", STRICTNESS)
def test_the_strictest_of_policy_project_and_command_line_wins(
    policy: str, project: str, line: str
) -> None:
    rules = [rule(policy, "policy"), rule(project, "project"), rule(line, "cli")]
    strictest = max((policy, project, line), key=STRICTNESS.index)
    for order in permutations(rules):
        gate = said(*order)
        assert mode_of(gate) == strictest
        assert gate is not None
        # The one named is one that asks for this mode; the policy is named before the others.
        assert strictest == {"policy": policy, "project": project, "cli": line}[gate.source]
        if policy == strictest:
            assert gate.source == "policy"


def test_of_one_source_the_first_rule_that_matches_decides() -> None:
    assert mode_of(said(rule("monitor"), rule("block"))) == "monitor"
    assert mode_of(said(rule("monitor", cwe=[78]), rule("block"))) == "block"


def test_two_policies_are_two_sources() -> None:
    milder = rule("monitor", "policy").model_copy(update={"owner": "Group"})
    stricter = rule("block", "policy").model_copy(update={"owner": "Bank"})
    gate = said(milder, stricter)
    assert gate is not None
    assert (gate.mode, gate.rule) == (FindingMode.BLOCK, "Bank: rule 1")


@pytest.mark.parametrize("source", ["untrusted", None])
@pytest.mark.parametrize("fail_on", [Severity.HIGH, "none"])
@pytest.mark.parametrize("asked", STRICTNESS)
def test_a_project_that_is_not_trusted_can_only_make_it_stricter(
    source: RuleSource | None, fail_on: Any, asked: str
) -> None:
    without = "comment" if fail_on == "none" else "block"
    gate = said(rule(asked, source), fail_on=fail_on)
    stricter = STRICTNESS.index(asked) > STRICTNESS.index(without)
    assert (gate is None) is not stricter
    if stricter:
        assert mode_of(gate) == asked
    # Nor does it take back what a trusted source says.
    assert mode_of(said(rule("block", "user"), rule("monitor", source), fail_on=fail_on)) == "block"


def test_without_a_rule_and_a_decision_the_severity_decides_as_before() -> None:
    assert said() is None
    assert said(rule("monitor", cwe=[78])) is None


def test_every_source_has_a_place_in_the_order_and_a_word() -> None:
    for source in get_args(RuleSource):
        gate = said(rule("block", source), fail_on="none")
        assert gate is not None
        assert gate.source == source
        assert "by a rule of the" in gate.sentence


# The conditions


@pytest.mark.parametrize(
    ("conditions", "expected"),
    [
        ({"rule": ["taint.*.sql"]}, True),
        ({"rule": ["taint.*.shell"]}, False),
        ({"rule": ["B6.8"]}, False),  # a dot is a dot
        ({"cwe": [78, 89]}, True),
        ({"cwe": [78]}, False),
        ({"engine": ["bandit"]}, True),
        ({"engine": ["semgrep"]}, False),
        ({"path": ["services/**"]}, True),
        ({"path": ["tests/**"]}, False),
        ({"severity": ["high", "critical"]}, True),
        ({"severity": ["low"]}, False),
        ({"confidence": ["medium"]}, True),
        ({"confidence": ["low"]}, False),
        ({"change": ["introduced"]}, True),
        ({"change": ["existing"]}, False),
        ({"cwe": [89], "path": ["tests/**"]}, False),  # every condition has to hold
    ],
)
def test_a_condition_matches_what_it_says(conditions: dict[str, Any], expected: bool) -> None:
    assert matches(rule("monitor", **conditions), FACTS) is expected


def test_a_change_condition_matches_nothing_without_a_base() -> None:
    facts = Facts.of(make_finding(cwe=(89,)))
    assert facts.change is None
    assert not matches(rule("monitor", change=["introduced", "unknown"]), facts)


def test_a_rule_without_a_condition_is_refused() -> None:
    with pytest.raises(ValidationError, match="at least one of"):
        GateRule.model_validate({"mode": "monitor", "name": "all"})
    assert set(MATCHERS) < set(GateRule.model_fields)


# Decisions of the team


@pytest.mark.parametrize(("before", "after"), [("block", "comment"), ("comment", "monitor")])
def test_a_decision_lowers_one_step_and_says_why(before: str, after: str) -> None:
    gate = said(rule(before, "cli"), decisions=(decision(),))
    assert gate is not None
    assert (mode_of(gate), gate.before) == (after, FindingMode(before))
    for part in ("asha", "ravi", "2027-02-01", "the framework protects it", "dec_00000001"):
        assert part in gate.sentence


def test_two_decisions_lower_once() -> None:
    both = (decision(1), decision(2, expires=date(2027, 3, 1)))
    gate = said(decisions=both)
    assert gate is not None and gate.decision is not None
    assert (mode_of(gate), gate.decision.id) == ("comment", "dec_00000002")


def test_a_decision_lowers_below_what_the_policy_asks_only_when_it_allows_decisions() -> None:
    strict = rule("block", "policy")
    assert mode_of(said(strict, decisions=(decision(),))) == "comment"
    refused = said(strict, decisions=(decision(),), allowed=False)
    assert refused is not None and refused.decision is not None
    assert (mode_of(refused), refused.before) == ("block", None)
    assert refused.decision.effect == "refused"


def test_an_expired_decision_has_no_effect_and_is_named() -> None:
    last_day = decision(expires=TODAY)
    assert mode_of(said(decisions=(last_day,))) == "comment"
    gate = said(decisions=(decision(expires=TODAY - timedelta(days=1)),))
    assert gate is not None and gate.decision is not None
    assert (mode_of(gate), gate.before, gate.decision.effect) == ("block", None, "expired")
    assert "ended on 2026-12-23 and has no effect" in gate.sentence


def test_a_function_the_change_may_have_rewritten_is_no_longer_the_one_approved() -> None:
    clean: dict[str, Any] = {"kind": "sanitiser", "function": "clean", "function_file": "a.py"}
    one = decision(**clean, rule=None, path=None)
    facts = replace(FACTS, declared=(one.id,))
    assert mode_of(said(decisions=(one,), facts=facts)) == "comment"
    gate = decide(facts, GateSettings(), Severity.HIGH, (one,), changed={one.id}, today=TODAY)
    assert gate is not None and gate.decision is not None
    assert (mode_of(gate), gate.decision.effect) == ("block", "changed")
    assert "this change touches the file of the function" in gate.sentence
    # One that still holds counts instead.
    both = (one, decision(2, expires=date(2026, 12, 30)))
    gate = decide(facts, GateSettings(), Severity.HIGH, both, changed={one.id}, today=TODAY)
    assert mode_of(gate) == "comment"


@pytest.mark.parametrize(
    "changes",
    [
        {"cwe": 78},
        {"rule": "taint.http_param.shell"},
        {"path": "tests/**"},
        {"kind": "finding", "fingerprint": f"ckfp1:{8:032x}", "rule": None, "path": None},
        # A function counts only when the analysis saw it before this finding.
        {
            "kind": "sanitiser",
            "function": "clean",
            "function_file": "services/pay/db.py",
            "rule": None,
            "path": None,
        },
    ],
)
def test_a_decision_outside_its_scope_does_nothing(changes: dict[str, Any]) -> None:
    assert said(decisions=(decision(**changes),)) is None


def test_a_decision_about_one_finding_follows_its_earlier_fingerprints() -> None:
    one = decision(kind="finding", fingerprint=FINGERPRINT, rule=None, path=None)
    assert mode_of(said(decisions=(one,))) == "comment"
    finding = make_finding(cwe=(89,), severity=Severity.HIGH, earlier_fingerprints=(FINGERPRINT,))
    (gated,) = with_gates([finding], GateSettings(), Severity.HIGH, (one,), today=TODAY)
    assert mode_of(gated.gate) == "comment"


def test_no_rule_and_no_decision_removes_or_alters_a_finding() -> None:
    findings = [make_finding(cwe=(89,)), make_finding(cwe=(78,))]
    settings = GateSettings(rules=[rule("monitor", "policy", path=["**"])])
    result = with_gates(findings, settings, Severity.HIGH, (decision(path="**"),), today=TODAY)
    assert [f.model_copy(update={"gate": None}) for f in result] == findings
    assert [mode_of(f.gate) for f in result] == ["monitor", "monitor"]


@pytest.mark.parametrize(
    "changes",
    [
        {"approver": "Asha"},
        {"expires": date(2026, 12, 1) + timedelta(days=MAX_DECISION_DAYS + 1)},
        {"expires": date(2026, 11, 30)},
        {"path": "../other/**"},
        {"path": "/etc/**"},
        {"path": None},
        {"function": "clean"},
        {"cwe": 0},
        {"reason": "it is fine"},
        {"expires": None},
    ],
)
def test_a_decision_that_breaks_a_rule_is_not_read(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        decision(**changes)


def test_a_file_that_names_a_decision_twice_is_not_read() -> None:
    with pytest.raises(ValidationError, match="appears twice"):
        DecisionFile(decisions=(decision(), decision()))
