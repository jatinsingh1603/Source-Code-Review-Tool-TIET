"""What each finding does: monitored, commented on or blocking (ADR-0047).

Owning epic: E03 (rules) and E32 (team decisions); used by the ``rate`` stage.

Of one source the first rule that matches a finding decides. Of the sources that decide, the
strictest mode wins. What no rule matches is decided by ``scan.fail_on``. The rules of a project
that is not trusted can only make the result stricter; in the scan of a change the project's rules
are those of the base, which count as its own (``config.of_base``). After that a team decision
lowers the mode by one step, unless the organisation allows none; of several the one that ends last
counts, and a finding is never lowered twice. Nothing here removes a finding or changes its
severity or status.

The rules are read as settings and nothing a model wrote decides which of them matches: they look
at the rule id, the weakness, the analyser, the file, the severity, the confidence and the change.
"""

import re
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import date
from functools import cache
from typing import Final, Literal

from codekavach.config.models.gate import GateRule, GateSettings
from codekavach.core.models.enums import Severity
from codekavach.core.models.finding import Finding
from codekavach.core.models.gate import (
    AppliedDecision,
    FindingGate,
    FindingMode,
    TeamDecision,
)
from codekavach.privacy.policy.globs import GlobMatcher

Threshold = Severity | Literal["none"]
SOURCE_ORDER: Final = ("policy", "cli", "env", "user", "project", "untrusted")


@cache
def _paths(patterns: tuple[str, ...]) -> GlobMatcher:
    return GlobMatcher(patterns)


@cache
def _rule_ids(patterns: tuple[str, ...]) -> re.Pattern[str]:
    """``*`` stands for any text in a rule id; every other character is literal."""
    each = ("[^\\n]*".join(re.escape(part) for part in re.split(r"\*+", p)) for p in patterns)
    return re.compile("|".join(f"(?:{text})" for text in each))


@dataclass(frozen=True, slots=True)
class Facts:
    """What the rules and the decisions look at."""

    rule_ids: tuple[str, ...]
    engines: tuple[str, ...]
    cwe: tuple[int, ...]
    path: str
    severity: Severity
    confidence: str
    change: str | None
    fingerprints: tuple[str, ...]
    declared: tuple[str, ...] = ()
    """Ids of the decisions about a function the finding's own path or route goes through."""

    @classmethod
    def of(cls, finding: Finding, *, directory: str = "", declared: Iterable[str] = ()) -> "Facts":
        """The facts of ``finding``, whose paths start at ``directory`` of the project."""
        engines = finding.provenance.engines
        path = finding.primary_location.path
        return cls(
            rule_ids=tuple(e.rule_id for e in engines),
            engines=tuple(e.engine for e in engines),
            cwe=finding.cwe,
            path=f"{directory}/{path}" if directory else path,
            severity=finding.severity,
            confidence=str(finding.confidence.value),
            change=None if finding.change is None else str(finding.change.value),
            fingerprints=(finding.fingerprint, *finding.earlier_fingerprints),
            declared=tuple(declared),
        )


def matches(rule: GateRule, facts: Facts) -> bool:
    """Whether every condition of ``rule`` holds."""
    return (
        (not rule.rule or any(map(_rule_ids(tuple(rule.rule)).fullmatch, facts.rule_ids)))
        and (not rule.cwe or not set(rule.cwe).isdisjoint(facts.cwe))
        and (not rule.engine or not set(rule.engine).isdisjoint(facts.engines))
        and (not rule.path or _paths(tuple(rule.path)).any(facts.path))
        and (not rule.severity or facts.severity in rule.severity)
        and (not rule.confidence or facts.confidence in {str(c.value) for c in rule.confidence})
        and (not rule.change or facts.change in {str(c.value) for c in rule.change})
    )


def _shown(rule: GateRule, position: int) -> str:
    name = rule.name or f"rule {position}"
    return f"{rule.owner}: {name}" if rule.owner else name


def _by_rules(
    rules: Sequence[GateRule], facts: Facts
) -> dict[tuple[str, str], tuple[GateRule, str]]:
    """For each source the first of its rules that matches, with its name or its number."""
    found: dict[tuple[str, str], tuple[GateRule, str]] = {}
    seen: dict[tuple[str, str], int] = {}
    for rule in rules:
        # A rule that nobody marked did not come through the loader: trust it least.
        key = (rule.source or "untrusted", rule.owner)
        seen[key] = seen.get(key, 0) + 1
        if key not in found and matches(rule, facts):
            found[key] = (rule, _shown(rule, seen[key]))
    return found


def by_severity(severity: Severity, fail_on: Threshold) -> FindingMode:
    """The mode of a finding that no rule matches."""
    blocks = fail_on != "none" and severity >= fail_on
    return FindingMode.BLOCK if blocks else FindingMode.COMMENT


def _before_decisions(rules: Sequence[GateRule], facts: Facts, fail_on: Threshold) -> FindingGate:
    found = _by_rules(rules, facts)
    trusted = sorted(
        ((rule, name) for (source, _), (rule, name) in found.items() if source != "untrusted"),
        key=lambda item: (-item[0].mode.rank, SOURCE_ORDER.index(item[0].source or "untrusted")),
    )
    if trusted:
        rule, name = trusted[0]
        base = FindingGate(mode=rule.mode, source=rule.source or "untrusted", rule=name[:300])
    else:
        base = FindingGate(mode=by_severity(facts.severity, fail_on), source="threshold")
    own = found.get(("untrusted", ""))
    if own is not None and own[0].mode.rank > base.mode.rank:
        return FindingGate(mode=own[0].mode, source="untrusted", rule=own[1][:300])
    return base


def covers(decision: TeamDecision, facts: Facts) -> bool:
    """Whether ``decision`` is about this finding: its scope and its flaw type both fit."""
    if decision.cwe not in facts.cwe:
        return False
    if decision.kind == "finding":
        return decision.fingerprint in facts.fingerprints
    if decision.kind == "rule":
        path = decision.path or ""
        return decision.rule in facts.rule_ids and _paths((path,)).any(facts.path)
    return decision.id in facts.declared


def _decision(
    decisions: Sequence[TeamDecision],
    facts: Facts,
    *,
    allowed: bool,
    changed: Collection[str],
    today: date,
) -> AppliedDecision | None:
    """The decision that counts for the finding, or the last one that does not."""
    fitting = sorted(
        (decision for decision in decisions if covers(decision, facts)),
        key=lambda decision: (decision.id not in changed, decision.expires, decision.id),
    )
    if not fitting:
        return None
    last = fitting[-1]
    if last.expired(today):
        return AppliedDecision.of(last, "expired")
    if last.id in changed:
        return AppliedDecision.of(last, "changed")
    return AppliedDecision.of(last, "lowered" if allowed else "refused")


def decide(
    facts: Facts,
    settings: GateSettings,
    fail_on: Threshold,
    decisions: Sequence[TeamDecision] = (),
    *,
    changed: Collection[str] = (),
    today: date,
) -> FindingGate | None:
    """What the finding does; ``None`` when neither a rule nor a decision is about it.

    ``changed`` holds the ids of the decisions whose function the change under review may have
    rewritten: what was approved is not what is there now, so they have no effect.

    ``None`` leaves the finding to ``scan.fail_on``, as before there were rules.
    """
    base = _before_decisions(settings.rules, facts, fail_on)
    decision = _decision(
        decisions, facts, allowed=settings.allow_decisions, changed=changed, today=today
    )
    if decision is None:
        return None if base.source == "threshold" else base
    if decision.effect != "lowered":
        return base.evolve(decision=decision)
    return base.evolve(mode=base.mode.one_step_lower, before=base.mode, decision=decision)


def with_gates(
    findings: Iterable[Finding],
    settings: GateSettings,
    fail_on: Threshold,
    decisions: Sequence[TeamDecision] = (),
    *,
    today: date,
    directory: str = "",
    declared: Mapping[str, Iterable[str]] | None = None,
    changed: Collection[str] = (),
) -> list[Finding]:
    """``findings``, each with what it does; ``declared`` names decisions by candidate id."""
    known = declared or {}
    result: list[Finding] = []
    for finding in findings:
        ids = [i for c in finding.provenance.candidate_ids for i in known.get(str(c), ())]
        facts = Facts.of(finding, directory=directory, declared=ids)
        gate = decide(facts, settings, fail_on, decisions, changed=changed, today=today)
        result.append(finding if gate is None else finding.model_copy(update={"gate": gate}))
    return result


__all__ = [
    "Facts",
    "Threshold",
    "by_severity",
    "covers",
    "decide",
    "matches",
    "with_gates",
]
