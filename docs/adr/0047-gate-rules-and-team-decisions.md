# ADR-0047: Gate rules and team decisions

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | risk, server and privacy maintainers |
| Issue | #240 |
| Affects | `codekavach.core.models.gate`, `codekavach.config.models.gate`, `codekavach.risk.gate`, `codekavach.risk.egress_gate`, `codekavach.analysis.decisions`, `codekavach.server.decisions` (new); the `scan` command, the hooks, the GitHub integration, the action, the reports and the dashboard |

## Context and problem statement

One severity number decides what fails a build. A team that meets the same false positive every week can suppress it, raise the number for everything, or switch the tool off. On the server one person can close any finding alone, and the decision reaches only the finding with the same fingerprint. How do we let a team turn a noisy rule down, and use what a reviewer knows about a function, without a way to make a finding disappear unseen?

## Decision drivers

- A finding is never lost: what no longer blocks is still in every report, with the reason.
- A change cannot decide about its own gate (ADR-0029, ADR-0030).
- Nothing a reviewer writes may reach a model, and no model may decide.
- The result has to be explainable from the report alone.

## Considered options

1. Learn from the decisions and lower the confidence of similar findings. Rejected: nobody could say why a finding was lowered, and an attacker could train it.
2. Let a rule or a decision set the status of a finding. Rejected: a closed finding leaves the lists that people read.
3. A mode beside the severity, set by ordered rules, and lowered by one step by a decision that two people made. Chosen.

## Decision outcome

**Three modes.** `monitor` lists the finding in the reports. `comment` also shows it at the pull request. `block` also fails the gate. Severity, status and confidence stay what they were. What no rule matches is decided by `scan.fail_on` as before.

**Who wins.** Rules come from the organisation policy, the command line, the environment, the user's file and the project's file. Of one source the first rule that matches decides; of the sources the strictest mode wins. So nobody can loosen what another asked for, and the order of the layers does not matter. A layer adds its rules to those below instead of replacing them.

**The project's own rules.** The file of a project that is not trusted can make a finding stricter and never milder. In the scan of a change the rules are those of the base commit. Those were reviewed when they were merged, so they count as the project's and may be milder than `scan.fail_on`. A rule that the change adds has no effect on the change. When the base cannot be read, the rules in the working tree count as untrusted.

**A decision** says why (a closed list), about which flaw type (one CWE), about what (one finding, one rule in the files of a pattern, or one function that cleans a value or checks access) and until when (at most 180 days after the approval). It lowers the mode by one step, once, however many decisions fit. The report names the decision, its scope and the two people.

**Two people.** Whoever may triage can propose. A proposal has no effect. Approval needs `finding:approve` (auditor, admin), another account than the author's, and somebody who is signed in: an API token can be in the hands of a script or an assistant. `findings.approve_dismissals_from` in the organisation policy closes the direct way for findings of that severity or higher. A policy that cannot be read refuses every dismissal.

**A named function** is an entry of the local taint or access-control analysis. The path or route must go through it. It does not make a path safe: the finding is still reported and only its mode changes. A function declared for SQL injection says nothing about command injection. In the scan of a change, a decision about a function in a file which that change touches has no effect: the approver saw another version of it.

**No comments in the export.** `GET /projects/{id}/decisions/export`, and the copy a server scan reads, hold the scope and the names, not what the two people wrote. The words stay in the database and cannot reach a prompt.

**The ledger as a condition.** `gate.fail_on_blocked_payloads`, `gate.require_level` and `gate.fail_on_ledger` fail the gate with exit code 3. Each needs a complete ledger with an unbroken chain: when it cannot be read, the condition is not met.

### Consequences (positive, negative, neutral)

- Positive: a new rule can be watched for a month before it blocks, and a reviewer's knowledge about one function applies to every path through it.
- Negative: a rule in the project's file that is milder than `scan.fail_on` works in pull requests, but in a scan without a base only when the project is trusted.
- Negative: the team's decisions reach the command line as a file that somebody has to export again after a change.
- Neutral: people who may write the operator's configuration or the decisions file can loosen the gate. The policy can switch decisions off (`gate.allow_decisions`) and lock settings.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/unit/risk/test_gate.py` holds the precedence table; `tests/integration/change/test_gate_rules.py` the change that adds its own rule or edits a declared function; `tests/unit/analysis/test_team_decisions.py` the flaw type of a declared function; `tests/unit/risk/test_egress_gate.py` the ledger conditions; `tests/integration/server/test_server_decisions.py` self-approval, roles, API tokens, the end, the export and the canary words; `tests/security/authz_matrix.yaml` the organisations. The import contract for I2 keeps `codekavach.core.models.gate` out of the providers.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

I2 is extended to the new model, which names people. I4 is strengthened: a build can fail because a payload was blocked, was sent at a lower level than wanted, or cannot be accounted for. I1, I3, I5 and I6 are unchanged.

## Links

[ADR-0028](0028-access-control-is-analysed-on-its-own.md), [ADR-0029](0029-a-change-cannot-silence-its-own-findings.md), [ADR-0030](0030-a-change-is-judged-by-its-base.md), [Gate rules and team decisions](../configuration/gate.md)
