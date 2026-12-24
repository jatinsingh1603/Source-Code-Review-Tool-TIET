# Gate rules and team decisions

`scan.fail_on` is one severity: a finding at or above it fails the gate. This page is about what comes after that: rules that watch, show or block findings by rule, flaw type or place, decisions that two people of a team make about false positives, and conditions about what left the machine. The design is in [ADR-0047](../adr/0047-gate-rules-and-team-decisions.md).

Nothing on this page removes a finding from a report or changes its severity.

## Modes

| Mode | In the reports | At the pull request | Fails the gate |
|------|----------------|---------------------|----------------|
| `monitor` | yes | no | no |
| `comment` | yes | yes | no |
| `block` | yes | yes | yes |

A finding that no rule matches blocks at or above `scan.fail_on` and is `comment` below it.

## Rules

```toml
[[gate.rules]]
name = "New rule, watched until February"
rule = ["taint.python.ssrf*"]
mode = "monitor"

[[gate.rules]]
name = "SQL injection always blocks in payments"
cwe = [89]
path = ["src/payments/**"]
mode = "block"
```

A rule has a `mode` and at least one condition: `rule`, `cwe`, `engine`, `path`, `severity`, `confidence` or `change` (`introduced`, `exposed`, `existing`, `unknown`). Each condition is a list; one of its entries has to fit, and all conditions of the rule have to hold. In a rule id `*` stands for any text; `path` takes globs from the project root. `path = ["**"]` matches every finding.

On the command line, as often as needed:

```bash
codekavach scan . --gate-rule "monitor rule=taint.python.ssrf*" --gate-rule "block cwe=89 path=src/payments/**"
```

### Which rule counts

1. Of one source, the first rule that matches.
2. Of all sources (organisation policy, command line, environment, your own configuration, the project's file), the strictest mode.

| Policy | Command line | Project | `scan.fail_on` alone | Result |
|--------|--------------|---------|----------------------|--------|
| none | `monitor` | none | block | `monitor` |
| `block` | `monitor` | `monitor` | comment | `block` |
| none | `comment` | `block` | block | `block` |
| none | none | `monitor` (merged to the base) | block | `monitor` |
| none | none | `monitor` (project not trusted) | block | `block` |
| none | none | `block` (project not trusted) | comment | `block` |

A project's own `codekavach.toml` can always make findings stricter. It can make them milder in two cases: in the scan of a change, where the rules are those of the base commit, and in a project you trust ([project trust](README.md)). A pull request that adds a `monitor` rule therefore does not change its own gate; the rule counts from the next pull request on.

The summary of `scan`, the JSON result (`threshold.by_rule`, `commented`, `monitored`), the reports and the dashboard name the rule that decided.

## Conditions about what left the machine

| Setting | Fails the gate when |
|---------|---------------------|
| `gate.fail_on_blocked_payloads = true` | the egress guard blocked a payload of this scan |
| `gate.require_level = "L3"` | a payload of this scan was sent at a lower level (L1 < L2 < L3 < L4 < L0) to a provider that is not local |
| `gate.fail_on_ledger = true` | the egress ledger of this scan is missing, incomplete or altered |

The exit code is 3, also when no finding fails the gate. Each condition needs the whole ledger: if it cannot be read, or its chain is broken, the gate fails. The codes are in `failed_checks` of the JSON result: `payloads_blocked`, `level_below_required`, `ledger_unreadable`, `ledger_broken`, `ledger_incomplete`.

## Team decisions

A decision says that findings matter less than their severity, why, and until when. It makes the mode of the findings it covers one step milder: `block` becomes `comment`, `comment` becomes `monitor`. Two decisions about one finding still lower it once. The finding stays open and in every report, with the decision, its scope and the two people beside it.

| Covers | Use it when | Affects |
|--------|-------------|---------|
| This finding only | the finding is wrong or accepted | that finding; approval also closes it on the server until the decision ends |
| This rule in a part of the code | a rule is wrong for a kind of file | findings of that rule and flaw type in files that match the pattern |
| A function that cleans the input | the analysis does not know your sanitiser | findings of that flaw type whose data passes through the function |
| A function that checks access | the analysis does not know your guard | findings of that flaw type on routes that call the function |

A decision is about one flaw type (CWE). Declaring `clean` for SQL injection does not touch a command injection through the same function.

### On the dashboard

1. Open the finding and choose **Propose a decision**. Pick what it covers, a category (only test code, the framework protects it, the input is trusted, the rule is wrong here, the risk is accepted) and the last day, at most 180 days ahead. The explanation is for the approver.
2. Somebody else with the Auditor or Admin role opens the finding and approves or rejects it. Until then it has no effect. Nobody can answer their own proposal, and an API token cannot answer at all.
3. The next scan applies it. The author or an approver can withdraw it at any time; it stops by itself after its last day, and a scan then says that it has ended.

**Trends**, with a project chosen, shows a table with one line per rule: open, confirmed, false-positive, accepted and fixed findings of the latest full scan, proposals, active and ended decisions, and how many findings the decisions made milder.

Every step is in the [audit log](../reference/rest-api.md). What people write in explanations, answers and comments is never part of a prompt and is not exported.

### Requiring a second person

By default whoever may triage can still set a finding to false positive or accepted risk alone. An organisation policy on the server closes that way:

```toml
[findings]
approve_dismissals_from = "high"
```

Then findings of high or critical severity are dismissed by an approved decision only. While the policy cannot be read, no finding can be dismissed.

### On the command line

Export the approved decisions of a project (**Trends**, or the API) and name the file:

```bash
curl -H "Authorization: Bearer $TOKEN" "$SERVER/api/v1/projects/$PROJECT/decisions/export" -o decisions.json
codekavach scan . --decisions decisions.json
```

`gate.decisions_file` does the same from your own configuration; the file of a project that is not trusted cannot set it. A file that cannot be read stops the scan. The file names your files, functions and colleagues: treat it as confidential.

When a decision has no effect the report says why: it has ended, the policy allows none, or, in the scan of a change, the change touches the file of the function that the decision is about.

## For administrators

The `[gate]` table of the [organisation policy](organisation-policy.md) takes the same rules, which nobody below can loosen, and:

- `allow_decisions = false`: no decision lowers a mode;
- `fail_on_blocked_payloads`, `require_level`, `fail_on_ledger`: the conditions above, in every run.

## Limits

- A rule or a decision in a file you control is as strong as the access to that file. Use the policy for what must hold.
- A declared function is taken at its word. The approver has to read it; the tool does not check that it cleans anything.
- A declared function is recognised in the languages and flows that the taint and access-control analyses cover. A finding of another engine without a data flow is not affected by it.
