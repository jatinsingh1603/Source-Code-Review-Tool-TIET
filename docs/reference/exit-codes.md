# Exit codes

Every `codekavach` invocation ends with exactly one of these exit codes. They are a public
contract: pipelines, the GitHub Action and the pre-commit hook act on them. The table below is the
text that `codekavach --help` prints as its epilog; a test keeps the two identical. The
generated [command-line reference](cli.md) repeats it with every command and option.

```text
Exit codes:
  0    OK             completed; nothing at or above the threshold
  1    FINDINGS       completed; problems at or above the threshold
  2    USAGE          cannot run as invoked (options, configuration, input, missing back end)
  3    PRIVACY_BLOCK  a privacy control refused the operation
  4    INTERNAL       unexpected failure inside CodeKavach
  130  CANCELLED      interrupted by the user
Precedence at the end of a command: 4 over 3 over 1 over 0; 2 only before work starts.
```

## Meaning

| Code | Name | When |
|---|---|---|
| 0 | `OK` | The command completed and found nothing at or above its threshold. |
| 1 | `FINDINGS` | `scan` found a finding at or above `--fail-on`; `doctor` has a failed required check (or a warning under `--strict`; the checks are listed in [cli-doctor.md](cli-doctor.md)); `providers test` found an unreachable provider or rejected credentials; `config validate --strict` has warnings. |
| 2 | `USAGE` | Unknown option or bad value, invalid or untrusted configuration, missing input, contradictory flags, or an installation without the code of the command (`backend_unavailable`). |
| 3 | `PRIVACY_BLOCK` | A privacy control refused the operation: no consent for remote egress, an egress guard refusal, a broken ledger chain or payload mismatch, a listed term found in a ledger payload, or a vault that cannot be unlocked. |
| 4 | `INTERNAL` | A defect or an unexpected environment failure inside CodeKavach. The message names the exception type only; run again with `--debug` for a traceback on stderr. |
| 130 | `CANCELLED` | Interrupted by the user (128 + SIGINT). Outside the 0 to 4 outcome contract so that CI can tell an interrupted run from a completed one. |

When several conditions hold at the end of a command, the most severe code wins: 4 over 3 over 1
over 0. Code 2 can only arise before any work starts.

## `codekavach scan`

The scan renders its result first and decides the exit code afterwards, in one place.

| Findings at or above the threshold | Guard blocked a payload | Stage failed, scan continued | Flags | Exit |
|---|---|---|---|---|
| no | no | no | | 0 |
| yes | no | no | | 1 |
| yes | yes | no | | 1, warning `egress_blocked` |
| yes | yes | no | `--strict-privacy` | 3 |
| no | no | yes | | 0, warning `stage_degraded` |
| no | no | yes | `--strict` | 4 |
| yes | yes | yes | `--strict --strict-privacy` | 4 |
| any | any | any | `--fail-on none`, no gate rule | not 1, unless `scan.fail_on_unread` fails |
| any | any | no | a condition of `[gate]` about the egress ledger is not met | 3 |

- `--strict` also gives 4 when the model review was asked for, did not work and so left out every code finding: the vault did not open, the provider could not be reached, a detector that `privacy.detect` requires is missing, or requests stopped after a canary leaked. Without `--strict` such a scan keeps the exit code of its findings, which the analysis found without a model, and says in the terminal, in `data.review` and in the report that nothing was reviewed. A limit that leaves findings out is a setting and never changes the exit code.
- An external engine that did not finish, or that `engines.enabled` names and this installation does not have, counts as a failed stage.
- The threshold is `--fail-on`, else `scan.fail_on` (`high` by default; the `offline` profile sets `none`). Accepted values are `critical`, `high`, `medium`, `low`, `info` and `none`.
- A [gate rule](../configuration/gate.md) that matches a finding decides instead of the threshold: `block` counts whatever the severity, also with `--fail-on none`; `comment` and `monitor` do not count. A team decision (`--decisions`) lowers the result by one step.
- `gate.fail_on_blocked_payloads`, `gate.require_level` and `gate.fail_on_ledger` make the scan exit 3 when what they ask for is not met or cannot be verified; `failed_checks` in the JSON names them.
- Only findings with status `open` or `confirmed` count. Findings that are `suppressed`, `accepted_risk`, `false_positive` or `fixed` do not fail the scan; the summary prints how many were not counted.
- `--gate new`, the default with `--diff-since`, leaves out the findings the base has too. Findings that the change `introduced` or `exposed` count, and so does every finding whose state is `unknown` because the base could not be analysed. `--gate all` counts every open finding.
- A suppression or baseline entry that the change itself adds or alters has no effect: its finding stays `open`, counts, and the summary says how many findings the change tries to suppress ([ADR-0029](../adr/0029-a-change-cannot-silence-its-own-findings.md)).
- The gate compares the final severity of each finding. An LLM verdict does not lower it: a deterministic finding that a model judged harmless stays `open` until a person or a suppression rule changes its status.
- The human summary ends with `threshold: high; 5 findings at or above it: failing (exit 1)` (or `passing`); the JSON `data` holds `"threshold": {"fail_on": "high", "exceeded": true, "counted": 5, "gate": "all", "unread": {"files": 0, "fail": null, "exceeded": false}}` and the counts `by_rule`, `commented`, `monitored` and `lowered_by_decision`.
- With `--diff-since`, `scan.fail_on_unread = true` also exits 1 when the change adds or alters a source file that could not be read or parsed, whatever `--fail-on` says. `threshold.unread` holds the number of such files, the setting (`null` when nobody set it) and whether the gate fails on them. The change cannot decide the setting: it comes from the base, the operator or the organisation policy ([ADR-0030](../adr/0030-a-change-is-judged-by-its-base.md)).
- `--strict-privacy` makes a blocked payload exit 3. The guard refuses the payload with or without the flag.

## `codekavach hook`

| Command | 0 | 1 | 4 |
|---|---|---|---|
| `hook check` | checked, nothing new at or above `--fail-on` | a new finding at or above it | not checked (`not_checked`: time limit, failure), or part of the check did not finish (`check_incomplete`) |
| `hook recheck ID` | no analyser reports it any more | still reported, or the changed statement has the same weakness | not checked, also for a finding that only a model made |

- A file name or a hook event that is refused gives 2, and 3 means that an answer to an assistant could not be recorded.
- `--advisory` turns every one of these into 0 and a warning; the JSON result then has `checked: false` when nothing was checked.
- `hook check --event` answers an assistant's hook, which reads the outcome from the JSON on standard output. The code is 0 whatever was found, also when it says `checked: false`, and 2 or 3 when the event was refused or the answer could not be recorded.

Diagnostics go to stderr as `error[<code>]: <message>`, optionally followed by `hint: ...`.
Unexpected errors print the exception type only, because exception messages and tracebacks can
quote client code, file paths or credentials.

## CI examples

GitHub Actions: keep the job green when findings are reported (code 1), fail on everything else.

```yaml
- name: CodeKavach scan
  id: scan
  run: codekavach scan . --fail-on high
  continue-on-error: true
- name: Fail on errors other than findings
  if: steps.scan.outcome == 'failure'
  run: |
    code="${{ steps.scan.outputs.exit_code }}"
    test "$code" = "1"
```

Shell:

```sh
codekavach scan . --fail-on high
case $? in
  0) echo "clean" ;;
  1) echo "findings at or above the threshold" ;;
  2) echo "usage or configuration problem"; exit 2 ;;
  3) echo "blocked by a privacy control"; exit 3 ;;
  130) echo "cancelled"; exit 130 ;;
  *) echo "internal error"; exit 4 ;;
esac
```
