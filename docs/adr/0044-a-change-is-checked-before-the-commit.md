# ADR-0044: A change is checked before the commit

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | integrations and CLI maintainers |
| Issue | #290 |
| Affects | `codekavach.cli.hook`, `hook_check` and `hook_events` (new), `codekavach.cli.assistant`, `codekavach.integrations.mcp`; the pre-commit hooks and the VS Code extension; I1 and I4 extended to this path |

## Context and problem statement

A coding assistant changes files faster than a person reads them. A flaw it writes is cheapest to fix in the same minute, and a scan of the whole project answers another question: it lists what was wrong before as well. The assistants offer hooks after an edit, git offers one before a commit, and editors know when a file is saved. What do we run there, what may it cost, and what may it tell the assistant?

## Decision drivers

- Only what the change did is worth an interruption.
- A check that runs on every edit must not send anything, whatever is configured for scans.
- Silence after a failure would be read as "clean".
- What an assistant reads leaves the machine through its model.

## Considered options

1. Read the edited file alone. Rejected: it reports old flaws of that file and misses a guard removed for another one.
2. Keep a service running that holds the parsed project. Faster, but a second process with the client's code in memory and a socket to protect. Rejected for now.
3. The scan of a change (ADR-0030) against `HEAD`, without a model, in a child process with a time limit. Chosen.

## Decision outcome

**One check.** `codekavach hook check` compares the working tree with `HEAD` and reports what is `introduced`, `exposed` or, without a commit, `unknown`. With file names it lists what lies in them or was exposed by the change, and counts the rest. `hook recheck ID` says whether one finding is still reported.

**No model.** The child process switches the review off above every configuration layer, and stops if a provider is still selected. No vault is opened, nothing is prepared.

**Its own state.** The check keeps its cache in `<state_dir>/hook`. The last scan of the project, with its reviews, stays the last scan. The records of a check are removed when it ends; ids, fingerprints and places of the findings it named are kept, 2,000 at most, for `recheck`.

**Not checked is a result.** The time limit covers the wait for another check. When it is reached, or the check fails, the answer is "not checked" and the exit code 4; the same code says that a stage or a configured engine did not finish. `recheck` says "not reported" only when the check would have found the finding: not for a finding a model made, nor for a file that is no longer read. `--advisory` changes the exit code, never the text.

**An assistant.** `--event claude-code|cursor|copilot` reads the event after an edit from standard input. The event is untrusted: a size limit, only the names of edited files are taken from it, and a name outside the project or behind a link is refused. The answer is one of ADR-0034, held to `assistant_tier` and the policy and recorded before it is given; while `integrations.mcp.enabled` is false nothing is told. Errors carry a code and no name. When nothing new was found, nothing is said and nothing is recorded.

**Other tools' settings.** `hook print --for TOOL` prints the configuration and names the file. It writes nothing.

**MCP.** `scan_changes` and `recheck_finding` relay the same answers. The server serves the versions with the `initialize` handshake (`2024-11-05` to `2025-11-25`) and `2026-07-28`, where each request names its version. The shape of the request decides, so one process serves both. Tool calls run one after the other beside the reader; a cancelled one ends its processes and gets no answer.

### Consequences (positive, negative, neutral)

- Positive: a flaw is named within seconds of the edit, and an old one does not interrupt.
- Negative: every check analyses the project once more; the parse and rule caches shorten that, the data-flow analysis runs in full. A large repository needs a longer `--timeout`, or gets "not checked".
- Negative: the files on disk are compared, not the staged ones.
- Neutral: an assistant can ignore the answer or remove the hook. The gate of the pull request does not depend on it.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/privacy/test_hook_no_network.py` runs the command with a hosted provider, its key and consent in place, and every use of the network refused and recorded. `tests/integration/cli/test_hook.py` holds the findings, the time limit, the untrusted events and a real commit; `tests/integration/integrations/test_mcp_changes.py` the MCP tools, cancellation and the processes that must be gone; `tests/unit/integrations/test_mcp_server.py` the protocol versions; `tests/unit/cli/test_hook_units.py` the printed configurations.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

I1 is extended: this path sends nothing even when scans do. I4 is extended: a check that did not finish is never a pass, and an answer that cannot be recorded is not given. I2, I3, I5 and I6 are unchanged.

## Links

- [ADR-0030](0030-a-change-is-judged-by-its-base.md): the comparison with a base
- [ADR-0034](0034-an-answer-to-a-coding-assistant-is-a-disclosure.md): what an assistant may be told
