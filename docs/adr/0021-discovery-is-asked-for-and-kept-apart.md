# ADR-0021: Discovery is asked for, budgeted and kept apart from the findings

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | review pipeline maintainers |
| Issue | #247 (E23-02) |
| Affects | `codekavach.analysis.taint`, `codekavach.privacy.slicing.discovery`, `codekavach.privacy.stages`, `codekavach.llm.review`, `codekavach.privacy.restore`, reports, server and dashboard; invariants unchanged |

## Context and problem statement

The model was asked only about what an engine had already reported, so a flaw that no rule knows (a missing bound, a missing check, a wrong order of steps) could not be found. The `discover` task existed, but it ran only after a triage question about a hotspot candidate, and no engine of the product produces such candidates. How can the model look where no rule fired, without sending most of the repository, without raising the number of false findings, and without weakening the promise that a deterministic finding decides?

## Decision drivers

- Code that no finding asked for is disclosed only when the user chose that.
- The findings come first: discovery must not take their budget, change their payloads or change their verdicts.
- An answer without deterministic evidence must not look like a finding, and must not fail a build.
- Every request passes the same policy, redaction, pseudonymisation, guard, ledger and budgets.

## Considered options

1. Make each hotspot a candidate. Rejected: the hotspots would appear as findings, be counted, and trip gates.
2. Send whole files for an open question. Rejected: the largest disclosure for the least precise answers.
3. Plan a small number of reachable functions that no finding covers, ask the `discover` task about each, check each issue it names with one more question, and store the results apart. Chosen.

## Decision outcome

**Off by default.** Discovery runs when `llm.tasks` contains `discover`, or when the person who starts a scan in the dashboard chooses it. A configuration file inside the scanned project may not switch it on or raise `llm.discovery_limit` (ADR-0006).

**What is planned.** `analyse-taint` reports the functions that an entry point of a known framework reaches through the call graph. `privacy-prepare` keeps the ones that no code finding covers and that either are an entry point or make a security-relevant call, and ranks them by the kind of entry point, the family of the call (process, deserialisation, database, templates, files, authorisation, cryptography) and the distance from the entry point. At most `llm.discovery_limit` functions are chosen (20 unless changed), also at most the `discover` share of `llm.task_shares`, and never more than `llm.defence.max_candidates_per_scan` leaves room for. Files that are never-send, at L0 or at L4 are not planned.

**What is sent.** One slice per function, made by the same path as every other slice and accounted for in the exposure budgets after all findings. A function that would exceed a budget is dropped without a request. The disclosure figures of discovery are also listed on their own.

**The check.** With `llm.discovery_verify` (on unless changed) every issue the model names becomes one triage question over the same payload, so nothing further is disclosed. The answer sets the status of the issue: confirmed, not confirmed or not checked. An issue without a weakness class, or on a line that the payload does not have, is dropped.

**Where the results go.** They are stored in the artefact `discovery`, listed in a section of their own in the reports and on the scan's page, counted as `discovered_by_model`, and never stored as findings. No gate, posture score or baseline reads them.

### Consequences (positive, negative, neutral)

- Positive: a reviewer sees places that no rule covers, with the question already narrowed to a line and a weakness class.
- Negative: more code leaves the machine and more requests are paid for when it is on. The estimate before the review and the scan log name the functions.
- Neutral: reachability needs the native taint analysis (the languages in `codekavach.analysis.taint.stage.LANGUAGES`, and the frameworks it knows). Without it nothing is planned, and the report says how many functions were looked at.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/integration/test_discovery.py` scans a project with a flaw no rule reports, compares the payloads of a scan with and without discovery, and checks the limits, the budgets and the reports. `tests/unit/config/test_trust_tighten_only.py` holds the settings that a project file may only tighten.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

Unchanged. The review stage receives `SanitisedPayload` objects only (I2), the plan is a raw-code key that an LLM stage may not read, a slice that cannot be prepared is not sent (I4), and every request is in the ledger and passes the guard (I1, I6).

## Links

- [Architecture, section 7.3](../ARCHITECTURE.md)
- [ADR-0006: configuration layering and trust](0006-configuration-layering-secrets-and-trust.md)
