# ADR-0029: A change cannot silence its own findings

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | engine and CLI maintainers |
| Issue | #240 (E21) |
| Affects | `codekavach.analysis.aggregate`, `codekavach.risk.stage`, `codekavach.config.orgpolicy`, `codekavach.config.trust`, every report format; invariants I2 and I4 supported |

## Context and problem statement

Suppressions and the baseline live in the repository. A pull request could add `rule: "*"`, a fingerprint or a `codekavach:ignore` comment together with the flaw it hides, and the gate passed. What was suppressed was deleted before the reports were written, so no reader saw that anything had been hidden, by whom or why. Who may silence a finding, and what does the reader learn about it?

## Decision drivers

- The author of a change does not decide alone that its findings do not count.
- A reader sees every finding, also the accepted ones, with the reason.
- An accepted exception does not come back on every pull request.

## Considered options

1. Ignore the files of the repository in a pull request. Rejected: every accepted finding would fail every pull request.
2. Leave it to code review of `.codekavach/`. Rejected: the finding is what the reviewer needs to see, and it was gone.
3. Keep every finding, record the decision about it, and let an entry work only when the base has it too. Chosen.

## Decision outcome

No finding is deleted. The artefact `aggregate.decisions` records for each candidate that an entry names what came of it, with the rule, the justification, who approved it, the expiry date, the file and the line:

| Decision | Meaning | Status of the finding | Gate |
|----------|---------|-----------------------|------|
| `suppressed` | An entry of the suppressions file or an inline marker is in effect | `suppressed` | does not count |
| `known` | The baseline holds it | `suppressed` | does not count |
| `proposed` | The change under review added or altered the entry | `open` | counts |
| `refused` | The entry breaks a rule of the organisation | `open` | counts |

- **The base decides.** With `--diff-since`, an entry of the suppressions file or the baseline is in effect only when it stands in the base with the same rule, path, justification, approver and expiry date, and still in the change. An inline marker is in effect only when the base had it on the same finding. The summary says "this change tries to suppress N findings". When the base cannot be read, every entry is `proposed`.
- **What is not reviewed.** Suppressed and known findings are not prepared for a model.
- **Rules of the organisation.** The policy section `findings` can refuse wildcards, inline markers, entries that last too long, and the baseline of the project. The settings of the same name are in `[aggregate]`. Several policies combine to the strictest. They apply in `reject` and `clamp` mode alike: an entry without effect is safer than a run that stops.
- **Untrusted project files.** `aggregate.**` is a restricted section, so the `codekavach.toml` of a pull request cannot point at another suppressions file.
- **The project file of the base.** Most settings are no restricted ones, and a pull request could exclude its own file from the scan or set `scan.fail_on` to `none`. With `--diff-since` a git ref, and in a diff scan of the server, the sections that decide which findings there are and which count (`scan`, `aggregate`, `secrets`, `ingest`, `parsing`, `taint`, `analysis`, `sca`, `risk`, `engines`, `plugins`) are read from the `codekavach.toml` of the base, also when the change adds or removes the file. All other sections, privacy first, are those of the change: stricter privacy applies at once. A base whose file cannot be used gives the defaults, so that a repair is no dead end. The scan says when this made a difference. Settings of the operator (environment, command line, user file, a `--config` file outside the repository) apply on top. An earlier scan as the base keeps no project file; there the settings of the change apply, and what they turned up anew is `unknown`.
- **Comments for the engines.** `# nosemgrep`, `#nosec`, `NOPMD` and their like make an external engine leave a result out before CodeKavach sees it. They have no effect: the engine is told to ignore them or gets a copy of the source in which they are broken. Two engines still obey one form each; where the code uses it, the scan says that results may be missing. They are listed in [the guide to engine adapters](../process/engine-adapters.md).
- **Operator's baseline.** `CODEKAVACH_BASELINE` stays a control of the operator, and the report names the file. If it lies inside the project, the base's version counts, because a pull request can edit it.
- **Unreadable entries.** A file that is no UTF-8 text or no valid YAML suppresses nothing, and the scan says so. The same holds for an entry without a justification or with a date that cannot be read.

### Consequences (positive, negative, neutral)

- Positive: reports, SARIF, the API and the job summary list suppressed and known findings with who, why and until when.
- Negative: a new exception takes effect with the pull request after the one that adds it, because the base has to hold it. This is intended: somebody other than the scan accepts it first.
- Neutral: the number of findings in a report includes the suppressed ones, under their status. `aggregate-<scan id>.json` in the state directory is replaced by the artefact.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/integration/change/test_gate_integrity.py`, `tests/unit/analysis/aggregate/test_correlation_suppression.py`, `tests/privacy/test_findings_are_never_dropped.py`, `tests/integration/change/test_change_review.py` (what is sent, and that no word of a justification is in it), `tests/unit/config/orgpolicy/test_findings_rules.py`.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

Strengthened. A justification is written by a person and may name people or systems. It is kept in raw artefacts that an LLM stage cannot read, and the text of an inline marker is cut from the slice at every level; level L1 used to keep it with the other comments. No finding is prepared for a model that was not prepared before.
