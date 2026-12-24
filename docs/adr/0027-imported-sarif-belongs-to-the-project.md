# ADR-0027: An imported SARIF log belongs to the project

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | server maintainers |
| Issue | #272 (E33) |
| Affects | `codekavach.server.sarif_imports`, routes `/projects/{id}/sarif`, `codekavach.analysis.engines.adapters.external_sarif`, `codekavach.analysis.engines.stage`, dashboard; invariants unchanged |

## Context and problem statement

A client often runs scanners of their own. The `external-sarif` engine reads their logs on the command line, from paths in the settings. The dashboard had a button for it that could not be used. Where does an uploaded log go: into the findings of a scan that has already ended, or into the next scan?

## Decision drivers

- A finding means the same wherever it comes from: it is correlated, rated, reviewed under the privacy level, and in every report.
- A scan is a record. Its findings, its report hashes and its attestation do not change after it ended.
- A log is hostile input, and may be of another revision of the code.

## Considered options

1. Add the results to the scan on the page. Rejected: the results would have no risk rating, no review and no place in the hashes of the scan, or the scan would have to run again under the same name.
2. Take a log with one scan (`POST /projects/{id}/scans` with a file). Rejected: the next scan would call its findings fixed.
3. Keep the log with the project, one per tool, and let each scan read it. Chosen.

## Decision outcome

`POST /projects/{id}/sarif` checks a log and keeps it. A scan copies the kept logs beside its source and turns on `external-sarif` for them, so nothing of the feature is separate from the engine the command line uses. An imported finding carries `external-sarif.<tool>`; the tool is what the person who uploads it says, else the name in the log. The page says that the log takes effect with the next scan.

A log with a path that is not below the root of the source is refused at upload, because it would be refused by the engine later. A result about a file or line that the source does not have is left out of the scan and counted in the scan log, on the scan page and in the limitations of the report. CodeQL and Brakeman logs are refused here: their licences need a statement of the client, which only the operator's settings record.

An engine's note used to be published as an event. Events hold codes and no text, so one note failed the whole stage and lost the findings of every external engine. Notes are now kept with the scan as notices.

### Consequences (positive, negative, neutral)

- Positive: one path for every finding, on the command line and on the server.
- Negative: results appear with a scan, not at once, and a log that nobody replaces grows old. Its upload date is shown, and results that no longer fit the source are counted out.
- Neutral: a project keeps the logs of 16 tools at most, each up to 64 MiB or the server's upload limit.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/integration/server/test_server_sarif.py`, `tests/unit/analysis/engines/adapters/test_c_php_restricted.py`, `tests/unit/analysis/engines/test_runner_and_stage.py`, `ui/tests/sarif-dialog.test.tsx`; the tenant checks of the routes are in `tests/security/authz_matrix.yaml`.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

Unchanged. No connection is opened. An imported candidate is sliced, sanitised and checked like any other before a model sees it. The audit trail records the tool and the number of results, never content.
