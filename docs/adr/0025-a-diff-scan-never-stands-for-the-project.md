# ADR-0025: A diff scan never stands for the project

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | server maintainers |
| Issue | #272 (E33), #270 (E32) |
| Affects | `codekavach.server.jobs.changes`, `codekavach.server.insights`, `codekavach.ingest.options`, `POST /projects/{id}/scans`, dashboard; invariants unchanged |

## Context and problem statement

The command line can scan only what changed (`--diff-since`). The dashboard offered the same as a button that could not be used. Two things differ on the server. The workspace of a scan holds no git history, because the `.git` of a source can carry a remote URL or commands, and every scan has a state directory of its own, so the ingest stage can resolve neither a git ref nor an earlier scan. And the server keeps figures of a project (latest scan, trend, baseline, inventory), which a scan of three files would replace with the figures of three files. What does a diff scan compare with, and what may its result be used for?

## Decision drivers

- A small scan must not read like a clean project.
- The person who asks for a diff scan expects a small one, also in what it sends to a model.
- No history of a source stays in the workspace.

## Considered options

1. Keep `.git` in the workspace and let the ingest stage resolve the base. Rejected: it gives up the rule that the history of a source is never kept, and does not help with an archive.
2. Scan everything and show only findings of changed files. Rejected: it costs and discloses as much as a full scan.
3. The server compares before the pipeline starts, and hands the ingest stage the list of changed paths with the name of the base. Chosen.

## Decision outcome

`mode: "diff"` compares with the latest completed full scan, by the stored hash of each file, or with `diff_ref`, by git. For a clone the ref is fetched on its own at depth one and removed with the rest of `.git` before the scan starts. The comparison is between two trees, not from their merge base: a file that only the base changed is scanned too, never the other way round. A base that cannot be read ends the scan with `diff_base_unresolved`. The command line scans everything in that case and says so in the terminal; here the result is read later, on a page that says "diff".

A diff scan is stored and opened like any other, but it is not a scan of the project:

- The Overview, `/stats`, `/trends`, `/findings` without a scan, the inventory and the default selection of every page use the latest full scan.
- It is never a baseline, and there is no delta report of it.
- It reports findings as new or unchanged, never as fixed, because the files it left out were not looked at. GitHub issue sync already closes nothing after a partial scan.
- A reviewer's decision made on it counts. The next full scan takes, for each finding, the decision changed last, whether on the full scan or on a diff scan since.

### Consequences (positive, negative, neutral)

- Positive: a pull request or a small upload is reviewed at the price of its changes, and no figure of the project moves because of it.
- Negative: a flaw that a change causes in a file that did not change is not seen. The form and every page of the result say so.
- Neutral: an operator who removes the workspace of the last full scan has to run a full scan before the next diff scan.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/integration/server/test_server_diff_scan.py`, `tests/unit/server/test_carry_triage.py`, `tests/unit/server/test_scan_revision.py`, `ui/tests/diff-scan.test.tsx`.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

Unchanged. The fetch of the base goes to the project's own repository under the rules of the clone (allow-listed host, https, no credentials in the URL, the GitHub token to github.com only), and a diff scan prepares payloads for fewer files with the same steps.
