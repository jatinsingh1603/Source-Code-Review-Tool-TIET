# ADR-0022: Reports render away from the request

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | server maintainers |
| Issue | #270 (E32) |
| Affects | `codekavach.server.jobs.reports`, `codekavach.server.reports`, routes `/scans/{id}/reports/{fmt}`, dashboard; invariants unchanged |

## Context and problem statement

A report was rendered inside the request that asked for it. The PDF of the sample project (63 findings, 141 pages) needs 76 s of processor time on a busy laptop, almost all of it in the layout of the pages by WeasyPrint; Word needs 5 s and each other format less than 1 s. The first request for the integrity manifest rendered all of them. A browser, a proxy or a script gives up long before that, sees nothing of the progress, and asks again, which rendered the same file a second time. How does a client get a report that takes long?

## Decision drivers

- No request is open for longer than a client or a proxy waits.
- A person sees what is happening.
- A script that only wants a small format keeps working with one request.
- Repeating a request adds no work, and a queue of PDFs does not take the server away from others.

## Considered options

1. Render every format when a scan ends. Rejected: minutes of processor time for files most scans never need, repeated after each triage.
2. A job resource with its own routes (`POST /report-jobs`, `GET /report-jobs/{id}`). Rejected: a second way to get the same file, and more state to keep.
3. The download itself answers `202 Accepted` with the progress when the file is not ready within a short wait, and the client repeats the request. Chosen.

## Decision outcome

`GET /scans/{id}/reports/{fmt}` and the signed-link route wait at most 20 seconds, or what `Prefer: wait=<seconds>` or `Prefer: respond-async` (RFC 7240) asks, and then answer `202` with `Retry-After` and the progress. The dashboard asks with a wait of two seconds and shows the format being rendered.

Two threads render: one for PDF, Word and the manifest, one for the other formats. A render is identified by the file it writes, so everybody who asks for it shares it. A file is written beside its place and moved there when it is complete, and it carries the time of the triage it shows, so a triage made meanwhile makes it stale. A failure is told once, by the type of the error only, because a traceback would keep the settings of the scan in memory.

### Consequences (positive, negative, neutral)

- Positive: the longest report request takes 20 seconds and tells how far the work is.
- Negative: a client must understand `202`. The PDF of one scan can wait for the PDF of another.
- Neutral: the state of a render lives in the process. Another replica, or the server after a restart, starts the render again when it is asked.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/unit/server/test_report_runner.py` covers sharing, the two threads and failures; `tests/integration/server/test_server_api.py` covers the `202` answer, a triage during a render and a scan deleted during one; `ui/tests/report-progress.test.ts` covers the dashboard.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

Unchanged. The settings a render needs, which may refer to the passphrase the request carried, are held until the render ends and are not logged or stored.
