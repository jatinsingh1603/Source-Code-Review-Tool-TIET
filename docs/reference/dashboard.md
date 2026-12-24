# Web dashboard

The dashboard is the browser front end of `codekavach serve`. It is a static single-page application built from `ui/` into `ui/dist`, which the server serves at `/` with a fallback to `index.html` for client-side routes. Everything it shows comes from the REST API under `/api/v1`; it has no data of its own. Developer notes are in [`ui/README.md`](../../ui/README.md).

## Running it

```bash
(cd ui && npm ci && npm run build)
uv run codekavach serve --host 127.0.0.1 --port 8080
```

Open `http://127.0.0.1:8080` and sign in as `admin` with the password printed at the first start (or the one in `CODEKAVACH_ADMIN_PASSWORD`). The dashboard then asks for a new password before it opens. A new server has no project; `codekavach serve --sample` (or `CODEKAVACH_SERVER_SAMPLE_PROJECT=1`) adds one called "KavachBank (sample)". To use the real model, set `CODEKAVACH_AGENTROUTER_API_KEY` (or configure a key file reference) before starting the server and choose the AgentRouter provider in the new scan wizard; the Mock and Replay providers work offline.

To work on the dashboard without a server, `npm run dev:mock` (or, on the development server, any page opened with `?mock`) runs it on built-in sample data and says so in a banner. The dashboard that `codekavach serve` delivers has no such mode: no link can put sample data on the address of a real server.

## Roles and navigation

Navigation is filtered by role for presentation; the server enforces every permission.

| Role | Sees |
|---|---|
| admin | Everything, including Users and editing settings and policy |
| auditor | Everything a developer sees, plus original code next to each payload in the Privacy Centre |
| developer | Projects, scans, findings and triage, the Privacy Centre ledger without original code, reports, GitHub sync |
| viewer | Overview, projects, scans, findings (read only) and reports |

A user who opens a page their role does not allow sees an "Access denied" page naming the role required.

## Organisations

Somebody who belongs to several organisations sees the one they act in beside the project in the top bar and changes it there. The choice belongs to the browser tab. Every request, upload, download and live scan stream then names it (`X-CodeKavach-Tenant`), the dashboard starts again on the Overview, and what it had read of the organisation that was left is dropped, a vault passphrase included. When a membership ends, the next request returns the person to their own organisation.

**Admin**, **Settings**, **Organisations** lists the organisations. **Members** shows who belongs to one, changes roles and removes people. Somebody who runs the server also adds existing accounts there; an administrator of one organisation creates accounts for it under **Users**.

## A walk-through of the pages

1. **Overview.** Open findings by severity, the trend over completed scans, recent scans, and the privacy posture of the latest scan of the selected project (project switcher in the top bar).
2. **New project.** The page offers the sources the server has: a folder on the server (server
   administrators only; everybody else starts on the upload and is told why), an https Git URL on one
   of the server's hosts, a GitHub repository when the server has a token (`GITHUB_TOKEN`; the token
   goes to github.com only), or an archive. The upload limit shown is the server's
   (`max_upload_bytes`), an archive over it is not sent, and an upload can be cancelled.
3. **New scan.** From a project, choose the privacy level. **What leaves at** the chosen level says in plain language what is sent, what is removed and what remains visible to the provider. Pick the provider and model, test the connection (the probe itself is recorded in the ledger), and decide whether payloads are sent or only prepared. **Mode** is Full, or Diff: the code is compared with the last full scan, or with a branch, tag or commit when the project has a git history. The findings then say what the change introduced, what it exposed in a file it did not touch and what existed before; only the first two are reviewed by the model. Every page that shows a diff scan says what it was compared with. It never becomes the project's latest scan on the Overview, in the trends or as a baseline, and it calls no finding fixed; decisions made on it carry into the next full scan ([ADR-0025](../adr/0025-a-diff-scan-never-stands-for-the-project.md)).
4. **Live scan.** The stage stepper, progress bar and log follow the server's event stream. Events carry stage names, counts and codes only, never source code. If the stream drops, the page says so and reconnects with `Last-Event-ID`. After three failures it reads the event log (`GET /scans/{id}/log`) every five seconds, tries the stream again between two readings, and says that too. When the polled scan is over, the page shows its result whether or not the stream ever delivered the end.
5. **Findings.** Filter by severity, status, CWE and free text; the filters live in the URL so a view can be shared. Select findings to change their status in bulk. A finding the model judged not exploitable stays in the list, down-ranked and annotated; no interface path deletes a finding. **Upload SARIF** keeps the log of one of your own scanners with the project: the next scan and every later one read it, and rate, compare and report its results with their own, until the log is removed or a newer one of the same tool replaces it ([ADR-0027](../adr/0027-imported-sarif-belongs-to-the-project.md)). Run the scanner with paths relative to the root of the source; the scan log says how many results were about files the source does not have.
6. **Finding detail.** Code evidence with the affected lines highlighted (secrets masked by the server), the source-to-sink data flow, the model verdict with its reasoning, CVSS v4.0 and v3.1 vectors and scores, OWASP, CWE, ASVS, CAPEC and compliance mappings, remediation and references, and triage with a comment and history.
7. **Privacy Centre.** The attestation for the scan, placeholder counts by type, the egress ledger with each entry's hashes and outcome, a re-verification of the hash chain, and for any entry the original code (which stays local) next to the exact payload the provider received, with secrets, personal data, identifiers and literals marked. The pseudonym mapping is never shown or exported.
8. **Reports.** Choose who the report is for: Technical has every finding in full, Executive the summary, the roadmap and the attestation, Compliance the scope, the method and the annex. Every audience gets every finding; the page lists the sections. The report title, the classification and the name under "Prepared by" are set in **Settings**. Download HTML, PDF, Word, Excel, SARIF, JSON, CSV or Markdown, and preview the HTML report inline. GitHub issue sync is available from Findings and Reports, with a dry run first.
9. **Providers.** Each provider with its key, address, trust tier, terms, cost and last health check, the provider a scan would use now and why others are passed over, and the last conformance run of each. A server operator adds, changes and deletes providers here, within the hosts that the server's configuration allows ([ADR-0031](../adr/0031-providers-added-on-the-dashboard.md)); see [Adding a provider](../guide/providers.md#adding-a-provider-on-the-dashboard).

## Triage vocabulary

| Status | Meaning |
|---|---|
| Open | Reported, not yet reviewed |
| Confirmed | A reviewer agrees it is a real issue |
| False positive | Not a real issue; a reason is required |
| Accepted risk | Real, but accepted until a set day; a reason and the end date are required |
| Fixed | Remediated |

A finding can also be settled by the code itself: an entry of `.codekavach/suppressions.yaml`, a marker beside the line, or the baseline. Its status is then **Suppressed**, and the **Suppressed and known findings** list of the scan shows every such entry with who approved it, why and until when. In a diff scan an entry that the change adds has no effect: the finding stays open, and the list says so ([ADR-0029](../adr/0029-a-change-cannot-silence-its-own-findings.md)). For a directory, a repository and an upload alike, the server reads these two files from `.codekavach/` and nothing else there.

An accepted risk carries the day it ends (`risk_expires_on`). The dashboard asks for it every time, from the **Status** menu, the **Suppress** button and a bulk change alike, and the API refuses an acceptance without one (`400 expiry_required`). After that day the retention sweep (`POST /retention/sweep`, or the operator's scheduled sweep) opens the finding again and writes a history entry that says the acceptance ended. The date must be in the future and needs a reason. A later scan that reports the same finding keeps the acceptance, its end date and its reason, unless the end date has passed. Accepting findings that are accepted already moves them to the new end date. The findings table shows how many days each acceptance has left, and the **Risk ending soon** tab lists those that end within 30 days.

Setting a finding to false positive asks for a category from a closed list and for a reason in words. **Propose a decision** on the finding asks a second person to agree that this finding, its rule in a part of the code, or everything that passes through one function matters less; the card **Gate and team decisions** shows the proposals, their answers and what the gate makes of the finding. **Trends** with a project chosen lists the counts per rule. See [Gate rules and team decisions](../configuration/gate.md).

Bulk triage sends a status with a reason, or an assignee, through `POST /findings/bulk`, at most 200 findings a request, and the server changes all of them or none.

A finding is assigned to an active member of the organisation whose role may triage. The assign dialog lists them (`GET /users/assignable`: user name and display name only); the API refuses anybody else with `400 unknown_assignee`.

A false positive or an accepted risk without a reason is refused by the API with `400 reason_required`, for one finding and in bulk, whichever client sends it. An earlier version let an acceptance through without an end date; that exception is gone, because an acceptance nobody has to look at again hides a real weakness for good. Acceptances stored without a date before then keep their status and show no countdown.

## Rendering rules

Finding titles, descriptions, remediation and model reasoning are influenced by the scanned code and written by a model, so the dashboard renders them as text only: no `dangerouslySetInnerHTML`, no Markdown rendering, no automatic links in model text and no remote images or fonts. Reports are previewed in a sandboxed iframe without scripts.

## Translations

Dashboard wording lives in `ui/src/i18n/en-GB.json` (British English) and is read with
`t("key", {params})` and `plural("key", count)` from `ui/src/i18n`. A sentence is one catalogue
entry with `{name}` placeholders; never build a sentence by joining pieces. Plural entries come
as `key.one` and `key.other` and are chosen with `Intl.PluralRules`; dates go through
`formatDate` (`Intl.DateTimeFormat`). `ui/tests/i18n.test.ts` fails when code uses a key the
catalogue lacks, or the catalogue keeps a key no code uses. Every page's fixed wording
(headings, labels, help text, empty states) is in the catalogue; sentences that are put together
from live values still sit in the code and move to placeholders as they are next edited.

## A seeded server for tests

`uv run python tools/e2e_server.py --port 8765` creates a throwaway data directory with an
admin, an auditor, a developer and a viewer (passwords `kavach-<role>`, admin
`seeded-admin-password`), a developer API token and a finished scan of the KavachBank sample, prints them
as JSON, and serves the API and dashboard until Ctrl+C. `--seed-only` prints and exits. Never
point it at a real server's data directory.

## End-to-end tests

`ui/tests/e2e` holds Playwright journeys run against the seeded test server serving the built
dashboard: `npm run build`, `npx playwright install chromium` once, then `npm run e2e`. The
configuration starts `tools/e2e_server.py --ui-dir dist` itself and reuses a server already
listening on the port outside CI.


## Size budget

`npm run size` (after `npm run build`) measures the gzip size of `ui/dist/assets` and fails past
the budgets in `ui/scripts/check-bundle-size.mjs`: 80 kB for the largest JavaScript file, 300 kB
for all JavaScript and 20 kB for all CSS. The CI `ui` job runs lint, unit tests, the build, this
budget and the end-to-end journeys.
