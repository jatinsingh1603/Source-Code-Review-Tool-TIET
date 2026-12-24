# REST API server (`codekavach serve`)

The server runs the same pipeline as `codekavach scan`, keeps projects, scans, findings and their
triage in a SQLite database, and serves the web dashboard. Owning epic: E32 (issues #268, #269,
#270).

## Running it

```bash
uv sync --extra server --extra reports
uv run codekavach serve --host 127.0.0.1 --port 8080
```

| Option | Default | Meaning |
|--------|---------|---------|
| `--host` | `127.0.0.1` | Address to listen on. Use `0.0.0.0` only inside a container. |
| `--port` | `8080` | Port. |
| `--data-dir` | `$CODEKAVACH_SERVER_DATA_DIR` or the platform data directory plus `server` | Database, scan workspaces, uploads, the vault passphrase file. |
| `--ui-dir` | the dashboard in the release wheel, or `ui/dist` of a checkout when built | The dashboard served at `/` (single-page fallback). Without it `/` explains how to build it. |
| `--workers` | `2` | Scans that may run at the same time; the rest wait as `queued`. |
| `--sample`, `--no-sample` | `CODEKAVACH_SERVER_SAMPLE_PROJECT` | Add the bundled sample project. It is added once: deleted, it does not come back. |
| `--print-openapi` | | Print the OpenAPI document and exit. |

On first start the server creates the user `admin`, with the password from
`CODEKAVACH_ADMIN_PASSWORD` or a generated one that it prints once
([First sign-in](../guide/deploy.md#first-sign-in)). It starts without a project; with `--sample` it
adds **KavachBank (sample)** (source type `sample`) once. Interactive API documentation is at `/api/docs`, for people signed in to the dashboard.

Environment:

| Variable | Effect |
|----------|--------|
| `CODEKAVACH_ADMIN_PASSWORD` | First password of the `admin` account, 10 to 256 characters, without the spaces around it; unset, the server generates one. |
| `CODEKAVACH_ADMIN_PASSWORD_FILE` | File that holds that password instead; read at the first start only. |
| `CODEKAVACH_FORCE_PASSWORD_CHANGE=0` | Let accounts keep a password that somebody else set for them. |
| `CODEKAVACH_DEV=1` | Allow the Vite dev server (`http://localhost:5173`) through CORS. CORS is off otherwise. |
| `CODEKAVACH_ORG_NAME` | Organisation name in reports and the dashboard until one is saved in the settings (`org_name`). Empty by default: reports then have no "Prepared by" line. |
| `CODEKAVACH_SERVER_SAMPLE_PROJECT=1` | Same as `--sample`. |
| `CODEKAVACH_SERVER_DATA_DIR` | Default of `--data-dir`. |
| `CODEKAVACH_SERVER_PROVIDER_KEY_REFS` | Comma-separated references that `provider_key_refs` may name besides each provider's documented variable: `env:NAME`, `keyring:NAME`, `file:/path/key`, or `file:/run/secrets/` (with the final slash) for every file in that directory. |
| `CODEKAVACH_SERVER_VAULT_KEY_REFS` | Comma-separated references that a tenant's `vault_key_ref` may name; none by default. A reference listed here is never accepted as a provider key. |
| `CODEKAVACH_<SECTION>__<KEY>` | Passed to every scan's configuration, as for the CLI (providers, vault key source). |
| `CODEKAVACH_PROVIDER_<ID>_API_KEY` (or `..._API_KEY_FILE`) | The server's key for a provider added on the dashboard, and for that provider only. |
| `CODEKAVACH_AGENTROUTER_API_KEY` and other provider key variables | Read by the provider adapters when a scan uses them, unless its organisation saved a key of its own (`PUT /providers/{id}/key`); the server stores only references to them. |

To scan with the AgentRouter gateway (OpenAI Responses API, model `deepseek-v4.1-flash`), either export
`CODEKAVACH_AGENTROUTER_API_KEY` before starting the server or store a reference in the settings:

```bash
curl -s -X PUT localhost:8080/api/v1/settings -H "Authorization: Bearer $TOKEN" \
  -H 'content-type: application/json' \
  -d '{"provider_key_refs": {"agentrouter": "file:/run/secrets/agentrouter.key"}}'
```

A provider key may name only the variable documented for that provider (or the file its
`<VARIABLE>_FILE` names) and what the operator lists in `CODEKAVACH_SERVER_PROVIDER_KEY_REFS`; the
example needs `CODEKAVACH_SERVER_PROVIDER_KEY_REFS=file:/run/secrets/`. Any other reference answers
`400 key_ref_not_allowed`. The server's own secrets and its data directory are always refused.

then start a scan with `{"provider": "agentrouter", "send": true}`.

## Authentication and roles

`POST /api/v1/auth/login {username, password}` returns `{token, user}`. Send the token as
`Authorization: Bearer <token>`. A token in the address (`?access_token=`) is not accepted, because
addresses end up in browser histories and proxy logs: a browser uses the session cookie that the
login also sets, and a report can be handed on with a link that works once
(`POST /scans/{id}/reports/{fmt}/link`). Tokens expire after 12 hours and are revoked by `POST /auth/logout`, by a
role or password change and by deactivating the user. `username` may
also be the e-mail address of the account, in any case, when no other account carries it. Passwords
are hashed with scrypt; login answers an unknown user and a wrong password the same way. Wrong
guesses are limited, right ones cost nothing: after ten an address waits a minute for that account,
then two, four and so on up to a quarter of an hour; an address may make 30 a minute over all
accounts; and an account takes 50 a minute from all addresses it never signed in from. An IPv6
network (/64) counts as one address. Over a limit
the answer is `429 rate_limited` with `Retry-After`. `POST /me/password` counts its
`current_password` the same way.

A request body may have 1 MiB; only `POST /projects/{id}/upload` and `POST /projects/{id}/sarif`
take more, and only from a signed-in caller. While a GitHub App is configured,
`POST /webhooks/github` takes 5 MiB. A larger one answers `413 body_too_large`.

A password that somebody else chose is temporary: the login answer and `GET /auth/me` say
`must_change_password: true`, and every route but `GET /auth/me`, `GET /me`, `GET /me/preferences`,
`POST /me/password` and `POST /auth/logout` answers `403 password_change_required` until
`POST /me/password {current_password, new_password}` has set a new one. `POST /users` and
`PATCH /users/{id}` take `must_change_password: false` for a service account.

A scan that names no model uses the one saved with the organisation's own key for the provider. The
`default_model` of the server settings applies to the server's own key only.

An organisation may keep the vault passphrase to itself
([custody](../deployment/hosted-mode.md#key-custody-options)). Then the requests that start a scan,
open a ledger payload, verify the ledger, build the attestation or review a finding carry it,
base64-encoded, in the header `X-CodeKavach-Vault-Passphrase`. The refusals are
`409 vault_passphrase_required`, `409 vault_passphrase_wrong`, `400 vault_passphrase_weak` (fewer than
12 characters) and `400 vault_passphrase_invalid` (not base64); `409 vault_key_unavailable` means that
the server cannot honour the organisation's custody, or does not have the key at hand, and
`409 review_not_prepared` that a review sent nothing because the scan's vault did not open.

| Permission | admin | auditor | developer | viewer |
|------------|:-----:|:-------:|:---------:|:------:|
| read projects, scans, findings, stats | yes | yes | yes | yes |
| download reports | yes | yes | yes | yes |
| create and change projects, start and cancel scans, triage findings | yes | yes | yes | no |
| privacy summary, ledger entries, ledger verification | yes | yes | yes | no |
| original-versus-sent pair of a ledger entry (`/ledger/{seq}`) | yes | yes | no | no |
| on-demand model review of one finding (`POST /findings/{id}/review`) | yes | yes | no | no |
| propose a decision about findings (`POST /findings/{id}/decisions`), withdraw one's own | yes | yes | yes | no |
| approve or reject the decision that somebody else proposed (`/decisions/{id}/approve`, `/reject`) | yes | yes | no | no |
| register and remove protected content (`/projects/{id}/protected`) | yes | yes | no | no |
| audit log | yes | yes | no | no |
| accounts, tokens and vaults of the organisation | yes | no | no | no |
| settings, policy and everything else that acts on the whole server | default organisation only | no | no | no |

A role is held in one organisation. An admin of the `default` organisation runs the server; an admin
of another one administers that organisation only. See [Hosted mode](../deployment/hosted-mode.md).

Every denial, every login and every read of an original-versus-sent pair is written to a
hash-chained audit log (`GET /api/v1/audit` returns the organisation's events and reports whether
the chain is intact).

## Endpoints

The routes and fields added for the approved dashboard design (paged findings, saved views,
baseline, SLA, ledger exports, statistics, engines, invariants, policy explain and validation,
evaluation, tokens and settings) are listed in [api.md](api.md).

All paths are below `/api/v1`. Errors have the body
`{"ok": false, "error": {"code", "message", "hint"}, "detail", "request_id"}`.

| Method and path | Purpose |
|-----------------|---------|
| `GET /health`, `GET /version` | Liveness and version (no token). |
| `POST /auth/login`, `GET /auth/me`, `POST /auth/logout` | Session. |
| `GET /stats` | Projects, scans, findings by severity of each project's latest scan, open findings, last scan, trend. |
| `GET /projects`, `POST /projects` | List and create. Source `{type: sample\|path\|git\|github\|upload, path?, url?, ref?}`. `github` names a repository as `owner/name` in `url`; it is read with the server's GitHub token, by server operators only. |
| `GET /intake` | The sources the caller's projects may have (`{available, reason}` each), the git hosts, and the upload limit (`upload.max_bytes`) the server applies. |
| `GET/PATCH/DELETE /projects/{id}` | Read, rename or re-point, delete with its scans. |
| `POST /projects/{id}/upload` | Multipart `file`: a zip or tar archive, checked before it is kept. |
| `GET /projects/{id}/sarif` | The SARIF logs of the client's own scanners that every scan of the project reads: `[{tool, results, bytes, uploaded_at, uploaded_by}]`. |
| `POST /projects/{id}/sarif` | Multipart `file` (SARIF 2.1.0, 64 MiB at most) and `tool` (optional; else the name in the log). Replaces the tool's earlier log. `400` `sarif_invalid`, `sarif_outside_source` (a path not below the root of the source), `sarif_tool_invalid`, `sarif_tool_restricted` (CodeQL and Brakeman, whose licences need a statement first). |
| `DELETE /projects/{id}/sarif/{tool}` | Forget the log; the next scan reports without it. |
| `POST /projects/{id}/scans` | `{privacy_level, provider, model?, send, rules?, review_limit?, discovery_limit?, mode?, diff_ref?}`; returns the queued scan. `review_limit` reviews only the N most severe candidates with the model (0 = all; unset = as configured, and without a configured limit all). `discovery_limit` lets the model also look at up to N functions where no rule fired (0 = off; unset = as configured). `mode: "diff"` compares the code with `diff_ref` (a branch, tag or commit; not for an upload), or, without it, with the latest completed full scan: all of it is analysed, and only findings the change introduced or exposed are reviewed by the model (`409 no_full_scan` when there is none). `400 provider_unknown` for a provider that is not in `GET /providers` and is not the server's default: a preset needs an operator who configures it, or a key that the organisation saved. |
| `GET /scans?project_id=`, `GET /scans/{id}`, `DELETE /scans/{id}` | Scan status: `queued`, `running`, `completed`, `failed`, `cancelled`; `stage`, `progress`, counts by severity. |
| `GET /scans/{id}/events` | Server-sent events `stage`, `progress`, `log`, `finding`, `done`; resumes after `Last-Event-ID`. `GET /scans/{id}/log` returns the same events as JSON. |
| `POST /scans/{id}/cancel` | Cancel a queued or running scan. |
| `GET /scans/{id}/findings?severity=&status=&cwe=&q=&engine=&path=` | Findings, most severe first. |
| `GET /findings/{id}`, `PATCH /findings/{id}`, `GET /findings/{id}/history` | Detail (code with line numbers, taint path, LLM verdict, CVSS, compliance), triage (`status`, `reason`, `assignee`, `comment`), history. `gate` says which mode a gate rule or a team decision gave the finding. |
| `POST /findings/{id}/review` | Ask the model about this one finding now; returns the updated finding (see below). |
| `GET /scans/{id}/discoveries` | What the model suggested where no rule fired: unconfirmed, apart from the findings. |
| `GET /scans/{id}/suppressions` | Suppressed and known findings: who, why and until when; and what a diff scan was compared with. |
| `GET /scans/{id}/access-map` | Every web route found, what guards it and whether the record it names is compared with the caller. |
| `GET /scans/{id}/privacy` | Level, payloads, blocked, placeholders by type, pseudonyms, tokens sent, chain state, zero-leak check, attestation text. |
| `GET /scans/{id}/ledger`, `GET /scans/{id}/ledger/{seq}`, `POST /scans/{id}/ledger/verify` | Egress ledger entries; one entry with `payload_text`, `original_text` and change `markup`; chain and payload verification. |
| `GET /scans/{id}/reports?audience=`, `GET /scans/{id}/reports/{fmt}?audience=` | Formats of the installed renderers; download (`?inline=1` to view an HTML report in the dashboard). Reports are rendered again after triage changes, away from the request: see [Reports that take long](#reports-that-take-long). `audience` is `technical` (default: the sections of `reporting.profile`), `executive` (summary, one row per finding, roadmap, attestation) or `compliance` (scope, method, one row per finding, attestation, annex); it applies to HTML, PDF, Word and Markdown, and each audience has an integrity manifest of its own. `sections` in the listing names what a report will hold. |
| `GET /report-signing-key` | The public key of the signatures on integrity manifests and attestations. |
| `GET /providers`, `POST /providers/{id}/test` | Configured LLM providers (keys as references only; the `agentrouter` preset is always listed). `review_limit` is the operator's limit of reviews for one scan, or null. The test sends one constant synthetic payload through the egress guard, ledger and transport and returns `{ok, latency_ms, model, message, hint}`, where `hint` says what to change after a failure. |
| `POST/PUT/DELETE /providers/definitions`, `POST /providers/{id}/conformance`, `GET /providers/checks`, `GET /providers/selection` | Add, change and delete providers (a server operator), measure how one behaves, read the kept results with their ledger entries, and see which provider a scan would use. See [Providers](api.md#providers). |
| `GET/PUT /settings` | Default provider, model and privacy level, `send_by_default`, organisation name, report title and classification, `provider_key_refs` (shown to a server operator only; provider id to an `env:`, `file:` or `keyring:` reference; a literal key is refused with `key_not_reference`, a reference the server does not allow with `key_ref_not_allowed`, and one for a provider that has no model on this server with `provider_incomplete`). |
| `GET/PUT /policy` | The privacy policy (`codekavach.policy.toml`) applied to every server scan, validated before it is saved. |
| `GET/POST /users`, `PATCH/DELETE /users/{id}` | The accounts of the organisation. |
| `GET /audit` | Audit events and chain state. |
| `POST /scans/{id}/sync/github` | `{repo, token_ref, dry_run}`: plan or apply the GitHub issue sync; the token only as a reference such as `env:GITHUB_TOKEN`. |
| `POST /webhooks/github` | Where GitHub delivers the events of the [GitHub App](../deployment/github-app.md). No token: each delivery is signed with the webhook secret. `202` when accepted, `401 webhook_refused` without a right signature, `404` while no App is configured. |

## How a scan runs

1. The source is materialised into `<data-dir>/scans/<scan id>/src`: the sample and local paths are
   copied without `.git`, dependencies and symbolic links; an upload is extracted with checks for
   path traversal, absolute names, links, special files, entry count, total size and compression
   ratio (each refused with its own code, for example `archive_path_traversal`); a git URL must be
   https, carry no credentials, name an allow-listed host (`github.com`, `gitlab.com`,
   `bitbucket.org`) that resolves only to public addresses, and is cloned with depth 1, no
   submodules, no hooks and no symbolic links.
2. The configuration is loaded as for `codekavach scan`, with the scan's privacy level, provider
   and model as overrides. The server's policy document, once an operator has stored one, always
   applies: it is read from the data directory, never copied into the scanned source, and a policy
   file of the project does not replace it. Without a stored one the project's own file applies.
3. `run_scan` runs the real pipeline in a worker thread with a cancellation token. With `send`
   false, payloads are prepared and recorded in the ledger but not sent. With a remote provider and
   `send` true, the request carries the operator's consent; the egress guard still decides per
   payload what may leave.
4. Findings are stored with their triage state, the privacy summary is computed from the ledger
   (chain walk, payload re-hash, the zero-leak search for the sample's listed terms), and the HTML,
   JSON and SARIF reports are rendered when those renderers are installed; other formats render on
   first download.

The server itself opens no connection to a model: only the pipeline's egress transport does (I1).
Apart from a change of its keys, the server code does not unlock the vault; the original side of a
ledger pair is the code slice the pipeline stored for that candidate, and `GET /vault` reads only
each vault's header, row counts and file times.

## Known limits

- Settings and the privacy policy are server-wide: an organisation other than the default one can
  read them but has none of its own (ADR-0014).
- Inside one organisation every member reads every project.
- Scans run in threads of the server process, not in separate child processes with resource
  limits; a server restart marks running scans `failed` (`server_restarted`).
- The database is SQLite; PostgreSQL and Alembic migrations for the server tables are not
  implemented.
- `markup` marks replaced spans on the payload side only.

## Fast model review on a serial provider

Some gateways, `agentrouter` among them, answer one request at a time per key, at roughly 10 to
15 seconds a request; running requests in parallel does not help. Three settings keep a live review
short without changing what leaves the machine: every request still carries one candidate's slice
and nothing else, and goes through the egress guard and the ledger.

- **One request per candidate.** `llm.review_mode = "combined"` (the default) asks the `review`
  task, which returns the triage verdict, the impact, an exploit scenario and the fix with a
  secure example (in pseudonym space) in one strict JSON answer, instead of triage, explain and
  remediate apart. `separate` keeps three requests; `auto` uses `combined` only for providers whose
  `options.serial` is true. With triage as the only task, one triage request is sent as before.
- **Most severe first.** Candidates are queued by engine severity, then CWE family. As each verdict
  lands, the scan's event stream carries a `finding` event with `phase: "verdict"`, the candidate's
  id, its engine severity, `verdict` (`vulnerable`, `not_vulnerable`, `undecided`), `confidence`
  and `reviewed`/`total`. The rated findings follow when the scan ends as ordinary `finding` events,
  each with the `candidate_ids` it came from, so a client can replace the live entry.
- **Quick review.** `review_limit` (scan request) or `llm.review_limit` (configuration) sends only
  the N most severe candidates that can be sliced; the others keep their deterministic evidence and
  are listed in the report as not reviewed (`llm_review_limit`). Without a limit every candidate is
  reviewed. How many code findings the model did not see, and why, is the notice
  `code_findings_not_reviewed` of the scan (`notices`), and it stands in the summary of the report.
- **Cache.** The response cache (`llm.cache`, on by default) answers a request whose payload, task,
  prompt and model were already answered in the same state directory, without egress, for the
  combined task as for the others. Pseudonyms depend on the scan salt, and every new scan draws a
  fresh salt (so a provider cannot link two scans by their pseudonyms); a new scan of unchanged
  code therefore asks again, and only repeated payloads within a scan, or runs that reuse a salt
  (`privacy.pseudonym.link_mode = "per_engagement"`), are answered from the cache. The salt, the
  credential, the answer schema and the request settings are part of the key, so an answer is not
  given to another project, key or salt. Entries are encrypted with a key derived from the
  ledger's while `privacy.egress.encrypt_at_rest` is on, and one older than `llm.cache_ttl_days`
  (30) is deleted: when it is asked for, after a scan, and when the server starts. How many answers
  a scan reused is the notice `answers_reused` and a row of the privacy section.

### Reports that take long

The PDF of a large scan takes tens of seconds to render and the integrity manifest
(`reports/manifest`) needs every format, so the server renders reports on two threads of its own,
one for PDF, Word and the manifest and one for the other formats. `GET /scans/{id}/reports/{fmt}`
and `POST /scans/{id}/reports/{fmt}/link` wait up to 20 seconds, or as long as the header
`Prefer: wait=<seconds>` asks (at most 20; `Prefer: respond-async` does not wait). A report that is
ready by then is the answer. Otherwise the answer is `202` with `Retry-After` and the progress:

```json
{"scan_id": "scn_...", "format": "manifest", "state": "rendering", "rendering": "pdf",
 "rendered": 8, "total": 12, "elapsed_seconds": 21.3}
```

`state` is `queued` while another report is rendered first. Rendering goes on between requests:
send the same request again until it answers `200` with the file. Requests for the same report share
one render, whoever sends them. A render that fails answers `503 report_failed` once, and the next
request tries again. With curl, save the file only when the status is 200:

```bash
until [ "$(curl -s -o report.pdf -w '%{http_code}' -H "Authorization: Bearer $TOKEN" \
  "$SERVER/api/v1/scans/$SCAN/reports/pdf")" != 202 ]; do sleep 2; done
```

### Protected content of a project

Code and values that never leave, wherever they are found
([guide](../guide/privacy-policy.md#code-and-values-that-are-kept-back-wherever-they-are)). Reading
needs `privacy:read_ledger`, changing `privacy:protect` (auditor and admin). Every change is in the
audit log with the id of the entry and counts. The answers hold labels and counts, never content.

| Method and path | Purpose |
|-----------------|---------|
| `GET /projects/{id}/protected` | The entries, and `source_available`: whether a completed scan is kept that code can be registered from. |
| `GET /projects/{id}/protected/check` | The files of the newest scan that are kept back, with the function, the line and `same_pct`. |
| `POST /projects/{id}/protected/code` | `{path, label?, action?}`: the file or directory `path` of the newest completed scan; `action` is `block` (default) or `l4`. |
| `POST /projects/{id}/protected/values` | `{values, label?}`: one value per line. They are reduced to keyed hashes at once. |
| `DELETE /projects/{id}/protected/{entry}` | End one registration. |
| `DELETE /projects/{id}/protected` | End all of them, also when they can no longer be read. |

Errors: `409 no_scan` (no completed scan is kept), `400 not_registered` (nothing there could be
recognised, or a value is too short; the message names lines, never values) and
`409 protected_content_unreadable`: the entry was changed or belongs to another server key. Scans of
the project send nothing until it is removed or the database is restored.

## Team decisions

What a decision is and does is in [Gate rules and team decisions](../configuration/gate.md). Proposing
needs `finding:triage`, answering `finding:approve` (auditor and admin). Every step, and every refused
answer, is in the audit log without the text people wrote.

| Method and path | Purpose |
|-----------------|---------|
| `POST /findings/{id}/decisions` | Propose one: `{kind, reason, expires_on, note?, cwe?}` with `kind` `finding`, `rule` (and `path`, a pattern), `sanitiser` or `guard` (and `function`, `function_file`). `reason` is `test_code`, `framework_protects`, `trusted_input`, `accepted_risk` or `wrong_rule`. `cwe` is a flaw type of the finding, else its first. `201` with `state: "proposed"`; `400` `decision_invalid`, `flaw_type_unknown`, `file_unknown`, `reason_does_not_fit` or `expiry_in_the_past`. |
| `GET /decisions?project_id=&finding_id=&state=` | The newest 500, with scope, people, `state` (`proposed`, `approved`, `rejected`, `withdrawn`, `expired`), `expires_on` and `hits`. |
| `POST /decisions/{id}/approve` | `{comment?}`. `403 self_approval` for the author, `403 sign_in_required` with an API token, `409 already_decided`. |
| `POST /decisions/{id}/reject` | `{comment}`; the comment is required. |
| `POST /decisions/{id}/withdraw` | By the author or an approver; ends an approved decision too and opens the finding it closed. |
| `GET /projects/{id}/decisions/export` | The approved decisions as the file `codekavach scan --decisions` reads. |
| `GET /projects/{id}/rules` | Per rule the findings of the latest full scan by status, and the number of proposed, active and ended decisions. |

`PATCH /findings/{id}` and `POST /findings/bulk` take the same `reason`; it or a `comment` is needed to
dismiss a finding. `409 approval_required` says that the organisation policy wants a second person
(`findings.approve_dismissals_from`), `409 policy_unusable` that the policy cannot be read.

### `POST /findings/{id}/review`

Permission `finding:review` (auditor and admin). Body, all optional:
`{"provider": "<id>", "model": "<name>"}`; by default the scan's own provider and model.

The server runs the real pipeline again over the scan's source with `llm.review_only` set to the
finding's fingerprint, so exactly that one candidate is sliced, redacted and pseudonymised, checked
by the egress guard, recorded in the scan's ledger (same hash chain, new pipeline scan id), sent
with the combined `review` task and restored locally. Calling the endpoint is the operator's consent
to send that one sanitised slice, as `send: true` is for a scan. The finding keeps its id, status,
assignee and history; its model verdict, confidence, impact and remediation are replaced, a history
entry with action `llm_review` is added, and the scan's reports are rendered again on the next
download. The response is the finding as `GET /findings/{id}` returns it.

Errors: `404 not_found` (unknown finding), `409 scan_not_completed`, `409 review_in_progress`
(another review of the same scan is running), `400 provider_unknown`, and `502 review_failed` when
the request was blocked, failed or gave no usable verdict (the message names the item codes, for
example `egress_blocked`).
