# REST API additions for the dashboard design

This page lists every route and field added to the REST API (`codekavach serve`, paths below
`/api/v1`) so that the dashboard client (`ui/src/api/types.ts`) can be wired to them. It follows
the "API gaps" section of [`ui/design/SCREENS.md`](../../ui/design/SCREENS.md). The base contract,
roles and error format are in [rest-api.md](rest-api.md); the machine-readable schema is served to
signed-in callers at `/api/openapi.json` and printed by `codekavach serve --print-openapi`.

Every figure comes from data the server holds: the pipeline's artefacts and egress ledger, the
triage history, the configuration and the doctor checks. A field whose source is absent is `null`;
nothing is estimated unless the field says so. What the
server does not offer has no route (see [Not provided](#not-provided)).

Roles below: **R** any signed-in role (`read`), **L** admin, auditor, developer
(`privacy:read_ledger`), **O** admin, auditor (`privacy:read_original`), **A** admin
(`users:admin`), **P** server operator, an admin of the default tenant acting there
(`settings:write`), **U** auditor and admin (`audit:read`), **S** any signed-in
user acting on their own data.

## Scans and the progress stream

New fields on every scan object (`GET /scans`, `GET /scans/{id}`, `last_scan` in `/stats` and
`/projects`):

| Field | Type | Source |
|-------|------|--------|
| `mode` | `"branch"` \| `"full"` \| `"diff"` | `diff` when the code was compared with a base; otherwise `branch` for a git project and `full` for any other. |
| `diff` | `{scan_id, ref}` \| null | The base of a diff scan, one of the two: an earlier scan, or a branch, tag or commit. |
| `change` | `{introduced, exposed, existing, unknown}` \| null | How many findings a diff scan found by what the change did; `null` for any other scan. |
| `ref` | string \| null | The project's git ref, else the branch the scan record names. |
| `commit` | string \| null | Git commit of the scanned tree, when known. |
| `payloads` | int \| null | Sanitised payloads prepared (privacy summary). |
| `engines` | `[{id, status}]` | The analysers the pipeline ran (its `analyse-*` stages): `rules`, `taint`, `secrets`, `iac`, `sca`, `engines` (external engines), with `succeeded`, `failed` or `skipped`. |
| `eta_seconds` | int \| null | Running scans only: elapsed time scaled by the remaining progress. |
| `duration_seconds` | int \| null | Finished scans. |
| `notices` | `[{code, message}]` | What the reader must know about the model review: `provider_fallback_mock` (why `auto` used the mock provider, whose verdicts are illustrative), `provider_endpoint_refused` (the egress settings do not permit the host of the provider `auto` chose), `model_not_available`, `response_stored_by_provider`, `answers_reused` (how many answers came from the response cache), `code_findings_not_reviewed` (how many code findings the model did not see, and why). |
| `privacy_summary.bytes_sent`, `.lines_sent`, `.privacy_score` | int \| null | See the privacy summary. |

Server-sent events (`GET /scans/{id}/events`, `GET /scans/{id}/log`):

- Every event's data carries `at` (ISO 8601, UTC), so `log` lines have timestamps.
- `stage` events carry `count` and `total` (items the stage reported; `null` when it reports
  none). `privacy-check` reports ledger entries, `report` the formats rendered.
- `progress` events add `stage`, `count`, `total` and `unit`.
- New event type `egress`. During the LLM review: `{payloads, total, final: false}` (candidates
  reviewed so far). After the ledger check: `{payloads, total, sent, recorded, blocked, bytes,
  bytes_sent, secrets_checked, terms_checked, terms_found, chain_ok, final: true}`. Clients that
  do not listen for `egress` are unaffected.

## Findings

`GET /findings` (R): the paged list across the latest completed scan of every project, or one
scan.

| Parameter | Meaning |
|-----------|---------|
| `scan_id`, `project_id` | Scope (default: the latest completed scan of every project). |
| `severity`, `status`, `language`, `engine`, `verdict`, `level`, `baseline_state`, `change` | Comma-separated lists. `status` is `open`, `confirmed`, `false_positive`, `accepted_risk`, `fixed` or `suppressed`; the last is set by the suppressions file, a marker in the code or the baseline, not by a reviewer. `engine` matches any engine that reported the finding; `verdict` is `vulnerable`, `not_vulnerable`, `uncertain` or `unreviewed`; `level` is the privacy level the finding's payload was reviewed at (the scan's level when it was not reviewed). |
| `cwe`, `owasp`, `q`, `path`, `assignee` | `owasp` matches a category prefix (`A03`); `assignee=me` is the caller. |
| `baseline` | Scan id to compare with (default: the previous completed scan of the same branch, or of the project when the branch has none or is not known). |
| `view` | A built-in or saved view id; explicit parameters override its filters. |
| `offset`, `limit` | Paging (`limit` default 50, at most 1000). |

Response: `{items, total, offset, limit, baseline_scan_id, filters}`.
`GET /scans/{id}/findings` takes the same filters plus `offset` and `limit`, still returns a bare
list, and puts the total in the `X-Total-Count` header (`X-Offset`, `X-Limit` too).

New fields on every finding in a list and on the detail:

| Field | Type | Source |
|-------|------|--------|
| `engines` | `[{engine, rule_id, merged}]` | The finding's engines, then those folded into it by correlation (`aggregate.also_reported_by` on its candidate); `merged` is true for folded ones. |
| `merged_from` | int | Length of `engines`. |
| `verdict` | string | From the last LLM review (see above). |
| `privacy_level` | string \| null | Level of the last review, else the scan's level. |
| `language` | string \| null | From the finding. |
| `baseline_state` | `"new"` \| `"unchanged"` \| `"fixed"` \| null | Fingerprint delta (`codekavach.analysis.aggregate.delta.compute_delta`) against the baseline scan; `null` without one. `baseline_state=fixed` returns the baseline's findings that disappeared. In a diff scan without a `baseline` parameter: `unchanged` when the base of the scan has the finding, otherwise `new`. |
| `change` | `"introduced"` \| `"exposed"` \| `"existing"` \| `"unknown"` \| null | Against the base of a diff scan ([ADR-0030](../adr/0030-a-change-is-judged-by-its-base.md)); `null` in any other scan. |
| `decision` | `"suppressed"` \| `"known"` \| `"proposed"` \| `"refused"` \| null | What a suppression or the baseline says about it; the last two have no effect ([ADR-0029](../adr/0029-a-change-cannot-silence-its-own-findings.md)). |
| `sla_days`, `due_at`, `sla_state` | int \| null, datetime \| null, `"on_track"` \| `"due_soon"` \| `"overdue"` \| null | First seen plus the severity policy (`sla_days` in the server settings; defaults critical 7, high 30, medium 90, low 180, info none). `sla_state` is `null` once the finding is fixed, a false positive, an accepted risk or suppressed. |

Extra fields on `GET /findings/{id}`:

| Field | Source |
|-------|--------|
| `baseline_scan_id` | The scan compared with. |
| `change_label` | `change` in words. |
| `suppression` | The entry that names the finding, or `null`: `{state, label, in_effect, source, source_label, rule, why, who, until, place, reason, sentence}`. Credentials in the justification are masked. |
| `llm.runs[]` | `{source, role, task, provider, model, level, verdict, is_vulnerable, confidence, ledger_seq, outcome?}`: one row per answer the finding records (`role` is `sample` or `second_look`), then (for L roles) the other ledger calls of its candidates. |
| `llm.consensus` | `{samples, votes_vulnerable, votes_safe, abstained, agreement, tie, second_look, disagreement, models}` over the answers. `second_look` is `agreed`, `disagreed`, `undecided`, `unsupported`, `unanswered` or `null`. With `llm.consensus_models`, `models` holds one `{provider, model, is_vulnerable, confidence, samples, second_look, failure, reasoning, ledger_seq}` per model, `failure` says why one gave no answer, `agreement` is over the models, and `disagreement` is `true` when one calls the code vulnerable and another one does not. |
| `llm.check` | What this machine confirmed of the answer: `{rationale, problem, dismissal_set_aside, sanitiser, sanitiser_location, example, example_reason, discoveries_dropped}`, or `null` when the check did not run. `rationale` is `supported`, `unsupported` or `not_checked`; `sanitiser_location` is where the named check is or, with the problem `operation_not_shown`, the first step of the function that the model was not shown; `example` is `no_longer_fires`, `still_present`, `not_checked` or `null`. |
| `llm.temperature` | Always `null`: the ledger does not record it. |
| `llm.exploit_scenario`, `exploit_scenario` | The "Attack scenario" the explain task wrote, when it ran. |
| `llm.remediation_example`, `remediation_example` | `{language, code}`: the secure example the remediate task wrote, when it ran; `null` when the check found the same flaw in it. |
| `remediation_diff` | Always `null`: no task produces a patch. |

Saved views (R, each user sees their own):

- `GET /views?scan_id=&project_id=` returns built-in views (`all`, `open`, `critical-high`,
  `mine`, `llm-confirmed`, `new`, `change`, `suppressed`) and the caller's saved views as
  `{id, name, filters, builtin, created_at, count}`.
- `POST /views {name, filters}` saves one (unknown filter keys are dropped); `DELETE /views/{id}`.

`POST /scans/{id}/sync/github` accepts `finding_ids: [..]` to sync only those findings; an id that
is not in the scan answers `404 finding_not_in_scan`.

## Privacy summary, ledger and attestation

`GET /scans/{id}/privacy` (L) adds:

| Field | Source |
|-------|--------|
| `bytes_sent`, `lines_sent` | UTF-8 size and line count of the payloads with outcome `sent`. |
| `bytes_recorded`, `lines_recorded` | The same for payloads recorded but not sent (dry run). |
| `repo_bytes`, `lines_total` | Size of the scanned copy of the code; lines scanned. |
| `chain_ok`, `chain_status`, `chain_reason`, `chain_entries` | The ledger chain: `true` / `verified`, `false` / `broken` (with the reason in words) or `null` / `not_checked` when the ledger has no entry. The first two are also in `privacy_summary` of a scan. |
| `privacy_score` | 0 to 100, or `null` when the ledger has no entry to verify. |
| `score_parts[]` | `{label, value, kind}` from the privacy score components (`kind` is `measured`, `indicative` or `not_computed`). |

`GET /scans/{id}/discoveries` (R): what the model suggested that no rule reported, as
`{planned, reviewed, note, dropped, items[]}`. `dropped` counts the suggestions left out because
their line, route or a name was not in what the model was shown. `planned` and `reviewed` count the functions discovery chose and
the model answered about, and are `null` when discovery was off. An item has `title`, `reason`, `cwe`,
`path`, `line`, `source` (discovery or authorisation review), `verification` (`confirmed`,
`not_confirmed` or `not_checked`: by a second question to the model, or for an unclear route by the
access-control analysis), `status` (the same in words) and `finding_id`, the finding whose
review named it, or `null`. Items are unconfirmed; they are not findings and are not counted as such.

`GET /scans/{id}/suppressions` (R): the suppressed and known findings with who approved them, why and until
when, as `{change, note, summary[], problems[], items[]}`. An item has `finding_id`, `severity`, `title`, `location`,
`status`, `label`, `in_effect`, `source`, `rule`, `why`, `who`, `until`, `place` (file and line of the entry) and
`reason`, why an entry has no effect. `problems` names entries that are not valid. `change` says what a diff
scan was compared with: `{base, commit, introduced, exposed, existing, unknown, summary}`, else `null`.

`GET /scans/{id}/access-map` (R): every web route the access-control analysis found, as
`{analysed, note, omitted, totals[], routes[]}`. `analysed` is false when the analysis was off for the scan or the
scan is older than the analysis; `note` says what the map covers; `omitted` counts routes beyond the cap of the
analysis. A route has `method`, `route`, `handler`, `path`, `line`, `protection` (`guarded`, `unverified`, `public`,
`open` or `unguarded`), `guards[]`, `ownership` (`checked`, `missing`, `role` or `not_applicable`), a label in words for
both, `changes_state` and `attention`. The routes that need attention come first.

`GET /scans/{id}/ledger` (L): parameters `q` (seq, hashes, candidate, finding, provider, model,
task, outcome, block code), `outcome` (comma list), `provider`, `finding_id`, `offset`, `limit`,
`format=jsonl`. Response adds `total`, `offset`, `limit`, `bytes_total`; each entry adds `bytes`,
`lines_sent`, `policy_rule_key` and `retention_basis` (`local`, `own_server`, `declared`, `vendor_terms`,
`unverified`, or null for an entry written before it was recorded). `format=jsonl` downloads the matching entries as JSON Lines
(metadata and hashes only, never payload text); the export is audited.

`GET /scans/{id}/ledger/{seq}` (O) adds `path`, `start_line`, `slice_lines[]`, `source_line`
(first taint step), `sink_line` (primary segment), `bytes`, `lines_sent`, `lines_original`,
`lines_total` (lines of the file) and `replacements` (counts by kind from `markup`).

`POST /scans/{id}/ledger/verify` (L) now also searches the payloads for the listed terms and adds
`hashes_ok`, `hashes_mismatched`, `payloads_missing`, `payloads_unreadable`, `blocked`, `terms_checked`, `terms_found`
and `head_hash`. A stored payload that the ledger's key does not authenticate counts as a mismatch,
and one that cannot be opened without the key as unreadable. `ok` is `true`, `false` (also when the
record of cloud sign-ins or of answers to assistants is broken), or `null` when the ledger has no
entry, so that nothing was verified; `chain_ok`, `chain_status` and `chain_reason` are as in the privacy summary.
`chain_guarantee` says in words what a verified chain was checked against and `chain_seal` is
`keyed`, `not_run` or `none`; `payloads_orphaned` counts stored payloads that no entry names. The
chain must hold `recorded_head`, the last entry the database recorded when the scan finished, and
with `?expect_head=HASH` also that entry (64 hexadecimal characters, else
`422 expect_head_invalid`).

The attestation (`GET /scans/{id}/privacy/attestation.json`) also carries `providers_per_payload`
(how many payloads went to one provider, to two and so on, keyed by that number) and `assistant_answers`: how
many answers `codekavach-mcp` gave about the scan, their size, their tiers and whether the record of
them verifies. They are no payloads to a provider and are not in any of the counts above.

`GET /scans/{id}/ledger-verification?format=json|txt` (L): the same verification as a download.

`GET /scans/{id}/privacy/attestation.json` (R, `report:read`): `{attestation, scan_id,
core_scan_id, levels_used, bytes_sent, lines_sent, ledger_head_hash, generated_at, digest,
digest_algorithm, schema, signature}`, built by
`codekavach.privacy.attestation.build_attestation`. `digest` is the SHA-256 of the canonical JSON
of `attestation`. `signature` is `{algorithm: "ed25519", covers, key_id, public_key, value}` over
the canonical JSON of every other member; the integrity manifest (`reports/manifest`) carries the
same member, and `codekavach verify` checks both. A scan whose stored
records and ledger entries are gone answers `409 scan_records_missing`.
`attestation.pdf` returns the PDF report, which carries the attestation (needs the PDF renderer).

`GET /report-signing-key` (R, `report:read`): `{algorithm, key_id, public_key}`, the public key (PEM)
of these signatures: that of `reporting.integrity.signing_key_ref`, or else of the key the server
made for itself. `503 signing_key_unusable` when the configured key cannot be read.

## Statistics

`GET /stats` (R) adds, over the latest completed scan of every project:

| Field | Source |
|-------|--------|
| `findings_by_status` | Counts by triage status. |
| `mttr_days`, `mttr_delta_days`, `mttr_samples` | Mean days from first seen to the first change to `fixed` in the triage history; the delta compares fixes in the last 30 days with the 30 before (`null` without both). |
| `trend[].info` | Already present: each trend point has all five severities. |
| `risk_matrix[]` | `{likelihood, impact, count}` with the finding's likelihood and impact levels (1 to 5). |
| `risk_matrix_bands[]` | `{likelihood, impact, count}` with the OWASP Risk Rating bands (`low`, `medium`, `high`). |
| `owasp_by_engine[]` | `{owasp, title, engine, count}`, every engine that reported the finding. |
| `top_cwes[]` | `{cwe, name, count}`, ten most frequent primary CWEs. |
| `scope.scan_ids` | The scans counted. |

`GET /providers/usage?month=YYYY-MM` (L): `{month, source, usage: [{provider, month, models,
requests, input_tokens, output_tokens, blocked, recorded, scans, cost_usd}]}` summed from
the egress ledgers of completed scans (cached per scan in its workspace). Token counts are the
ledger's, estimated where the provider reported none. `cost_usd` applies the prices configured now
and is null for a provider without them.

## Engines, inventory, health and invariants

`GET /engines` (R): `[{id, name, kind: builtin|external, installed, status, summary, version,
remediation, languages, licence, homepage, default_enabled}]`. Built-ins are always installed;
external engines carry the result of the `codekavach doctor` engine probe (version only, no scan,
no network): `installed`, `not_installed`, `missing` (enabled but absent), `disabled` or `error`.
Cached for 60 seconds.

`GET /projects/{id}/inventory` (R): `{project_id, scan_id, scanned_at, languages: [{language,
files, lines, bytes, generated, support, features}], totals}` from the ingest inventory of the
project's latest completed scan. `support` is `full` (taint, rules and slicing), `partial`
(parsed) or `basic` (secrets only); `features` lists each capability.

`GET /health` (public) adds `network`: `online` when the default provider is remote and enabled,
otherwise `offline`. It says whether a default scan would send payloads, not whether the host is
connected.

`GET /system/health` (P): `{status, totals, checks: [{name, status, summary, details}],
invariants, uptime_seconds}`. Checks: database, data directory, disk space, workers, vault
passphrase, dashboard build, Python, the doctor's report checks and every external engine.

`GET /privacy/invariants` (R): `{recorded, run_at, source, how_to_record, invariants: [{id,
title, status, passed, tests: {passed, failed, skipped, modules}, guard}]}`. The server does not
run tests. It reads the JUnit XML of a recorded run of the privacy suite at
`<data-dir>/invariants/junit.xml` (or `$CODEKAVACH_SERVER_INVARIANTS_REPORT`), written with

```bash
uv run pytest -m privacy --junitxml=<data-dir>/invariants/junit.xml
```

and maps each test module to its invariant. `status` is `passed`, `failed` or `not_recorded`.
`guard` adds the latest scan's evidence for I4 (blocked payloads, chain state) and I6 (listed
terms checked and found); a failing guard marks the invariant `failed`.

## Policy and budgets

`GET /policy/explain?path=&project_id=&provider=&language=&rule_id=&cwe=` (L): runs
`PolicyEngine` over the server's policy for one relative path. Response: `{path, level,
never_send, classifications, rule_key, policy_hash, decided_by, contributions: [{axis, key, level,
source, winner}], explanation, language, provider, provider_tier, in_inventory}`.

`PUT /policy {toml}` (P) saves (unchanged). `POST /policy/validate {toml, project_id?}` (R) is a
dry run: `{valid, schema, hash, errors: [{code, message, line}], notes, rules, matches:
{"path[0]": n, "classification[0]": n, "language[0]": n}, files_resolved, levels: {L3: n,
never_send: n}, provider_tier, preview: [{path, level, decided_by}]}` over the files of the
project's latest scan (first 200 in `preview`). Nothing is saved or sent.

`GET /policy/templates` (R): `[{id, name, kind: project|organisation, editor, toml, source}]`,
the built-in default and every `docs/examples/*policy*.toml`. `editor` is true when the document
loads as a project policy; the `policy.*.toml` examples are organisation policies.

`GET /privacy/budgets?scan_id=` (L): `{scan_id, bytes_sent, budgets: [{id, label, unit, limit,
used, usage_pct, source, note?}]}` for `privacy.egress.aggregation_budget_pct` (used: the
repository share disclosed), `lifetime_budget_pct` (used: `null`, the server keeps no cross-scan
exposure account), `max_payload_bytes`, `rate_per_minute`, `llm.budget.max_requests` and
`max_total_input_tokens` (used: the scan's requests and tokens). A `null` limit means unset.

## Providers

`GET /providers` (R) adds per provider: `wire` (request protocol, for example `OpenAI Responses
API`), `endpoint` (base URL), `models` (the default model, then those of `options.models`), `preset`,
`hint` (what to set before the provider can be used: the variables of a built-in provider that is not
enabled yet, or the setting that refuses its address, else null), `retention_note` (who
receives payloads and what they keep, in words), `terms` (the same as `{operator, aggregator, verified,
retention_days, training, zero_retention, zero_retention_exclusions, docs_url, checked}`), `sealed_key`
(`set` when the caller's tenant saved a key of its own, `error` when that key no longer opens, else null;
such a provider lists no key reference, because none is used), and `key_ref_status: [{ref, state, present}]` where
`state` is `set`, `not-set`, `backend-unavailable` or `error`; only references and their state
are returned, not key values. Anyone but a server operator reads the variables that this page documents
for the provider; any other reference (a file, a keyring entry, a variable of the operator's choosing)
is shown as `set by the operator`. `enabled`, `zero_retention` and `prices`
(`{input_per_mtok, output_per_mtok}` in US dollars, or null) are those of the configuration.

| Method and path | Role | Response |
|---|---|---|
| `GET /providers/selection` | R | Which provider a scan would use now: `default` (`{provider, name, reason}`, for a scan that names none), `auto` (`{provider, name, fallback, tried: [{provider, name, state, reason}]}`, where `state` is `chosen`, `usable` or `skipped`), `judges` (`[{provider, name, model, host, local}]`, the further models of `llm.consensus_models`, which receive the same payloads), `allow_remote`, `require_zero_retention`. |
| `GET /providers/checks` | R | The last health check and the last conformance run of each provider, for the caller's organisation: `[{id, provider, kind, ok, at, by, model, latency_ms, ...}]`. |
| `GET /providers/checks/{id}/ledger` | L | The egress ledger entries of one check: `[{seq, at, outcome, block_code, level, tokens_prompt, tokens_completion, payload_hash, entry_hash, prev_hash, payload}]`. The payload is the constant synthetic text. |
| `POST /providers/{id}/test` | T | The health check. Also returns `check_id`. |
| `POST /providers/{id}/conformance` | T | Ask two constant questions, at most four requests, and measure the answers: `{passed, failed, skipped, checks: [{id, status, reason}]}`. |
| `GET /providers/definitions`, `GET /providers/definitions/options` | O | The providers added on the dashboard; the services, protocols, hosts and key references a definition may name. |
| `POST /providers/definitions` | O | Add a provider for every organisation: `{id, preset}` or `{id, wire, endpoint}`, with `model`, and optionally `key`, `trust_tier`, `zero_retention`, `terms`, `price_input_per_mtok`, `price_output_per_mtok`, `max_output_tokens`, `enabled`, `allow_insecure_http`, `azure_deployment`, `api_version`. |
| `PUT /providers/definitions/{id}`, `DELETE /providers/definitions/{id}` | O | Replace or delete one; `keys_deleted` counts the organisations' keys that went with it. |

T is `provider:test` (developer and above); O is a server operator. `wire` is `openai-chat`,
`openai-responses`, `anthropic-messages`, `gemini-generate-content`, `ollama-chat` or `azure-openai`.
`key` is an `env:`, `file:` or `keyring:` reference that the server allows, or `none`; left out, it is
the variable `CODEKAVACH_PROVIDER_<ID>_API_KEY`. The host of `endpoint` must be on
`privacy.egress.provider_host_allowlist`, else `400 endpoint_not_allowed` with a hint that names the
host ([ADR-0031](../adr/0031-providers-added-on-the-dashboard.md)). A provider that is the server's
default is neither deleted nor switched off (`409 provider_in_use`).

| Conformance check | Passes when |
|---|---|
| `consent` | without consent the guard sends nothing to it (skipped for a local provider) |
| `answers` | it accepts the request a scan sends |
| `schema` | its answer has the shape that was asked for |
| `fail_closed` | its own answer, cut in half, is refused |
| `stand_ins` | its answer names no stand-in and cites no line that was not sent (skipped when it names nothing) |
| `usage` | it reports the tokens it used (skipped when it does not) |

## Evaluation

`GET /evaluation` (R): `{available, sample: false, benchmarks: [{dataset, arm, level, provider,
findings, precision, recall, f1, f1_ci, tp, fp, fn, skipped_reason}], frontier: [{level,
privacy_score, leakage_score, f1}], attacks: [{experiment, description, by_level}], zero_leak,
attacks_arm, ablations, detection, leakage, leakage_supplied, job}` from the newest `results.json` of
each kind below `<data-dir>/evaluation` (written by a run, or by `codekavach eval ... --out` into that
folder). `leakage` is the blind run (`arm.dictionary` `none`: the tool was not told of any planted
business term) and gives `zero_leak`; `leakage_supplied` is the run in which every term was listed.
`frontier`, `attacks` and `ablations` come from the blind run, or from the other one when the gate of
the blind run failed and no attack was run; `attacks_arm` says which.

`POST /evaluation/run {levels?, limit?}` (A, 202): starts `codekavach eval detection` and then
`codekavach eval leakage` on the bundled sample with the mock provider, as child processes with
their own home directory, one run at a time (`409 evaluation_running`). Without `levels` it
evaluates L1 to L4 without those below the floor of the server's organisation policy, and the job
says `levels: null`. Returns the job
`{id, status, steps: [{kind, status, exit_code?, error?}], ...}`; `GET /evaluation/runs/{id}` (R)
polls it. Nothing is sent to a model. A step is `completed`, `failed` or `gate_failed`; the last
means that the leakage evaluation ran and found a planted value in a payload (exit code 3). After a
blind `leakage` step that failed its gate, a step `leakage-supplied` is added. The job
then ends as `gate_failed`, and `GET /evaluation` serves the report, which names the category and
the ledger entries. A rate, `privacy_score` or `leakage_score` that was not measured is `null`.

## Browser sessions

`POST /auth/login` and a completed Google or OpenID Connect sign-in also set two cookies:
`ck_session` (the session token; `HttpOnly`, `SameSite=Lax`, `Secure` when the request or
`CODEKAVACH_PUBLIC_URL` is https) and `ck_csrf` (readable by the dashboard, computed from the token).
Both end with the browser; with `remember: true` in the login they last as long as the token (12
hours). A request without an `Authorization` header is signed in by `ck_session`; one that changes
state (any method but GET, HEAD, OPTIONS) must also send `X-CSRF-Token` with the value of `ck_csrf`,
or it gets `403 csrf_failed`. `POST /auth/logout` clears both. The session is the same server-side
token as a bearer login, so a role change or revocation ends it at once.

A browser sends `session: "cookie"` with the login: the answer then has no `token`, and only the
`HttpOnly` cookie carries it. The dashboard does this and keeps nothing of the session in the
browser's storage; the login also ends the session this browser had before.

## Trends

`GET /trends?project_id=&limit=&window_days=` (any signed-in role): `{scans: [{scan_id,
project_id, finished_at, open: {critical, high, medium, low, info}, open_total, new, fixed,
posture}], top_cwes: [{cwe, open}], posture_scale, mttr_days, mttr_delta_days, mttr_samples}`.
Scans are the completed ones, oldest first; `new` and `fixed` compare fingerprints with the
previous scan of the same branch, or of the project for the first scan of a branch (`null` for a
project's first scan). The posture score is 100
minus the open findings weighted critical 10, high 5, medium 2, low 1, never below 0: a plain
scale for comparing scans, not a rating of the code. The dashboard shows it at `/trends`, with a
table holding the same numbers as the chart.

## Probes, limits and links

| Route | Role | Purpose |
|-------|------|---------|
| `GET /healthz` | public | Liveness: `{status: "ok"}`. Never rate limited. |
| `GET /readyz` | public | Readiness: `{status, checks: {database, server_key}}`; 503 when a check fails. |
| `POST /scans/{id}/reports/{fmt}/link` | report | `{artefact_id, sha256, expires_at, url}`: a download link that works once, without a token, for five minutes. The link is an HMAC-SHA256 over the tenant, the artefact and the expiry. |
| `GET /reports/{artefact_id}/download?exp=&sig=` | link | The report. A wrong or used signature, an expired link or a file changed since signing answers 404; every attempt is audited. |
| `PATCH /findings/{id} {status?, reason?, comment?, assignee?, risk_expires_on?}` | triage | Changing the status to `false_positive` or `accepted_risk` needs a `reason` from the list or a `comment` (`400 reason_required`); `accepted_risk` also needs `risk_expires_on`, a date after today (`400 expiry_required`, `400 expiry_in_the_past`). |
| `POST /findings/bulk {ids, status?, reason?, comment?, risk_expires_on?, assignee?}` | triage | One status for up to 200 findings, always with a reason, or one assignee (empty: nobody); the rules of `PATCH` apply. All or nothing (an unknown or other-tenant id fails the whole request with 404). |
| `GET /users/assignable` | triage | `[{username, display_name}]`: the active members of the organisation whose role may triage. An `assignee` that is not among them is refused (`400 unknown_assignee`). |
| `GET /vault/{scan_id}/confirmation` | A | The token that destroying this scan's vault needs. |
| `POST /vault/{scan_id}/rotate` | A | Encrypt the scan's mapping vault under new keys, and its egress ledger with it: `{records, key_source, ledger_key_moved, passphrase_changed, rotated_at, previous_rotated_at}`. The key source stays the one the scan was sealed with. An organisation that holds the passphrase sends it in `X-CodeKavach-Vault-Passphrase` and may send another one to change to in `X-CodeKavach-New-Vault-Passphrase`. |
| `POST /vault/{scan_id}/destroy {confirm}` | A | Crypto-shred and delete the scan's mapping vault (`409 vault_destroy_refused` for a wrong token). |

`rotate` and `destroy` are audited and answer `409` with `scan_running` while the scan runs,
`vault_in_use` while something has the vault open, `vault_change_pending` when an interrupted change
could not be finished, and `vault_key_mismatch` or `vault_key_unavailable` when the key does not open
the vault. Further refusals of `rotate`: `409 vault_passphrase_required`, `409
vault_passphrase_wrong`, `409 vault_passphrase_unchanged`, `400 vault_passphrase_weak`, `400
new_passphrase_unused` (the organisation does not hold this vault's passphrase) and `409
ledger_locked`. Nothing is changed by a refused request.

`GET /projects/{id}/members` (R): `{restricted, members: [{id, username, display_name, active, role}]}`.
A restricted project is shown to its members and to the administrators and auditors of its tenant;
for anybody else every route about it answers `404`. `PUT /projects/{id}/access {restricted}`,
`PUT /projects/{id}/members/{user_id}` and `DELETE /projects/{id}/members/{user_id}` (`A`) change it
and return the same body. `POST /projects` takes `restricted: true` and makes the caller a member.

`GET /projects?limit=&cursor=` returns one page, newest first, with the next page's cursor in the
`X-Next-Cursor` header (absent on the last page); without `limit` it returns every project. A
server whose installation lacks the code of a feature answers `501 backend_unavailable`.

API requests are limited per caller (token) and per client address
(`ServerConfig.api_requests_per_minute`, default 1200; 0 turns it off). Over the limit the answer
is `429 rate_limited` with `Retry-After`. Health probes and event streams are not counted. One person
can have four report renders under way; a fifth answers `429 too_many_reports`.

## Administration

| Route | Role | Purpose |
|-------|------|---------|
| `GET /users` | A | The members of the acting tenant with their role there; every account for a server operator, each with `tenant_id` and `organisations: [{id, role}]`. |
| `POST /users {username, password, role, ...}` | A | Create an account in the acting tenant. User names are unique over the server (`409 user_exists`). |
| `PATCH /users/{id}`, `DELETE /users/{id}` | A | `role` changes the role in the acting tenant; everything else belongs to the account and needs a server operator when it has another tenant too (`403 account_shared`). |
| `PUT /users/{id}/role {role}` | A | Change a member's role in the acting tenant; the sessions and tokens are revoked when the account belongs to no other tenant. `409 not_a_member` for an operator who names an account of another tenant. |
| `POST /users/{id}/revoke?disable=true` | A | Revoke every session and token and disable the account (`403 account_shared` as above). |
| `GET /tokens?include_revoked=` | A | The personal tokens of the accounts the caller may change: `{id, name, prefix, user_id, username, created_at, expires_at, last_used_at, revoked}`. |
| `DELETE /tokens/{id}` | A | Revoke one of them. |
| `GET /audit?limit=&offset=&actor=&action=&outcome=&resource=` | U | The acting tenant's events. Adds `total`, `offset`, `limit`; `action` matches a prefix (`user.`). `chain_intact` covers the whole chain; `checked` is its length for the default tenant and the tenant's own number of events for another. |
| `GET /vault` | A | `{vaults: [{scan_id, project_id, format_version, key_source, records, created_at, last_write_at, rotated_at, rotations, size_bytes}], count, records, retention_days, key_source, note}` from `vault_info` with the key probe off: header, row counts and file times only (I3). |
| `GET /retention` | A | `{scans, oldest_scan_at, newest_scan_at, scans_bytes, uploads_bytes, database_bytes, vault_retention_days, ledger_payloads, audit_retention_days, cached_answer_retention_days, automatic_purge, how_to_purge}` for the acting tenant; `database_bytes` is null unless the caller is a server operator. |
| `POST /retention/sweep` | P | Delete audit events and report records older than the retention now: `{retention_days, removed: {audit_events, report_artefacts}}`. |
| `GET /orgs` | A | The caller's tenants: `[{id, name, slug, vault_key_custody, vault_key_ref, vault_key_id, created_at, role}]`. Only a server operator is shown what `vault_key_ref` names; others read `set by the operator`. |
| `PUT /orgs/{id}/vault-key {vault_key_custody, vault_key_ref?, vault_key_id?}` | P | Choose who holds the vault key of the tenant's new scans: `operator`, `tenant_passphrase` or `external_kms`. `400 custody_unavailable` when this server cannot honour the choice (the message says what is missing), `400 key_ref_not_allowed` as for `POST /orgs`. |
| `POST /orgs {name, slug, vault_key_custody?, vault_key_ref?, vault_key_id?}` | P | Create a tenant; the caller becomes its admin. The custody is checked as for `PUT /orgs/{id}/vault-key`. `409 tenant_exists` for a taken slug, `400 key_ref_not_allowed` for a `vault_key_ref` the operator did not list in `CODEKAVACH_SERVER_VAULT_KEY_REFS`. |
| `GET /orgs/{id}/members` | A | `[{id, username, display_name, active, role}]` of a tenant the caller administers (`404` otherwise). |
| `PUT /orgs/{id}/members/{user_id} {role}` | A | Give a member a role in a tenant the caller administers (`404` otherwise). An account that is not a member yet is added by a server operator only (`404` for anyone else). |
| `DELETE /orgs/{id}/members/{user_id}` | A | Remove a member (never the caller). |
| `GET /providers/keys` | A | Provider keys stored for the caller's tenant: `[{provider_id, key_stored, key_fingerprint, model, updated_at}]`, never a key; the fingerprint is the first 16 hex characters of the key's SHA-256. |
| `GET /providers/keys/targets` | A | The providers a key can be saved for: `[{id, name, host, default_model}]`, the configured ones that take a key and the built-in presets of remote providers. |
| `PUT /providers/{id}/key {api_key, model?}` | A | Seal a provider key for the caller's tenant (AES-256-GCM under the tenant's data key). The tenant's scans, finding reviews and provider tests use it from then on, before any key of the server. `400 invalid_provider` for an id that is not a target, `400 model_required` when the provider has no default model and none is given. |
| `DELETE /providers/{id}/key` | A | Delete it. |

`P` is a server operator. `PUT /settings`, `PUT /policy`, `POST /evaluation/run` and
`GET /system/health` need one as well. An admin of another tenant gets `403 operator_required`.

`PUT /settings/report {org_name?, report_title?, classification?}` (`A`) sets what the reports of the
caller's tenant print. Until a tenant sets them, its reports carry its own name and the default title
and classification. For the default tenant the three are part of `PUT /settings` too; `GET /settings`
shows each caller those of the tenant the request acts in.

Every request acts in the caller's own tenant (the default one when they belong to it) unless it
sends `X-CodeKavach-Tenant: <id>`, which only a member may send (`403 tenant_forbidden`). Rows of
another tenant answer `404`. `GET /auth/me` and `GET /me` return the acting `tenant_id`, the `role`
and `permissions` held there, `operator`, and `organisations: [{id, name, slug, role}]`. See
[Hosted mode](../deployment/hosted-mode.md).

Personal API tokens start with `ck_pat_`, are shown once, are stored as SHA-256 and work as bearer
tokens with the owner's role.

## The caller's own settings

| Route | Purpose |
|-------|---------|
| `GET /me`, `PATCH /me {display_name?, email?}` | Profile with preferences; change name or e-mail (audited). |
| `GET/PATCH /me/preferences` | `{density, reduce_motion, time_zone, date_format}`; unknown keys are refused, the time zone must exist. |
| `GET/PATCH /me/notifications` | `{events: {<event>: {in_app}}}`: what the bell shows the caller. The events are `scan_completed`, `scan_failed`, `finding_assigned` (roles that triage), `critical_finding` (Critical or High findings that the previous scan did not have), and for roles that read the ledger `privacy_blocked` (a privacy step or the egress guard refused a request), `exposure_budget` (a scan disclosed at least 80% of `privacy.egress.aggregation_budget_pct`) and `ledger_verification_failed` (at the end of a scan or when somebody verifies the ledger). An event the role may not know of is not listed. The server sends no e-mail. |
| `GET/POST /me/tokens`, `DELETE /me/tokens/{id}` | Personal tokens: `POST {name, expires_in_days?}` (default 90, at most 730; 20 active per user) returns the value once in `token`. |
| `GET /notifications?limit=`, `POST /notifications/read` | Feed `{items: [{id, event, at, title, link, read}], unread}` of the events that are switched on, for the organisation the caller acts in; `read` compares with the stored read marker. |

## OpenID Connect sign-in

Off unless `CODEKAVACH_OIDC_ISSUER` (https), `CODEKAVACH_OIDC_CLIENT_ID` and
`CODEKAVACH_OIDC_CLIENT_SECRET` are set (each also as `*_FILE`) and
`CODEKAVACH_OIDC_ALLOWED_DOMAINS` (comma-separated) says who may sign in; `*` admits everyone the
issuer vouches for. Optional: `CODEKAVACH_OIDC_DEFAULT_ROLE` (default
`viewer`), `CODEKAVACH_OIDC_NAME` (the button's label) and `CODEKAVACH_PUBLIC_URL`. Register
`<public URL>/api/v1/auth/oidc/callback` with the issuer.

| Route | Role | Purpose |
|-------|------|---------|
| `GET /auth/providers` | public | `{google: {enabled}, oidc: {enabled, name, login}}`. |
| `GET /auth/oidc/login` | public | Redirect to the issuer: authorisation code with PKCE (S256), `state` and `nonce`. |
| `GET /auth/oidc/callback` | public | Checks the state, exchanges the code, verifies the ID token's signature against the issuer's keys (RS256, RS384, RS512, ES256) and its issuer, audience, expiry (60 s skew) and nonce, links the issuer and subject to an account, sets the session cookies and returns to `/`. A failure returns to `/login?sso_error=<reason>&sso=oidc` with one of `state`, `denied`, `discovery`, `exchange`, `signature`, `issuer`, `audience`, `expired`, `nonce_missing`, `nonce_mismatch`, `token`, `unverified`, `not_allowed`, `rate_limited`, `disabled`, and is audited. |

## Not provided

These have no route: SAML sign-in (OpenID Connect sign-in is above), finding statuses beyond the five triage statuses ("In progress",
"Triage"), a payload preview at a level at which no scan of the project covered the finding,
switches for the GitHub integration, and the status of VS Code and MCP clients.
