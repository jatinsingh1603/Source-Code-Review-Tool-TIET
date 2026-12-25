# Configuration reference

This page is produced from the settings models by `uv run python -m codekavach.config.docgen` and must not be edited by hand.
A test fails when it is stale. Settings are read from `codekavach.toml`, the user configuration
file, profiles, the environment and command-line flags, in that order of precedence (ADR-0006).
The error codes are in [error-codes.md](error-codes.md).

**Notation.** `a.b` is the key `b` in the table `[a]`. In keys, `*` stands for a name you choose
(`llm.providers.*.base_url` is the `base_url` of each provider you define) and `[]` for one item
of a list of tables (`privacy.paths[].level`). Keys with a `*` or `[]` have no environment
variable. Other keys are set with `CODEKAVACH_<SECTION>__<KEY>`, for example
`CODEKAVACH_SCAN__JOBS`; `<SECTION>` and `<KEY>` are the upper-case names.

## General

| Key | Type | Default | Environment variable | Markers | Description |
|-----|------|---------|----------------------|---------|-------------|
| `config_version` | 1 | `1` | `CODEKAVACH_CONFIG_VERSION` |  | Version of the configuration format; only 1 is supported. |
| `profile` | str \| unset | unset | `CODEKAVACH_PROFILE` |  | Name of the profile to apply. |
| `profiles` | table | `{}` | `CODEKAVACH_PROFILES` |  | Named profile overlays, interpreted by the profile layer. |

## `[project]`

Identity of the scanned project.

| Key | Type | Default | Environment variable | Markers | Description |
|-----|------|---------|----------------------|---------|-------------|
| `project.name` | str \| unset | unset | `CODEKAVACH_PROJECT__NAME` |  | Project name for reports; when unset, the root directory name is used. |
| `project.client` | str \| unset | unset | `CODEKAVACH_PROJECT__CLIENT` |  | Client organisation shown on the report cover. |
| `project.description` | str \| unset | unset | `CODEKAVACH_PROJECT__DESCRIPTION` |  | One-paragraph description for the scope section of the report. |
| `project.state_dir` | path | `".codekavach"` | `CODEKAVACH_PROJECT__STATE_DIR` |  | Directory for the vault, ledger, local database and cache. |
| `project.languages` | list[Language] | `[]` | `CODEKAVACH_PROJECT__LANGUAGES` |  | Languages to analyse; an empty list means detect them automatically. |

## `[scan]`

What to scan and how.

| Key | Type | Default | Environment variable | Markers | Description |
|-----|------|---------|----------------------|---------|-------------|
| `scan.include` | list[str] | `["**/*"]` | `CODEKAVACH_SCAN__INCLUDE` |  | Glob patterns of files to include, relative to the project root. |
| `scan.exclude` | list[str] | see note 1 | `CODEKAVACH_SCAN__EXCLUDE` |  | Glob patterns of files to exclude, relative to the project root. |
| `scan.respect_gitignore` | bool | `true` | `CODEKAVACH_SCAN__RESPECT_GITIGNORE` |  | Skip files that the repository's .gitignore ignores. |
| `scan.follow_symlinks` | bool | `false` | `CODEKAVACH_SCAN__FOLLOW_SYMLINKS` | restricted, tighten-only | Follow symbolic links while discovering files. |
| `scan.max_file_size_kb` | int | `5120` | `CODEKAVACH_SCAN__MAX_FILE_SIZE_KB` |  | Largest file, in kilobytes (1024 bytes), that is read; ingest.max_file_size_bytes applies too and the lower limit counts. |
| `scan.max_files` | int | `50000` | `CODEKAVACH_SCAN__MAX_FILES` |  | Largest number of files a scan reads, else it stops; ingest.max_files applies too and the lower limit counts. |
| `scan.max_total_size_mb` | int | `2048` | `CODEKAVACH_SCAN__MAX_TOTAL_SIZE_MB` |  | Largest total size, in megabytes (1024 kilobytes), of the files a scan reads, else it stops; ingest.max_total_bytes applies too and the lower limit counts. |
| `scan.jobs` | int | `0` | `CODEKAVACH_SCAN__JOBS` | volatile | Number of parallel workers; 0 means the number of CPUs. |
| `scan.timeout_seconds` | int | `3600` | `CODEKAVACH_SCAN__TIMEOUT_SECONDS` | volatile | Wall-clock limit of a whole scan, in seconds. |
| `scan.skip_stages` | list[str] | `[]` | `CODEKAVACH_SCAN__SKIP_STAGES` | tighten-only | Pipeline stages to skip, by their stage name. |
| `scan.fail_on` | info \| low \| medium \| high \| critical \| none | `"high"` | `CODEKAVACH_SCAN__FAIL_ON` |  | Exit non-zero when a finding at or above this severity exists; none disables. |
| `scan.fail_on_unread` | bool \| unset | unset | `CODEKAVACH_SCAN__FAIL_ON_UNREAD` |  | In the scan of a change, fail the gate when the change adds or alters a source file that could not be read or parsed, whatever fail_on says. Unset means yes in the GitHub Action, unless its fail-on is none, and no on the command line. A change cannot decide this for itself: the value comes from the project file of the base. |
| `scan.cache` | bool | `true` | `CODEKAVACH_SCAN__CACHE` | volatile | Reuse results of unchanged stages from earlier scans. |
| `scan.stage_timeout_seconds` | int | `1800` | `CODEKAVACH_SCAN__STAGE_TIMEOUT_SECONDS` | volatile | Default time limit of one pipeline stage, in seconds. |
| `scan.stage_timeouts` | table | `{}` | `CODEKAVACH_SCAN__STAGE_TIMEOUTS` | volatile | Per-stage or per-group time limits in seconds that override the default. |
| `scan.cache_max_size_mb` | int | `2048` | `CODEKAVACH_SCAN__CACHE_MAX_SIZE_MB` | volatile | Size budget of the stage cache, in megabytes, used when pruning. |
| `scan.cache_keep_scans` | int | `5` | `CODEKAVACH_SCAN__CACHE_KEEP_SCANS` | volatile | Number of most recent scans whose cache entries survive pruning. |

Defaults too long for the table:

1. `scan.exclude`: `[".git/**", ".codekavach/**", "node_modules/**", ".venv/**", "venv/**", "__pycache__/**", "dist/**", "build/**", "target/**", "vendor/**"]`

## `[gate]`

Which findings are watched, commented on or fail the gate.

| Key | Type | Default | Environment variable | Markers | Description |
|-----|------|---------|----------------------|---------|-------------|
| `gate.rules[].mode` | monitor \| comment \| block | required |  | union | monitor: list the finding in the reports only. comment: also show it at the pull request. block: also fail the gate. |
| `gate.rules[].name` | str | `""` |  | union | A name for the rule, shown with the finding. |
| `gate.rules[].rule` | list[str] | `[]` |  | union | Rule ids, with `*` for any text: `taint.*.sql`. |
| `gate.rules[].cwe` | list[int] | `[]` |  | union | Numbers of the weakness, such as 89. |
| `gate.rules[].engine` | list[str] | `[]` |  | union | Analyser names, such as `bandit`. |
| `gate.rules[].path` | list[str] | `[]` |  | union | Globs relative to the project root. |
| `gate.rules[].severity` | list[info \| low \| medium \| high \| critical] | `[]` |  | union | Severities. |
| `gate.rules[].confidence` | list[low \| medium \| high] | `[]` |  | union | Confidences. |
| `gate.rules[].change` | list[introduced \| exposed \| existing \| unknown] | `[]` |  | union | What the change did to the finding: introduced, exposed, existing or unknown. Such a rule matches nothing in a scan without a base. |
| `gate.rules[].source` | policy \| cli \| env \| user \| project \| untrusted \| unset | unset |  | union | Whose rule it is; written when the configuration is loaded. |
| `gate.rules[].owner` | str | `""` |  | union | The organisation whose policy holds the rule; written like source. |
| `gate.decisions_file` | str \| unset | unset | `CODEKAVACH_GATE__DECISIONS_FILE` | restricted | File with the approved decisions of the team, exported from the server. Each lowers the mode of the findings it covers by one step. |
| `gate.allow_decisions` | bool | `true` | `CODEKAVACH_GATE__ALLOW_DECISIONS` | tighten-only | Whether team decisions may lower the mode of a finding. |
| `gate.fail_on_blocked_payloads` | bool | `false` | `CODEKAVACH_GATE__FAIL_ON_BLOCKED_PAYLOADS` | tighten-only | Exit with 3 when the egress guard blocked a payload of the scan. |
| `gate.require_level` | L0..L4 \| unset | unset | `CODEKAVACH_GATE__REQUIRE_LEVEL` | tighten-only | Exit with 3 when a payload of the scan was sent at a lower privacy level than this. |
| `gate.fail_on_ledger` | bool | `false` | `CODEKAVACH_GATE__FAIL_ON_LEDGER` | tighten-only | Exit with 3 when the egress ledger of the scan is missing or was altered. |

## `[aggregate]`

Baseline and suppression files applied after analysis.

| Key | Type | Default | Environment variable | Markers | Description |
|-----|------|---------|----------------------|---------|-------------|
| `aggregate.baseline_file` | str | `".codekavach/baseline.json"` | `CODEKAVACH_AGGREGATE__BASELINE_FILE` |  | Baseline of accepted findings, relative to the project root; findings in it are known and are not reviewed again. |
| `aggregate.suppressions_file` | str | `".codekavach/suppressions.yaml"` | `CODEKAVACH_AGGREGATE__SUPPRESSIONS_FILE` |  | Suppression rules, relative to the project root; every rule needs a justification. |
| `aggregate.forbid_wildcard_suppression` | bool | `false` | `CODEKAVACH_AGGREGATE__FORBID_WILDCARD_SUPPRESSION` |  | Do not honour a suppression whose rule is a pattern (`*`, `python.*`) or an inline marker that names no rule. |
| `aggregate.forbid_inline_suppression` | bool | `false` | `CODEKAVACH_AGGREGATE__FORBID_INLINE_SUPPRESSION` |  | Do not honour `codekavach:ignore` markers inside the code. |
| `aggregate.max_suppression_days` | int \| unset | unset | `CODEKAVACH_AGGREGATE__MAX_SUPPRESSION_DAYS` |  | Longest time from today a suppression may still last; one that ends later, or never, is not honoured. Unset means no limit. |
| `aggregate.forbid_project_baseline` | bool | `false` | `CODEKAVACH_AGGREGATE__FORBID_PROJECT_BASELINE` |  | Do not honour the baseline file of the project; the one an operator names with CODEKAVACH_BASELINE still counts. |

## `[secrets]`

Options of the secret scan.

| Key | Type | Default | Environment variable | Markers | Description |
|-----|------|---------|----------------------|---------|-------------|
| `secrets.history` | bool | `false` | `CODEKAVACH_SECRETS__HISTORY` |  | Also scan the added lines of past commits for credentials that were removed. |
| `secrets.history_max_commits` | int | `200` | `CODEKAVACH_SECRETS__HISTORY_MAX_COMMITS` |  | Most recent commits the history scan reads. |

## `[ingest]`

Resource guards for repository discovery.

| Key | Type | Default | Environment variable | Markers | Description |
|-----|------|---------|----------------------|---------|-------------|
| `ingest.max_file_size_bytes` | int | `5000000` | `CODEKAVACH_INGEST__MAX_FILE_SIZE_BYTES` |  | Largest single file, in bytes, that is read. |
| `ingest.max_files` | int | `50000` | `CODEKAVACH_INGEST__MAX_FILES` |  | Largest number of files that discovery returns. |
| `ingest.max_total_bytes` | int | `2000000000` | `CODEKAVACH_INGEST__MAX_TOTAL_BYTES` |  | Largest total size, in bytes, of every file discovery accepts. |
| `ingest.max_archive_ratio` | int | `100` | `CODEKAVACH_INGEST__MAX_ARCHIVE_RATIO` |  | Largest decompressed-to-compressed size ratio an archive source may have. |
| `ingest.max_depth` | int | `25` | `CODEKAVACH_INGEST__MAX_DEPTH` |  | Deepest directory, in path segments below the root, that is walked. |
| `ingest.follow_symlinks` | bool | `false` | `CODEKAVACH_INGEST__FOLLOW_SYMLINKS` | restricted | Follow symbolic links while discovering files. |
| `ingest.respect_gitignore` | bool | `true` | `CODEKAVACH_INGEST__RESPECT_GITIGNORE` |  | Skip files that a .gitignore in the tree ignores. |
| `ingest.excludes` | list[str] | see note 1 | `CODEKAVACH_INGEST__EXCLUDES` | union | Glob patterns excluded from discovery in addition to .gitignore. |
| `ingest.legacy_encoding` | str | `"cp1252"` | `CODEKAVACH_INGEST__LEGACY_ENCODING` |  | Fallback text encoding tried after UTF-8 and UTF-16 fail to decode a file. |

Defaults too long for the table:

1. `ingest.excludes`: `["node_modules", "vendor", "build", "dist", ".git", ".codekavach", "codekavach-report", "**/*.min.js"]`

## `[parsing]`

Resource guards applied while parsing.

| Key | Type | Default | Environment variable | Markers | Description |
|-----|------|---------|----------------------|---------|-------------|
| `parsing.timeout_seconds` | float | `5.0` | `CODEKAVACH_PARSING__TIMEOUT_SECONDS` |  | Per-file tree-sitter parse timeout, in seconds. |
| `parsing.max_source_bytes` | int | `2000000` | `CODEKAVACH_PARSING__MAX_SOURCE_BYTES` |  | Largest source file, in bytes, that is parsed. |
| `parsing.max_node_count` | int | `2000000` | `CODEKAVACH_PARSING__MAX_NODE_COUNT` |  | Largest number of AST nodes a parsed file may have. |

## `[taint]`

Limits of the taint engine's lowering.

| Key | Type | Default | Environment variable | Markers | Description |
|-----|------|---------|----------------------|---------|-------------|
| `taint.max_access_path` | int | `3` | `CODEKAVACH_TAINT__MAX_ACCESS_PATH` | restricted | Longest attribute or index path tracked as one place; longer paths are cut. |
| `taint.max_function_nodes` | int | `20000` | `CODEKAVACH_TAINT__MAX_FUNCTION_NODES` | restricted | Most intermediate nodes in one function; larger functions are skipped. |
| `taint.max_blocks` | int | `5000` | `CODEKAVACH_TAINT__MAX_BLOCKS` | restricted | Largest number of basic blocks in one function; larger ones are skipped. |
| `taint.timeout_seconds` | float | `10.0` | `CODEKAVACH_TAINT__TIMEOUT_SECONDS` | restricted, volatile | Time limit for lowering one file, in seconds. |
| `taint.max_path_steps` | int | `64` | `CODEKAVACH_TAINT__MAX_PATH_STEPS` | restricted | Most steps in one reported taint path; longer paths are trimmed. |
| `taint.max_paths_per_sink` | int | `10` | `CODEKAVACH_TAINT__MAX_PATHS_PER_SINK` | restricted | Most paths reported for one sink; the shortest are kept. |
| `taint.loop_iterations` | int | `3` | `CODEKAVACH_TAINT__LOOP_ITERATIONS` | restricted | Extra passes over a function with a loop before taint propagation stops. |
| `taint.max_depth` | int | `5` | `CODEKAVACH_TAINT__MAX_DEPTH` | restricted | Longest chain of calls a taint path may cross between source and sink. |
| `taint.recursion_iterations` | int | `3` | `CODEKAVACH_TAINT__RECURSION_ITERATIONS` | restricted | Passes over a recursive group of functions before its summaries are widened and marked degraded. |
| `taint.max_summarised_functions` | int | `50000` | `CODEKAVACH_TAINT__MAX_SUMMARISED_FUNCTIONS` | restricted | Most functions summarised per scan for data flow across calls; a call to a function beyond it follows unknown_callee, and the report says how many were left out. |
| `taint.unknown_callee` | propagate \| block | `"propagate"` | `CODEKAVACH_TAINT__UNKNOWN_CALLEE` | restricted | What a call to an unresolved function does with tainted arguments: 'propagate' (the result is tainted, the path is marked uncertain) or 'block' (it is clean). |
| `taint.explain` | bool | `false` | `CODEKAVACH_TAINT__EXPLAIN` | restricted | Record why each taint step was taken, for debugging a missed finding. |

## `[analysis]`

What the built-in analyses are told about the project.

| Key | Type | Default | Environment variable | Markers | Description |
|-----|------|---------|----------------------|---------|-------------|
| `analysis.authz.public_routes` | list[str] | `[]` | `CODEKAVACH_ANALYSIS__AUTHZ__PUBLIC_ROUTES` | restricted | Routes anybody may call, such as '/rates' or 'GET /catalogue/*'. |

## `[sca]`

Dependency analysis and its advisory mirror.

| Key | Type | Default | Environment variable | Markers | Description |
|-----|------|---------|----------------------|---------|-------------|
| `sca.enabled` | bool | `true` | `CODEKAVACH_SCA__ENABLED` | restricted | Inventory dependencies and match them; also needs engines.native.sca. |
| `sca.offline` | bool | `false` | `CODEKAVACH_SCA__OFFLINE` | restricted | Refuse `codekavach sca update`; the air-gapped profile sets it. |
| `sca.online_lookup` | bool | `false` | `CODEKAVACH_SCA__ONLINE_LOOKUP` | restricted | Also query OSV online for public components; internal names are never sent. |
| `sca.exploit_index` | str | `""` | `CODEKAVACH_SCA__EXPLOIT_INDEX` | restricted | Local Exploit-DB `files_exploits.csv` (or its directory); metadata only. |
| `sca.reachability` | bool | `true` | `CODEKAVACH_SCA__REACHABILITY` |  | Add the import and call-graph hint to dependency findings. |
| `sca.min_severity` | info \| low \| medium \| high \| critical | `"info"` | `CODEKAVACH_SCA__MIN_SEVERITY` | restricted | Lowest advisory severity reported; the SBOM keeps every component. |
| `sca.mirror_max_age_days` | int | `14` | `CODEKAVACH_SCA__MIRROR_MAX_AGE_DAYS` |  | Age in days past which the advisory mirror is reported as stale. |
| `sca.public_registries` | list[str] | `[]` | `CODEKAVACH_SCA__PUBLIC_REGISTRIES` | restricted | Extra hosts that serve public packages, such as a proxy of a public registry. |
| `sca.internal_scopes` | list[str] | `[]` | `CODEKAVACH_SCA__INTERNAL_SCOPES` |  | Package name prefixes treated as private, for example `@acme/`. |

## `[privacy]`

What may leave the machine.

| Key | Type | Default | Environment variable | Markers | Description |
|-----|------|---------|----------------------|---------|-------------|
| `privacy.level` | L0..L4 | `"L3"` | `CODEKAVACH_PRIVACY__LEVEL` | tighten-only | Default privacy level for every path. |
| `privacy.min_level` | L0..L4 | `"L1"` | `CODEKAVACH_PRIVACY__MIN_LEVEL` | tighten-only | Floor that no configured level may be weaker than. |
| `privacy.provider_tier_levels` | table | `{ local = "L1", private = "L2", public = "L3" }` | `CODEKAVACH_PRIVACY__PROVIDER_TIER_LEVELS` |  | Minimum privacy level per provider trust tier. |
| `privacy.paths[].pattern` | str | required |  |  | Glob relative to the project root. |
| `privacy.paths[].level` | L0..L4 \| unset | unset |  |  | Privacy level for matching files. |
| `privacy.paths[].never_send` | bool | `false` |  |  | Never prepare matching files for egress at any level. |
| `privacy.never_send` | list[str] | see note 1 | `CODEKAVACH_PRIVACY__NEVER_SEND` | union | Globs whose content is never prepared for egress at any level. |
| `privacy.domain_terms` | list[str] | `[]` | `CODEKAVACH_PRIVACY__DOMAIN_TERMS` | sensitive, union | Business words that must not appear verbatim in any payload. |
| `privacy.domain_terms_file` | path \| unset | unset | `CODEKAVACH_PRIVACY__DOMAIN_TERMS_FILE` |  | File with one domain term per line; lines starting with # are comments. |
| `privacy.public_allowlist_extra` | list[str] | `[]` | `CODEKAVACH_PRIVACY__PUBLIC_ALLOWLIST_EXTRA` | restricted | Extra identifiers kept un-pseudonymised; every entry weakens privacy. |
| `privacy.pii_locales` | list[str] | `["intl", "in"]` | `CODEKAVACH_PRIVACY__PII_LOCALES` | restricted | Personal-data formats to detect: intl (cards, addresses, IBAN, dates of birth), in (India, with passport numbers), us, uk, sg, au, ca and br (their national identifiers), and passport on its own. |
| `privacy.detect.min_confidence` | low \| medium \| high | `"low"` | `CODEKAVACH_PRIVACY__DETECT__MIN_CONFIDENCE` | restricted | Lowest detector confidence that is redacted. Low by default: a false positive costs a placeholder, a false negative leaks a credential. |
| `privacy.detect.ner` | off \| on \| required | `"off"` | `CODEKAVACH_PRIVACY__DETECT__NER` | restricted | Find names of people, organisations and places with a locally installed model (codekavach[pii]). 'on' warns and goes on when the model is missing; 'required' then sends nothing. |
| `privacy.detect.external` | list[gitleaks \| detect-secrets] | `[]` | `CODEKAVACH_PRIVACY__DETECT__EXTERNAL` | restricted | Secret scanners installed on this host to run once per scan, locally and without live validation; what they find is redacted as well. |
| `privacy.detect.external_required` | bool | `false` | `CODEKAVACH_PRIVACY__DETECT__EXTERNAL_REQUIRED` | restricted | Send nothing when an engine of privacy.detect.external is missing or fails, instead of warning and going on without it. |
| `privacy.redact.label_detail` | auto \| exact \| coarse | `"auto"` | `CODEKAVACH_PRIVACY__REDACT__LABEL_DETAIL` | restricted | Type named in a placeholder: 'exact' (razorpay_key_secret, gstin) or 'coarse' (key, identifier), which names no vendor, country or sector. 'auto' is coarse for a provider of the public tier and exact for the others. Reports show the exact type in both. |
| `privacy.vault.key_source` | keyring \| passphrase \| kms | `"keyring"` | `CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE` | restricted | Source of the vault key: OS keyring, passphrase or key-management service. |
| `privacy.vault.passphrase` | secret reference \| unset | unset | `CODEKAVACH_PRIVACY__VAULT__PASSPHRASE` | restricted | Secret reference to the passphrase; required when key_source is passphrase. |
| `privacy.vault.retention_days` | int \| unset | unset | `CODEKAVACH_PRIVACY__VAULT__RETENTION_DAYS` | restricted | Days after which a scan's mappings are removed from the vault at the start of a scan; unset keeps them. Removed mappings cannot be restored, and their payloads can no longer be checked against the vault by the egress guard. |
| `privacy.vault.kms.endpoint` | str \| unset | unset | `CODEKAVACH_PRIVACY__VAULT__KMS__ENDPOINT` | restricted | HTTPS base URL of the key-management service; required for key_source kms. |
| `privacy.vault.kms.key_id` | str \| unset | unset | `CODEKAVACH_PRIVACY__VAULT__KMS__KEY_ID` | restricted | Name of the key in the service that wraps the vault data key. |
| `privacy.vault.kms.token` | secret reference \| unset | unset | `CODEKAVACH_PRIVACY__VAULT__KMS__TOKEN` | restricted | Secret reference to the service credential; required for key_source kms. |
| `privacy.vault.kms.host_allowlist` | list[str] | `[]` | `CODEKAVACH_PRIVACY__VAULT__KMS__HOST_ALLOWLIST` | restricted | Host names the key-management client may contact. Empty refuses every host, so the source stays unusable until the endpoint's host is listed on purpose. |
| `privacy.vault.kms.timeout_seconds` | float | `5.0` | `CODEKAVACH_PRIVACY__VAULT__KMS__TIMEOUT_SECONDS` | restricted | Seconds the key-management client waits for the service. |
| `privacy.egress.max_payload_bytes` | int | `262144` | `CODEKAVACH_PRIVACY__EGRESS__MAX_PAYLOAD_BYTES` | restricted | Largest serialised request body the guard lets out, in bytes. |
| `privacy.egress.aggregation_budget_pct` | float | `100.0` | `CODEKAVACH_PRIVACY__EGRESS__AGGREGATION_BUDGET_PCT` | restricted | Share of a repository that may be disclosed across one scan, in percent. |
| `privacy.egress.lifetime_budget_pct` | float \| unset | unset | `CODEKAVACH_PRIVACY__EGRESS__LIFETIME_BUDGET_PCT` | restricted | Share of a repository that may be disclosed to one provider across every scan of the engagement (the union kept in the local exposure account), in percent. Unset applies aggregation_budget_pct to the engagement as well. |
| `privacy.egress.aggregation_scope` | scan \| engagement | `"scan"` | `CODEKAVACH_PRIVACY__EGRESS__AGGREGATION_SCOPE` | restricted | Window aggregation_budget_pct and provider_budget_pct are measured over: this scan, or every scan kept in the local exposure account. |
| `privacy.egress.aggregation_unit` | file \| symbol \| line | `"symbol"` | `CODEKAVACH_PRIVACY__EGRESS__AGGREGATION_UNIT` | restricted | What the exposure budgets count: distinct files, functions and methods, or lines. Vendored, generated and minified files count in neither numerator nor denominator. |
| `privacy.egress.provider_budget_pct` | table | `{}` | `CODEKAVACH_PRIVACY__EGRESS__PROVIDER_BUDGET_PCT` | restricted | A further ceiling per provider name, in percent of the aggregation unit, over the aggregation_scope window. |
| `privacy.egress.exposure_retention_days` | int \| unset | unset | `CODEKAVACH_PRIVACY__EGRESS__EXPOSURE_RETENTION_DAYS` | restricted | Days a scan's record is kept in the local exposure account; older records are pruned when the account is opened. Unset keeps every record. |
| `privacy.egress.rate_per_minute` | int | `60` | `CODEKAVACH_PRIVACY__EGRESS__RATE_PER_MINUTE` | restricted | Most requests the guard lets out in any one minute. |
| `privacy.egress.provider_host_allowlist` | list[str] | `[]` | `CODEKAVACH_PRIVACY__EGRESS__PROVIDER_HOST_ALLOWLIST` | restricted | Hosts a remote provider may be reached on (exact, or *.example.com for subdomains). Empty allows no remote host. |
| `privacy.egress.encrypt_at_rest` | bool | `true` | `CODEKAVACH_PRIVACY__EGRESS__ENCRYPT_AT_REST` | restricted | Encrypt the stored payloads of the egress ledger. |
| `privacy.egress.ticket_ttl_seconds` | int | `60` | `CODEKAVACH_PRIVACY__EGRESS__TICKET_TTL_SECONDS` | restricted | How long an egress ticket stays valid, in seconds. |
| `privacy.egress.scanner_timeout_seconds` | float | `5.0` | `CODEKAVACH_PRIVACY__EGRESS__SCANNER_TIMEOUT_SECONDS` | restricted | Time limit of one leak scanner; a scanner over it blocks the request. |
| `privacy.egress.proxy_url` | str \| unset | unset | `CODEKAVACH_PRIVACY__EGRESS__PROXY_URL` | restricted | An explicit proxy for remote providers: an http or https address with host and port. Ambient proxy environment variables are never read. A proxy is a party in the path: name what it may do in proxy_trust. Credentials are not accepted. |
| `privacy.egress.proxy_trust` | none \| inspect \| terminate | `"none"` | `CODEKAVACH_PRIVACY__EGRESS__PROXY_TRUST` | restricted | What the proxy may do: none tunnels the TLS connection and sees only the host; inspect and terminate declare that it can see requests, which the privacy attestation records. |
| `privacy.pseudonym.link_mode` | per_scan \| per_request \| per_engagement | `"per_scan"` | `CODEKAVACH_PRIVACY__PSEUDONYM__LINK_MODE` |  | per_scan keeps one name for an identifier across a scan; per_request renames it afresh in every request, which defeats the verdict cache and cross-slice reasoning; per_engagement keeps one name across every scan of the project (the vault's project salt), so the provider can link scans too. |
| `privacy.pseudonym.role_hints` | bool | `false` | `CODEKAVACH_PRIVACY__PSEUDONYM__ROLE_HINTS` | restricted | Append an analysis-derived role (cred, authz, sanitised, tainted, sink_arg) to a pseudonym, which tells the provider what the local analysis concluded. Leave off in a client engagement until the leakage arm has measured it. |
| `privacy.slice.default_strategy` | enclosing_function \| taint_path \| backward_slice \| sink_window | `"taint_path"` | `CODEKAVACH_PRIVACY__SLICE__DEFAULT_STRATEGY` | restricted | The richest slice a candidate may get. taint_path shows every function on the path from the source to the sink; a candidate without a recorded path falls back to its def-use slice, then to the enclosing function, then to a window around the sink. |
| `privacy.slice.max_tokens` | int | `2048` | `CODEKAVACH_PRIVACY__SLICE__MAX_TOKENS` | restricted | Token budget of one slice, estimated locally (about 3.5 characters per token). A slice that cannot fit is shrunk in a fixed order and, failing that, refused. |
| `privacy.slice.defuse_depth` | int | `20` | `CODEKAVACH_PRIVACY__SLICE__DEFUSE_DEPTH` | restricted | How many def-use steps the backward and forward strategies follow from the sink or the source. A longer chain is cut at the cap, and the slice records that it was. |
| `privacy.slice.callee_depth` | int | `1` | `CODEKAVACH_PRIVACY__SLICE__CALLEE_DEPTH` | restricted | How many function hops of a taint path beyond the candidate's own function are cut as code. Each extra function is a disclosure decision; beyond the cap the function is a signature stub. 0 sends only the candidate's function. |
| `privacy.slice.max_needs_context_rounds` | int | `2` | `CODEKAVACH_PRIVACY__SLICE__MAX_NEEDS_CONTEXT_ROUNDS` | restricted | How many times the model may ask for one more definition for a single candidate. Each round discloses more code, is counted against the aggregation budget and is recorded in the ledger. 0 turns the loop off. |
| `privacy.ir.max_facts` | int | `64` | `CODEKAVACH_PRIVACY__IR__MAX_FACTS` | restricted | Most facts in one L4 bundle. Beyond it, type facts, then guard facts, then string shapes are dropped, and the bundle records that it was truncated. |
| `privacy.ir.include_guard_facts` | bool | `true` | `CODEKAVACH_PRIVACY__IR__INCLUDE_GUARD_FACTS` | restricted | Describe the checks and branches between source and sink at L4. |
| `privacy.ir.include_type_facts` | bool | `true` | `CODEKAVACH_PRIVACY__IR__INCLUDE_TYPE_FACTS` | restricted | Describe the coarse types of values on the path at L4. |
| `privacy.ir.question_set_version` | int | `1` | `CODEKAVACH_PRIVACY__IR__QUESTION_SET_VERSION` | restricted | Version of the closed L4 question set, rendered into every L4 payload so an answer recorded under one set is never replayed against another (E27-02). |
| `privacy.literals.numeric_mode` | keep \| bucket | `"bucket"` | `CODEKAVACH_PRIVACY__LITERALS__NUMERIC_MODE` | restricted | bucket replaces a number that is not security evidence by a stand-in of the same size written with ones (50000 as 11111); keep sends numbers as written. A finding whose evidence is a business threshold cannot be judged by the model in bucket mode. |
| `privacy.literals.keep_numbers` | list[int] | `[]` | `CODEKAVACH_PRIVACY__LITERALS__KEEP_NUMBERS` | restricted, union | Numbers always kept as written, beside the built-in list of public security values. |
| `privacy.literals.enum_mode` | keep \| pseudonymise | `"pseudonymise"` | `CODEKAVACH_PRIVACY__LITERALS__ENUM_MODE` | restricted | pseudonymise turns an enumeration-like string (SUPER_ADMIN) into a const token, so comparisons survive and the vocabulary does not; keep sends it as written. |
| `privacy.literals.security_vocabulary_keeplist` | bool | `false` | `CODEKAVACH_PRIVACY__LITERALS__SECURITY_VOCABULARY_KEEPLIST` | restricted | Keep the generic security words admin, owner, tenant, role, user, guest, read, write and delete in clear inside enumeration strings. A deliberate, logged disclosure that the attestation states. |
| `privacy.perturb.normalise_layout` | bool | `false` | `CODEKAVACH_PRIVACY__PERTURB__NORMALISE_LAYOUT` |  | Re-indent and strip trailing space. Blank lines and the style of quotes stay, because line numbers and the syntax depend on them. |
| `privacy.perturb.reorder_independent_statements` | bool | `false` | `CODEKAVACH_PRIVACY__PERTURB__REORDER_INDEPENDENT_STATEMENTS` |  | Swap adjacent independent simple stores off the finding's path (Python, JavaScript, TypeScript, Java, C#, Go, C, C++). |
| `privacy.perturb.elide_dead_context` | bool | `false` | `CODEKAVACH_PRIVACY__PERTURB__ELIDE_DEAD_CONTEXT` |  | Take out stores that nothing reads, off the finding's path (Python, JavaScript, TypeScript, Java, C#, Go, C, C++). |
| `privacy.perturb.inline_neutral_helpers` | bool | `false` | `CODEKAVACH_PRIVACY__PERTURB__INLINE_NEUTRAL_HELPERS` |  | Inline small pure helpers that are called once (Python, JavaScript, TypeScript, Java, C#, Go). |
| `privacy.perturb.outline_neutral_blocks` | bool | `false` | `CODEKAVACH_PRIVACY__PERTURB__OUTLINE_NEUTRAL_BLOCKS` |  | Move a neutral run of statements into a generated helper (Python, JavaScript, TypeScript, Java, C#, Go). |
| `privacy.domain_miner.enabled` | bool | `true` | `CODEKAVACH_PRIVACY__DOMAIN_MINER__ENABLED` | restricted | Find the words that are common in this code and rare in general code. When false, nothing is suggested or applied. |
| `privacy.domain_miner.apply` | off \| guard \| redact | `"redact"` | `CODEKAVACH_PRIVACY__DOMAIN_MINER__APPLY` | restricted | What a scan does with the words it finds: redact replaces them before anything is sent, guard refuses a request that contains one, off leaves them to your review. |
| `privacy.domain_miner.min_score` | float | `0.35` | `CODEKAVACH_PRIVACY__DOMAIN_MINER__MIN_SCORE` | restricted | Lowest normalised score a mined term needs to be used. |
| `privacy.domain_miner.max_terms` | int | `500` | `CODEKAVACH_PRIVACY__DOMAIN_MINER__MAX_TERMS` | restricted | Most mined terms used. |
| `privacy.structured.enabled` | bool | `true` | `CODEKAVACH_PRIVACY__STRUCTURED__ENABLED` |  | Show the model findings in YAML, JSON, TOML, XML and properties files, Dockerfiles, Terraform and SQL. At L2 and L3 only the public words of the format stay; every key, name and value of yours is replaced. Off: no such file is sent at any level. |

Defaults too long for the table:

1. `privacy.never_send`: `["**/.env", "**/.env.*", "**/*.pem", "**/*.key", "**/*.p12", "**/*.pfx", "**/*.jks", "**/id_rsa*", "**/id_ed25519*"]`

## `[llm]`

Language models and their providers.

| Key | Type | Default | Environment variable | Markers | Description |
|-----|------|---------|----------------------|---------|-------------|
| `llm.enabled` | bool | `true` | `CODEKAVACH_LLM__ENABLED` | tighten-only | False runs deterministic engines only; nothing leaves. |
| `llm.default_provider` | str | `"auto"` | `CODEKAVACH_LLM__DEFAULT_PROVIDER` |  | A provider id, or auto to pick the first usable one. |
| `llm.model` | str \| unset | unset | `CODEKAVACH_LLM__MODEL` |  | Overrides the model of the selected provider for this run. |
| `llm.local_provider` | str \| unset | unset | `CODEKAVACH_LLM__LOCAL_PROVIDER` | restricted | A provider on this machine or your own network that reviews the findings no hosted one may see: those whose level is L0. It needs trust_tier local and an address that is loopback, or private and on privacy.egress.provider_host_allowlist. Unset, L0 findings are not shown to any model. |
| `llm.routing` | by_level \| local_first | `"by_level"` | `CODEKAVACH_LLM__ROUTING` | restricted | With local_provider set: by_level sends it the L0 findings only; local_first asks it about L1 to L3 findings too, and the default provider only where it could not decide. |
| `llm.allow_remote` | bool | `true` | `CODEKAVACH_LLM__ALLOW_REMOTE` | tighten-only | False forbids every provider that is remote. |
| `llm.allow_command_providers` | bool | `false` | `CODEKAVACH_LLM__ALLOW_COMMAND_PROVIDERS` | restricted, tighten-only | Accept providers of kind cli-bridge, which run a program on this machine. CodeKavach cannot see what such a program sends, nor where; restricted and tighten-only. |
| `llm.require_zero_retention` | bool | `false` | `CODEKAVACH_LLM__REQUIRE_ZERO_RETENTION` | restricted, tighten-only | True forbids every hosted provider not declared zero_retention; restricted and tighten-only. |
| `llm.provider_terms_file` | path \| unset | unset | `CODEKAVACH_LLM__PROVIDER_TERMS_FILE` | restricted, volatile | Your own record of providers' retention and training terms (YAML, absolute path); its entries replace the shipped ones in every place that describes a provider. |
| `llm.tasks` | list[triage \| discover \| explain \| remediate \| classify \| summarise \| authz] | `["triage", "explain", "remediate", "summarise"]` | `CODEKAVACH_LLM__TASKS` | tighten-only | LLM tasks to run. discover, classify and authz are opt-in: adding them changes the cost and what is sent. discover also shows the model functions no rule flagged (discovery_limit); authz also asks about routes whose guard is unclear, in stand-ins (authz_groups). |
| `llm.task_shares` | table | `{ discover = 0.25, authz = 0.25 }` | `CODEKAVACH_LLM__TASK_SHARES` |  | Largest share of the reviewed candidates for which each follow-up task may run (0 to 1; a task not listed may run for all). Triage is never limited, so a large discovery run cannot starve it. For functions no rule flagged, the share of discover is of llm.defence.max_candidates_per_scan, and so is that of authz for routers. |
| `llm.discovery_limit` | int | `20` | `CODEKAVACH_LLM__DISCOVERY_LIMIT` | tighten-only | With the discover task on, how many functions that no rule flagged the model may look at in one scan: reachable from an entry point, the most exposed first; 0 for none. Each is code that a scan without the task does not send. |
| `llm.authz_groups` | int | `10` | `CODEKAVACH_LLM__AUTHZ_GROUPS` | tighten-only | With the authz task on, about how many routers the model may be asked in one scan, one request each; 0 for none. It is shown a table of the routes for which the access-control analysis found no guard it could verify: stand-ins, HTTP methods and fixed words, never a route, a name or a line of code. |
| `llm.discovery_verify` | bool | `true` | `CODEKAVACH_LLM__DISCOVERY_VERIFY` |  | Ask once more about each issue the discover task suggests in those functions, and say in the report whether it was confirmed; at most discovery_limit further requests, with the same payload. |
| `llm.temperature` | float \| unset | unset | `CODEKAVACH_LLM__TEMPERATURE` |  | Sampling temperature, 0.0 to 2.0; unset sends none to a hosted provider, because current reasoning models refuse a request that carries one. |
| `llm.max_output_tokens` | int | `8192` | `CODEKAVACH_LLM__MAX_OUTPUT_TOKENS` |  | Maximum output tokens per request, hidden reasoning included; an answer cut off at this limit is asked once more with twice the room. |
| `llm.structured_output` | auto \| json_schema \| tool \| forced_tool \| json_object \| prompt | `"auto"` | `CODEKAVACH_LLM__STRUCTURED_OUTPUT` |  | How the shape of the answer is asked for: json_schema, tool, forced_tool, json_object or prompt; auto uses the strongest mode of the provider and steps down when a model refuses it. A mode set here or in options.structured_mode is kept. |
| `llm.reasoning_effort` | none \| minimal \| low \| medium \| high \| xhigh \| max \| unset | unset | `CODEKAVACH_LLM__REASONING_EFFORT` |  | How much a reasoning model may think: none, minimal, low, medium, high, xhigh or max; unset leaves the vendor's default. |
| `llm.timeout_seconds` | int | `120` | `CODEKAVACH_LLM__TIMEOUT_SECONDS` | volatile | Timeout of one request in seconds. |
| `llm.max_retries` | int | `2` | `CODEKAVACH_LLM__MAX_RETRIES` | volatile | Retries of a failed request. |
| `llm.max_repair_attempts` | int | `1` | `CODEKAVACH_LLM__MAX_REPAIR_ATTEMPTS` | volatile | Times an answer that fails to parse or validate is asked again. |
| `llm.consensus` | int | `1` | `CODEKAVACH_LLM__CONSENSUS` |  | Answers each model gives about a candidate; the majority decides. |
| `llm.consensus_models` | list[str] | `[]` | `CODEKAVACH_LLM__CONSENSUS_MODELS` | restricted | Up to three more provider ids whose models judge each finding too. Every one of them receives the payload, prepared at the strictest level that any of them needs. Models that contradict each other leave the finding undecided, with every answer shown. |
| `llm.consensus_tie` | abstain \| keep_candidate | `"abstain"` | `CODEKAVACH_LLM__CONSENSUS_TIE` |  | What a tied vote means: abstain leaves the finding undecided for a person, keep_candidate keeps it vulnerable with low confidence. The finding is reported either way. |
| `llm.verify` | off \| auto | `"auto"` | `CODEKAVACH_LLM__VERIFY` | tighten-only | auto asks once more, from the other side, when the model dismisses a finding of medium or higher severity or a complete taint path, or answers with low confidence. The same payload is sent again, so no further code is disclosed; off never asks. |
| `llm.verify_share` | float | `0.5` | `CODEKAVACH_LLM__VERIFY_SHARE` | tighten-only | Largest share of the reviewed candidates that may get a second look, 0 to 1. |
| `llm.prompt_version` | str \| unset | unset | `CODEKAVACH_LLM__PROMPT_VERSION` |  | Pins every task's prompt template to this version (for example v1) to reproduce an earlier run; unset uses each task's current version. |
| `llm.few_shot` | bool | `true` | `CODEKAVACH_LLM__FEW_SHOT` |  | Adds synthetic worked examples for the rule's CWE family to each prompt. |
| `llm.few_shot_examples` | int | `2` | `CODEKAVACH_LLM__FEW_SHOT_EXAMPLES` |  | Worked examples per prompt when few_shot is on, 0 to 5. |
| `llm.review_mode` | combined \| separate \| auto | `"combined"` | `CODEKAVACH_LLM__REVIEW_MODE` |  | combined asks triage, impact and fix in one request per candidate; separate asks triage, explain and remediate apart; auto is combined for providers marked serial. |
| `llm.review_limit` | int \| unset | unset | `CODEKAVACH_LLM__REVIEW_LIMIT` |  | Review only the N most severe candidates; 0 reviews all. Unset uses the provider's review_limit option, and without one every candidate is reviewed. |
| `llm.review_only` | list[str] | `[]` | `CODEKAVACH_LLM__REVIEW_ONLY` |  | Finding fingerprints; when set, only those candidates are reviewed (the on-demand review of one finding). |
| `llm.cache` | bool | `true` | `CODEKAVACH_LLM__CACHE` | volatile | Cache responses keyed on the payload hash. |
| `llm.cache_ttl_days` | int | `30` | `CODEKAVACH_LLM__CACHE_TTL_DAYS` | volatile | Days a cached response is kept; an older one is deleted and asked again. |
| `llm.budget.max_requests` | int \| unset | unset | `CODEKAVACH_LLM__BUDGET__MAX_REQUESTS` | tighten-only | Maximum LLM requests. |
| `llm.budget.max_total_input_tokens` | int \| unset | unset | `CODEKAVACH_LLM__BUDGET__MAX_TOTAL_INPUT_TOKENS` | tighten-only | Maximum input tokens across all requests. |
| `llm.budget.max_total_output_tokens` | int \| unset | unset | `CODEKAVACH_LLM__BUDGET__MAX_TOTAL_OUTPUT_TOKENS` | tighten-only | Maximum output tokens across all requests. |
| `llm.budget.max_cost_usd` | float \| unset | unset | `CODEKAVACH_LLM__BUDGET__MAX_COST_USD` | tighten-only | Maximum estimated cost in US dollars. |
| `llm.budget.max_cost_usd_per_day` | float \| unset | unset | `CODEKAVACH_LLM__BUDGET__MAX_COST_USD_PER_DAY` | tighten-only | Maximum estimated cost in US dollars across the scans of one UTC day. |
| `llm.defence.datamark` | bool | `false` | `CODEKAVACH_LLM__DEFENCE__DATAMARK` | restricted, tighten-only | Prefix every line of extra context and earlier answers with a per-request mark; the payload itself is never changed. |
| `llm.defence.canary` | bool | `true` | `CODEKAVACH_LLM__DEFENCE__CANARY` | restricted, tighten-only | Put a per-request canary in the prompt and discard an answer that repeats it. |
| `llm.defence.canary_fail_closed` | bool | `true` | `CODEKAVACH_LLM__DEFENCE__CANARY_FAIL_CLOSED` | restricted, tighten-only | Stop every further model call in the scan once a canary has leaked. |
| `llm.defence.injection_finding` | bool | `true` | `CODEKAVACH_LLM__DEFENCE__INJECTION_FINDING` | restricted, tighten-only | Report text in the repository that addresses a language model as a finding. |
| `llm.defence.dismissal_requires_citation` | bool | `true` | `CODEKAVACH_LLM__DEFENCE__DISMISSAL_REQUIRES_CITATION` | restricted, tighten-only | Ignore a model's dismissal of a high-confidence deterministic finding when the answer cites no line. |
| `llm.defence.max_candidates_per_scan` | int | `500` | `CODEKAVACH_LLM__DEFENCE__MAX_CANDIDATES_PER_SCAN` | restricted, tighten-only | The most candidates the model reviews in one scan, most severe first. |
| `llm.defence.max_payload_lines` | int | `400` | `CODEKAVACH_LLM__DEFENCE__MAX_PAYLOAD_LINES` | restricted, tighten-only | The most lines one payload may have; a longer payload is not sent. |
| `llm.defence.instruction_globs` | list[str] | see note 1 | `CODEKAVACH_LLM__DEFENCE__INSTRUCTION_GLOBS` | restricted, tighten-only | Files that coding agents read as instructions; checked for text addressed to a model even though they are not source files. |
| `llm.providers.*.kind` | ProviderKind | required |  | restricted | Adapter kind. |
| `llm.providers.*.preset` | str \| unset | unset |  | restricted | Named preset that fills base_url, model, key reference and options. |
| `llm.providers.*.enabled` | bool | `true` |  | restricted | Whether the provider may be selected. |
| `llm.providers.*.model` | str \| unset | unset |  | restricted | Model identifier sent to the provider. |
| `llm.providers.*.base_url` | url \| unset | unset |  | restricted | Endpoint URL; where payloads and the API key are sent. |
| `llm.providers.*.allow_insecure_http` | bool | `false` |  | restricted | Accept plain http to a host on your own network. It also needs the host on privacy.egress.provider_host_allowlist and trust_tier private or local, and it never reaches a public address. |
| `llm.providers.*.api_key` | secret reference \| unset | unset |  | restricted | Secret reference to the API key. |
| `llm.providers.*.adapter` | str \| unset | unset |  | restricted | Name of the adapter plugin that builds the requests (custom). Its distribution has to be listed in plugins.allow_distributions, because it is given the API key. |
| `llm.providers.*.trust_tier` | local \| private \| public \| unset | unset |  | restricted | Trust tier; derived from the kind and host when unset. |
| `llm.providers.*.zero_retention` | bool | `false` |  | restricted | Your contract with this provider keeps none of the requests sent to it; set only after checking the contract. Read by llm.require_zero_retention. |
| `llm.providers.*.terms.operator` | str | required |  | restricted | Who runs the service, as reports name it. |
| `llm.providers.*.terms.hosting` | offline \| self \| vendor \| aggregator \| depends | required |  | restricted | Who holds the payloads; an aggregator passes them on to another vendor. |
| `llm.providers.*.terms.hosts` | list[str] | `[]` |  | restricted | Hosts the entry applies to (terms file only). |
| `llm.providers.*.terms.retention_days` | int \| depends \| unknown | `"unknown"` |  | restricted | Days that requests and answers are kept. |
| `llm.providers.*.terms.training` | no \| depends \| unknown | `"unknown"` |  | restricted | Whether the provider trains on what it is sent. |
| `llm.providers.*.terms.zero_retention` | agreement \| self-service \| depends \| not-found \| unknown | `"unknown"` |  | restricted | How zero retention can be had. |
| `llm.providers.*.terms.zero_retention_exclusions` | list[str] | `[]` |  | restricted | What a zero-retention agreement does not cover. |
| `llm.providers.*.terms.note` | str | `""` |  | restricted | One further sentence. |
| `llm.providers.*.terms.docs_url` | str \| unset | unset |  | restricted | The page the facts were read from (https). |
| `llm.providers.*.terms.checked` | date \| unset | unset |  | restricted | The day the page was read; needed to state any fact. |
| `llm.providers.*.identity.method` | service_account \| metadata_server \| client_secret \| workload_identity \| assume_role \| sso \| instance_role | required |  | restricted | How to sign in: service_account or metadata_server (vertex), client_secret or workload_identity (azure-openai), assume_role, sso or instance_role (bedrock). |
| `llm.providers.*.identity.tenant_id` | str \| unset | unset |  | restricted | Entra tenant (client_secret, workload_identity). |
| `llm.providers.*.identity.client_id` | str \| unset | unset |  | restricted | Application id (client_secret, workload_identity). |
| `llm.providers.*.identity.role_arn` | str \| unset | unset |  | restricted | Role to assume (assume_role). |
| `llm.providers.*.region` | str \| unset | unset |  | restricted | Cloud region (bedrock). |
| `llm.providers.*.aws_profile` | str \| unset | unset |  | restricted | AWS profile whose access keys sign the request (bedrock); unset reads the AWS_* variables. |
| `llm.providers.*.azure_deployment` | str \| unset | unset |  | restricted | Deployment name (azure-openai). |
| `llm.providers.*.api_version` | str \| unset | unset |  | restricted | API version (azure-openai). |
| `llm.providers.*.cassette_dir` | path \| unset | unset |  | restricted | Directory of recorded responses (replay). |
| `llm.providers.*.command` | list[str] \| unset | unset |  | restricted | Program and arguments to run (cli-bridge): an absolute path or a name on PATH, then one string per argument; {model} stands for the model. No shell reads it. |
| `llm.providers.*.command_allow_env` | list[str] | `[]` |  | restricted | Variables of CodeKavach's environment that the command may see besides PATH, the locale and the time zone (cli-bridge). The variables of CodeKavach, those that hold a secret of its vault or integrations, and the tokens of code hosts are refused. |
| `llm.providers.*.price_input_per_mtok` | float \| unset | unset |  | restricted | Your price for a million input tokens in US dollars; needed for cost limits. |
| `llm.providers.*.price_output_per_mtok` | float \| unset | unset |  | restricted | Your price for a million output tokens in US dollars; needed for cost limits. |
| `llm.providers.*.options` | table | `{}` |  | restricted | Adapter-specific options. |

Defaults too long for the table:

1. `llm.defence.instruction_globs`: `["AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".windsurfrules", ".clinerules", ".github/copilot-instructions.md", ".cursor/rules/*"]`

## `[risk]`

How findings are rated, and the client's asset profile.

| Key | Type | Default | Environment variable | Markers | Description |
|-----|------|---------|----------------------|---------|-------------|
| `risk.cvss.emit_v31` | bool | `true` | `CODEKAVACH_RISK__CVSS__EMIT_V31` |  | Also write the CVSS v3.1 vector and score on each finding. |
| `risk.severity.source` | cvss4 \| owasp \| strictest | `"cvss4"` | `CODEKAVACH_RISK__SEVERITY__SOURCE` | restricted | Which rating sets the severity: the CVSS v4.0 score, the OWASP risk rating or the higher of the two. |
| `risk.severity.bands[].severity` | critical \| high \| medium \| low \| info | required |  | restricted | The severity of the band. |
| `risk.severity.bands[].min_score` | float | required |  | restricted | Lowest CVSS score of the band. |
| `risk.severity.downgrade_test_code` | bool | `true` | `CODEKAVACH_RISK__SEVERITY__DOWNGRADE_TEST_CODE` | restricted | Lower findings in test code by one severity step. |
| `risk.exploit.snapshot_dir` | path \| unset | unset | `CODEKAVACH_RISK__EXPLOIT__SNAPSHOT_DIR` | restricted | Directory of dated KEV, EPSS and LEV files with a PROVENANCE.yaml. |
| `risk.exploit.max_snapshot_age_days` | int | `30` | `CODEKAVACH_RISK__EXPLOIT__MAX_SNAPSHOT_AGE_DAYS` |  | Age in days past which the snapshot is reported as stale. |
| `risk.posture.weights` | table | `{}` | `CODEKAVACH_RISK__POSTURE__WEIGHTS` | restricted | Points per finding by severity in the posture score of the report; a severity that is not named keeps its default of 40, 15, 5, 1 or 0. No weight may be higher than that of the severity above it. |
| `risk.confidence.llm_weight` | float | `0.4` | `CODEKAVACH_RISK__CONFIDENCE__LLM_WEIGHT` |  | Share of the model's verdict in the confidence score, 0 to 0.5; 0 ignores the model. A verdict never moves confidence by more than one band. |
| `risk.taxonomy.owasp_edition` | 2021 \| 2025 | `"2025"` | `CODEKAVACH_RISK__TAXONOMY__OWASP_EDITION` |  | Edition of the OWASP Top 10 whose categories findings carry. The 2021 edition is for clients whose policy or earlier reports refer to it. |
| `risk.taxonomy.cwe_top25_edition` | 2024 \| 2025 \| 2026 | `"2026"` | `CODEKAVACH_RISK__TAXONOMY__CWE_TOP25_EDITION` |  | Edition of the CWE Top 25 whose ranks findings carry. |
| `risk.assets[].path_glob` | str | required |  | sensitive | Repository-relative glob, for example api/**. |
| `risk.assets[].criticality` | low \| medium \| high \| critical | required |  | sensitive | How much the paths matter to the client. |
| `risk.assets[].data_classes` | list[str] | `[]` |  | sensitive | Kinds of protected data the paths handle, for example pii or payments; naming one raises the non-compliance and privacy factors of the OWASP business impact. |

## `[reporting]`

Which reports are written and how.

| Key | Type | Default | Environment variable | Markers | Description |
|-----|------|---------|----------------------|---------|-------------|
| `reporting.formats` | list[ReportFormat] | `["html", "sarif", "json"]` | `CODEKAVACH_REPORTING__FORMATS` |  | Report formats to write. annex is the compliance annex on its own; delta compares with the scan that reporting.delta.previous_scan names. |
| `reporting.output_dir` | path | `"codekavach-report"` | `CODEKAVACH_REPORTING__OUTPUT_DIR` | volatile | Directory for reports, relative to the project root. |
| `reporting.title` | str \| unset | unset | `CODEKAVACH_REPORTING__TITLE` |  | Report title; defaults to 'Secure Source Code Review: <project name>'. |
| `reporting.classification` | str | `"Confidential"` | `CODEKAVACH_REPORTING__CLASSIFICATION` |  | Classification printed in header and footer. |
| `reporting.auditor` | str \| unset | unset | `CODEKAVACH_REPORTING__AUDITOR` |  | Reviewing person or firm, for document control. |
| `reporting.logo` | path \| unset | unset | `CODEKAVACH_REPORTING__LOGO` |  | PNG or SVG image for the cover. |
| `reporting.theme` | str | `"codekavach"` | `CODEKAVACH_REPORTING__THEME` |  | Report theme: a built-in name (codekavach, high-contrast) or a path to a TOML theme file inside the project or the template directory. |
| `reporting.chart_style` | colour \| monochrome | `"colour"` | `CODEKAVACH_REPORTING__CHART_STYLE` |  | Chart palette: colour, or monochrome for print and fax-quality copies. |
| `reporting.template_dir` | path \| unset | unset | `CODEKAVACH_REPORTING__TEMPLATE_DIR` | restricted | Override directory for report templates. |
| `reporting.min_severity` | info \| low \| medium \| high \| critical | `"info"` | `CODEKAVACH_REPORTING__MIN_SEVERITY` |  | Findings below this are summarised, not detailed. |
| `reporting.include_secure_examples` | bool | `true` | `CODEKAVACH_REPORTING__INCLUDE_SECURE_EXAMPLES` |  | Show CodeKavach's secure code example for each weakness class. |
| `reporting.profile` | full \| lean \| assurance \| cert_in \| executive \| compliance | `"full"` | `CODEKAVACH_REPORTING__PROFILE` |  | Which sections the report carries: full, lean (summary and findings), assurance (no roadmap), cert_in (needs document control, the compliance annex and the integrity manifest), executive (summary, roadmap and attestation, without the details of each finding) or compliance (scope, method, summary, attestation and annex). Findings are never filtered by the profile. |
| `reporting.snippet_context_lines` | int | `3` | `CODEKAVACH_REPORTING__SNIPPET_CONTEXT_LINES` |  | Lines shown around each evidence line. |
| `reporting.include_privacy_attestation` | bool | `true` | `CODEKAVACH_REPORTING__INCLUDE_PRIVACY_ATTESTATION` |  | Include the section showing what left the environment. |
| `reporting.compliance` | list[ComplianceFramework] | `["owasp-top10", "cwe-top25", "pci-dss", "iso27001", "nist-ssdf"]` | `CODEKAVACH_REPORTING__COMPLIANCE` |  | Compliance frameworks shown with each finding and in the annex: owasp-top10, owasp-asvs, cwe-top25, capec, pci-dss, iso27001, nist-ssdf; the lists of weaknesses owasp-api-top10, owasp-masvs, owasp-mobile-top10, owasp-cicd-top10, owasp-llm-top10, owasp-bla-top10, owasp-wstg, owasp-proactive-controls, sei-cert, cwe-1400, cwe-kev-top10, opencre; and rbi, rbi-itgrca, sebi, cert-in, dpdp, nist-800-53, soc2, cis-controls, gdpr, dora, nis2, mas-trm, nydfs, which are draft mappings, shown by title without a clause number. |
| `reporting.sarif.max_results` | int | `25000` | `CODEKAVACH_REPORTING__SARIF__MAX_RESULTS` |  | Most results in one run; GitHub accepts at most 25,000. |
| `reporting.sarif.keep_top` | int | `5000` | `CODEKAVACH_REPORTING__SARIF__KEEP_TOP` |  | Results kept, highest ranked first; GitHub keeps the top 5,000 of a run. |
| `reporting.sarif.include_snippets` | bool | `true` | `CODEKAVACH_REPORTING__SARIF__INCLUDE_SNIPPETS` |  | Write the masked evidence lines as region.snippet.text. |
| `reporting.csv.bom` | bool | `false` | `CODEKAVACH_REPORTING__CSV__BOM` |  | Start the file with a UTF-8 BOM for Excel. |
| `reporting.csv.columns` | list[str] | see note 1 | `CODEKAVACH_REPORTING__CSV__COLUMNS` |  | CSV columns in order; a subset or reordering of the documented set. |
| `reporting.xlsx.tracker_columns` | list[str] | `["owner", "due_date", "target_sprint", "notes"]` | `CODEKAVACH_REPORTING__XLSX__TRACKER_COLUMNS` |  | Writable columns added to the Findings sheet for a tracking team. |
| `reporting.xlsx.include_compliance_sheet` | bool | `true` | `CODEKAVACH_REPORTING__XLSX__INCLUDE_COMPLIANCE_SHEET` |  | Write the Compliance sheet of clauses and findings. |
| `reporting.markdown.max_bytes` | int | `60000` | `CODEKAVACH_REPORTING__MARKDOWN__MAX_BYTES` |  | Byte cap of the summary: below the 65,536-character pull-request comment limit and the one-mebibyte job summary limit. |
| `reporting.html.max_bytes` | int | `50000000` | `CODEKAVACH_REPORTING__HTML__MAX_BYTES` |  | Byte cap of the HTML report. Over it, snippet context, flow notes and secure examples are dropped in that order, each recorded as a limitation; a finding is never dropped, and the render fails only if the cap is still exceeded. |
| `reporting.pdf.tagged` | bool | `true` | `CODEKAVACH_REPORTING__PDF__TAGGED` |  | Ask the PDF engine for tagged, accessible output (PDF/UA-1). When the installed engine cannot produce it, the PDF is written untagged and the report says so. |
| `reporting.pdf.page_size` | A4 \| Letter | `"A4"` | `CODEKAVACH_REPORTING__PDF__PAGE_SIZE` |  | Paper size of the PDF. |
| `reporting.docx.template` | path \| unset | unset | `CODEKAVACH_REPORTING__DOCX__TEMPLATE` | restricted | Client Word template (.docx) filled through the optional report-docx-template extra; unset builds the document programmatically. |
| `reporting.docx.template_fallback` | bool | `false` | `CODEKAVACH_REPORTING__DOCX__TEMPLATE_FALLBACK` |  | Build the document programmatically when the template extra is not installed, instead of failing the docx format. |
| `reporting.docx.include_toc_field` | bool | `true` | `CODEKAVACH_REPORTING__DOCX__INCLUDE_TOC_FIELD` |  | Insert a table-of-contents field that Word fills when the document opens. |
| `reporting.annex.standalone` | bool | `false` | `CODEKAVACH_REPORTING__ANNEX__STANDALONE` |  | Also write the annex as its own document beside the report. |
| `reporting.annex.frameworks` | list[ComplianceFramework] | `[]` | `CODEKAVACH_REPORTING__ANNEX__FRAMEWORKS` |  | Frameworks the annex covers; empty uses reporting.compliance. |
| `reporting.narrative.mode` | template \| llm_assisted | `"template"` | `CODEKAVACH_REPORTING__NARRATIVE__MODE` |  | template composes every sentence locally with no model; llm_assisted also asks the summarise task for an executive summary of code-free counts, sent through the egress guard and ledger, and keeps the template summary when the answer fails a check. |
| `reporting.narrative.max_words` | int | `250` | `CODEKAVACH_REPORTING__NARRATIVE__MAX_WORDS` |  | Longest model-assisted executive summary, in words, before it is rejected. |
| `reporting.narrative.include_maturity` | bool | `true` | `CODEKAVACH_REPORTING__NARRATIVE__INCLUDE_MATURITY` |  | Include the security-maturity table in the executive summary. |
| `reporting.narrative.sla_days` | table | `{}` | `CODEKAVACH_REPORTING__NARRATIVE__SLA_DAYS` |  | Days to fix by severity under the client's SLA; empty leaves the SLA column out of the roadmap rather than showing a default. |
| `reporting.delta.previous_scan` | str \| unset | unset | `CODEKAVACH_REPORTING__DELTA__PREVIOUS_SCAN` | volatile | Scan id of the earlier scan the delta compares against; --baseline overrides it. |
| `reporting.integrity.write_manifest` | bool | `true` | `CODEKAVACH_REPORTING__INTEGRITY__WRITE_MANIFEST` |  | Write report.manifest.json and SHA256SUMS over every rendered file. |
| `reporting.integrity.signing_key_ref` | secret reference \| unset | unset | `CODEKAVACH_REPORTING__INTEGRITY__SIGNING_KEY_REF` | restricted | Secret reference to the Ed25519 private key (PEM PKCS#8, no passphrase) that signs the integrity manifest and the privacy attestation; a server without one uses a key it made for itself. |
| `reporting.integrity.sign_pdf` | bool | `false` | `CODEKAVACH_REPORTING__INTEGRITY__SIGN_PDF` | restricted | Sign the PDF report with the certificate of certificate_ref, through the optional report-signing extra. No time-stamping service is asked. |
| `reporting.integrity.certificate_ref` | secret reference \| unset | unset | `CODEKAVACH_REPORTING__INTEGRITY__CERTIFICATE_REF` | restricted | Secret reference to the PKCS#12 file with the signing key and its certificate: file:/path/signer.p12, or an environment variable or keyring entry that holds the file in Base64. |
| `reporting.integrity.certificate_passphrase_ref` | secret reference \| unset | unset | `CODEKAVACH_REPORTING__INTEGRITY__CERTIFICATE_PASSPHRASE_REF` | restricted | Secret reference to the passphrase of certificate_ref, when it has one. |

Defaults too long for the table:

1. `reporting.csv.columns`: `["report_id", "title", "severity", "confidence", "status", "cwe", "cwe_name", "owasp", "asvs", "cvss4_vector", "cvss4_score", "cvss4_nomenclature", "cvss31_vector", "epss", "kev", "ssvc_decision", "file", "start_line", "symbol", "component", "language", "detected_by", "first_seen_scan", "fingerprint", "compliance", "recommendation_short_term", "recommendation_long_term", "scan_id", "change", "decision", "decision_reason", "decision_approved_by", "decision_expires", "gate_mode", "gate_reason"]`

## `[engines]`

Which analysers run and how.

| Key | Type | Default | Environment variable | Markers | Description |
|-----|------|---------|----------------------|---------|-------------|
| `engines.enabled` | list[str] | `[]` | `CODEKAVACH_ENGINES__ENABLED` |  | External engine ids to run; empty means every installed engine applicable to the detected languages. |
| `engines.disabled` | list[str] | `[]` | `CODEKAVACH_ENGINES__DISABLED` |  | External engine ids that are not run. |
| `engines.timeout_seconds` | int | `600` | `CODEKAVACH_ENGINES__TIMEOUT_SECONDS` | volatile | Time limit per engine in seconds. |
| `engines.rule_packs` | list[str] | `["default"]` | `CODEKAVACH_ENGINES__RULE_PACKS` | restricted | Native rule packs from rules/; the taint analysis reads its sources and sinks from them too. |
| `engines.rule_paths` | list[path] | `[]` | `CODEKAVACH_ENGINES__RULE_PATHS` | restricted | Extra directories of native YAML rules. Their catalogues can also name sanitisers, which end a data flow. |
| `engines.allow_build` | bool | `false` | `CODEKAVACH_ENGINES__ALLOW_BUILD` | restricted | Let build-tier engines (SpotBugs, the .NET analysers) run; off means no build command or bytecode analyser runs. |
| `engines.native.rules` | bool | `true` | `CODEKAVACH_ENGINES__NATIVE__RULES` | restricted | Native pattern rules. |
| `engines.native.taint` | bool | `true` | `CODEKAVACH_ENGINES__NATIVE__TAINT` | restricted | Native taint analysis. |
| `engines.native.authz` | bool | `true` | `CODEKAVACH_ENGINES__NATIVE__AUTHZ` | restricted | Native access-control analysis: routes, guards and owner checks. |
| `engines.native.secrets` | bool | `true` | `CODEKAVACH_ENGINES__NATIVE__SECRETS` | restricted | Native secret detection. |
| `engines.native.sca` | bool | `true` | `CODEKAVACH_ENGINES__NATIVE__SCA` | restricted | Native software composition analysis. |
| `engines.native.iac` | bool | `true` | `CODEKAVACH_ENGINES__NATIVE__IAC` | restricted | Native infrastructure-as-code checks. |
| `engines.options.*.enabled` | bool \| unset | unset |  |  | Force the engine on or off; beats the section lists. |
| `engines.options.*.executable` | path \| unset | unset |  | restricted | Path of the engine executable instead of the one found on PATH. |
| `engines.options.*.args` | list[str] | `[]` |  | restricted | Extra command-line arguments passed to the engine. |
| `engines.options.*.env_passthrough` | list[str] | `[]` |  | restricted | Names of environment variables the sandboxed engine may see. |
| `engines.options.*.timeout_seconds` | int \| unset | unset |  | volatile | Time limit for this engine in seconds. |
| `engines.options.*.options` | table | `{}` |  |  | Engine-specific options passed to its adapter. |
| `engines.sandbox.mode` | subprocess \| container \| auto | `"auto"` | `CODEKAVACH_ENGINES__SANDBOX__MODE` | restricted | Where engines run: a limited child process, a container with no network, or auto (a container when one is available and the engine has a pinned image). |
| `engines.sandbox.container_runtime` | auto \| docker \| podman | `"auto"` | `CODEKAVACH_ENGINES__SANDBOX__CONTAINER_RUNTIME` | restricted | Which container runtime to use when engines run in containers. |
| `engines.sandbox.max_output_bytes` | int | `67108864` | `CODEKAVACH_ENGINES__SANDBOX__MAX_OUTPUT_BYTES` | restricted | Most bytes kept from an engine's stdout, stderr or output file. |
| `engines.sandbox.memory_mb` | int | `4096` | `CODEKAVACH_ENGINES__SANDBOX__MEMORY_MB` | restricted | Memory limit per engine process in MiB; 0 means no limit. |
| `engines.sandbox.cpu_seconds` | int | `0` | `CODEKAVACH_ENGINES__SANDBOX__CPU_SECONDS` | restricted | CPU-time limit per engine process in seconds; 0 means no limit. |
| `engines.sandbox.pids_limit` | int | `512` | `CODEKAVACH_ENGINES__SANDBOX__PIDS_LIMIT` | restricted | Most processes inside an engine container. |
| `engines.sandbox.cpus` | float | `2.0` | `CODEKAVACH_ENGINES__SANDBOX__CPUS` | restricted | CPUs an engine container may use. |
| `engines.sandbox.kill_grace_seconds` | float | `2.0` | `CODEKAVACH_ENGINES__SANDBOX__KILL_GRACE_SECONDS` | restricted | Seconds between asking an engine to stop and killing its process group. |

## `[eval]`

Where evaluation corpora are cached and whether any may be fetched.

| Key | Type | Default | Environment variable | Markers | Description |
|-----|------|---------|----------------------|---------|-------------|
| `eval.cache_dir` | path \| unset | unset | `CODEKAVACH_EVAL__CACHE_DIR` |  | Directory of verified corpora; unset uses the user cache directory. |
| `eval.allow_download` | bool | `false` | `CODEKAVACH_EVAL__ALLOW_DOWNLOAD` | restricted | Allow fetching a registered corpus; off refuses every download. |
| `eval.download_hosts` | list[str] | `[]` | `CODEKAVACH_EVAL__DOWNLOAD_HOSTS` | restricted | Hosts a corpus may be fetched from; empty refuses every host. |
| `eval.offline_only` | bool | `true` | `CODEKAVACH_EVAL__OFFLINE_ONLY` | restricted | Use only corpora already on disk, even when downloads are allowed. |
| `eval.allow_remote_attacker` | bool | `false` | `CODEKAVACH_EVAL__ALLOW_REMOTE_ATTACKER` | restricted | Allow a remote provider as the attacker of `eval leakage`, on synthetic or registered public code only. |
| `eval.attacker_max_calls` | int | `200` | `CODEKAVACH_EVAL__ATTACKER_MAX_CALLS` |  | Requests one model attack may make at one level; the rest goes unasked. |
| `eval.attacker_max_tokens` | int | `2000000` | `CODEKAVACH_EVAL__ATTACKER_MAX_TOKENS` |  | Estimated tokens one model attack may use at one level. |

## `[integrations]`

External systems that receive findings.

| Key | Type | Default | Environment variable | Markers | Description |
|-----|------|---------|----------------------|---------|-------------|
| `integrations.github.enabled` | bool | `false` | `CODEKAVACH_INTEGRATIONS__GITHUB__ENABLED` | restricted | Master switch of the GitHub integration; while it is false nothing connects to GitHub. |
| `integrations.github.repository` | str \| unset | unset | `CODEKAVACH_INTEGRATIONS__GITHUB__REPOSITORY` | restricted | Target repository written as owner/name. |
| `integrations.github.api_url` | url | `"https://api.github.com/"` | `CODEKAVACH_INTEGRATIONS__GITHUB__API_URL` | restricted | API base URL; GitHub Enterprise Server is allowed, https only. |
| `integrations.github.token` | secret reference \| unset | unset | `CODEKAVACH_INTEGRATIONS__GITHUB__TOKEN` | restricted | Secret reference to the token; env:GITHUB_TOKEN or env:GH_TOKEN when unset. |
| `integrations.github.dry_run` | bool | `true` | `CODEKAVACH_INTEGRATIONS__GITHUB__DRY_RUN` | restricted | Show the intended writes without performing them; --apply overrides it for one run. |
| `integrations.github.issue_sync` | bool | `false` | `CODEKAVACH_INTEGRATIONS__GITHUB__ISSUE_SYNC` | restricted | Raise one issue per finding when --issues is not given. |
| `integrations.github.close_resolved` | bool | `true` | `CODEKAVACH_INTEGRATIONS__GITHUB__CLOSE_RESOLVED` | restricted | Close issues whose finding no longer appears. |
| `integrations.github.min_severity_for_issues` | info \| low \| medium \| high \| critical | `"medium"` | `CODEKAVACH_INTEGRATIONS__GITHUB__MIN_SEVERITY_FOR_ISSUES` | restricted | Lowest severity for which an issue is raised. |
| `integrations.github.max_issues_per_run` | int | `50` | `CODEKAVACH_INTEGRATIONS__GITHUB__MAX_ISSUES_PER_RUN` | restricted | Largest number of issues created or updated in one run. |
| `integrations.github.labels_prefix` | str | `"codekavach"` | `CODEKAVACH_INTEGRATIONS__GITHUB__LABELS_PREFIX` | restricted | Prefix of the labels the integration applies. |
| `integrations.github.project_owner` | str \| unset | unset | `CODEKAVACH_INTEGRATIONS__GITHUB__PROJECT_OWNER` | restricted | Organisation or user that owns the Projects v2 board. |
| `integrations.github.project_number` | int \| unset | unset | `CODEKAVACH_INTEGRATIONS__GITHUB__PROJECT_NUMBER` | restricted | Number of the Projects v2 board. |
| `integrations.github.public_repo_ack` | bool | `false` | `CODEKAVACH_INTEGRATIONS__GITHUB__PUBLIC_REPO_ACK` | restricted | Allow finding issues in a public repository; without it a public repository gets nothing. |
| `integrations.github.detail_level` | full \| minimal | `"full"` | `CODEKAVACH_INTEGRATIONS__GITHUB__DETAIL_LEVEL` | restricted | full writes the evidence, impact and remediation; minimal writes title, severity, CWE, path and a pointer to the internal report. |
| `integrations.github.group_below` | info \| low \| medium \| high \| critical | `"low"` | `CODEKAVACH_INTEGRATIONS__GITHUB__GROUP_BELOW` | restricted | Findings below this severity share one issue per CWE instead of one each. |
| `integrations.github.parent_issue` | bool | `false` | `CODEKAVACH_INTEGRATIONS__GITHUB__PARENT_ISSUE` | restricted | Raise one parent issue per audit and attach each finding issue to it. |
| `integrations.github.advisory_mode` | bool | `false` | `CODEKAVACH_INTEGRATIONS__GITHUB__ADVISORY_MODE` | restricted | Raise critical and high findings as draft repository security advisories, which only maintainers can read; needs the repository security advisories permission. |
| `integrations.github.sarif_upload` | bool | `false` | `CODEKAVACH_INTEGRATIONS__GITHUB__SARIF_UPLOAD` | restricted | Upload SARIF to code scanning when --sarif is not given. |
| `integrations.github.checks` | bool | `false` | `CODEKAVACH_INTEGRATIONS__GITHUB__CHECKS` | restricted | Create a check run with annotations when --checks is not given. |
| `integrations.github.max_review_comments` | int | `20` | `CODEKAVACH_INTEGRATIONS__GITHUB__MAX_REVIEW_COMMENTS` | restricted | Largest number of open comments on the lines of one pull request, the most severe findings first; the summary comment lists the others. |
| `integrations.github.review_detail` | auto \| full \| minimal | `"auto"` | `CODEKAVACH_INTEGRATIONS__GITHUB__REVIEW_DETAIL` | restricted | Detail of the comments on a pull request: auto is minimal in a public repository and in an exported report, and detail_level elsewhere. |
| `integrations.github.app_id` | int \| unset | unset | `CODEKAVACH_INTEGRATIONS__GITHUB__APP_ID` | restricted | Id of your GitHub App. Setting it makes codekavach serve answer the App's webhooks. |
| `integrations.github.app_private_key` | secret reference \| unset | unset | `CODEKAVACH_INTEGRATIONS__GITHUB__APP_PRIVATE_KEY` | restricted | Secret reference to the App's private key in PEM form. The server reads it at its start and takes a variable that holds it out of its environment. |
| `integrations.github.webhook_secret` | secret reference \| unset | unset | `CODEKAVACH_INTEGRATIONS__GITHUB__WEBHOOK_SECRET` | restricted | Secret reference to the secret that signs the App's webhooks. |
| `integrations.github.installation_id` | int \| unset | unset | `CODEKAVACH_INTEGRATIONS__GITHUB__INSTALLATION_ID` | restricted | The installation of the App this server works for; events of others are ignored. |
| `integrations.github.schedule_cron` | str \| unset | unset | `CODEKAVACH_INTEGRATIONS__GITHUB__SCHEDULE_CRON` | restricted | When the App scans the default branch of every repository of the installation: five cron fields in UTC, such as 0 3 * * 1. Unset: never. |
| `integrations.github.allow_repo_config` | bool | `true` | `CODEKAVACH_INTEGRATIONS__GITHUB__ALLOW_REPO_CONFIG` | restricted | Let .github/codekavach.yml on a repository's default branch choose include, exclude, profile and fail_on of the App's scans. It can set nothing else. |
| `integrations.github.app_model_review` | bool | `false` | `CODEKAVACH_INTEGRATIONS__GITHUB__APP_MODEL_REVIEW` | restricted | Let the server's default provider review what the App scans, at the server's default privacy level. A change from a fork is never sent to a model. |
| `integrations.github.app_comments` | bool | `true` | `CODEKAVACH_INTEGRATIONS__GITHUB__APP_COMMENTS` | restricted | Comment on the change besides the check run that the App always creates. |
| `integrations.github.app_max_concurrent_scans` | int | `2` | `CODEKAVACH_INTEGRATIONS__GITHUB__APP_MAX_CONCURRENT_SCANS` | restricted | Largest number of scans the App runs at a time; the others wait. |
| `integrations.mcp.enabled` | bool | `false` | `CODEKAVACH_INTEGRATIONS__MCP__ENABLED` | restricted | Let the MCP server answer about this project: scan it, and hand its findings to the coding assistant that started the server. |
| `integrations.mcp.assistant_tier` | public \| private \| local | `"public"` | `CODEKAVACH_INTEGRATIONS__MCP__ASSISTANT_TIER` | restricted | How much an assistant may read, by where its model runs. public: ids, severity, weakness class, shipped rule text and lines, with a token for the file. private: also title, description and advice, after secrets, personal data and domain terms are replaced; names from the code stay. local: everything but the vault. |
| `integrations.mcp.share_paths` | bool | `false` | `CODEKAVACH_INTEGRATIONS__MCP__SHARE_PATHS` | restricted | Name the file of a finding at tiers public and private; local always does. |
| `integrations.mcp.share_code` | bool | `false` | `CODEKAVACH_INTEGRATIONS__MCP__SHARE_CODE` | restricted | Add the evidence lines of a finding, after the same replacements as its text. Needs assistant_tier private or local. |

## `[plugins]`

Which installed plugins may load.

| Key | Type | Default | Environment variable | Markers | Description |
|-----|------|---------|----------------------|---------|-------------|
| `plugins.allow_distributions` | list[str] | `[]` | `CODEKAVACH_PLUGINS__ALLOW_DISTRIBUTIONS` | restricted | Distributions whose plugins may load; empty allows all, and codekavach itself is always allowed. |
| `plugins.disable` | list[str] | `[]` | `CODEKAVACH_PLUGINS__DISABLE` | restricted | Plugins to disable, written as kind:name, for example engine:semgrep. |

## `[logging]`

Diagnostic logging on stderr.

| Key | Type | Default | Environment variable | Markers | Description |
|-----|------|---------|----------------------|---------|-------------|
| `logging.level` | debug \| info \| warning \| error | `"info"` | `CODEKAVACH_LOGGING__LEVEL` |  | Lowest level of events that are written. |
| `logging.format` | console \| json | `"console"` | `CODEKAVACH_LOGGING__FORMAT` |  | Human-readable console text or one JSON object per line. |

## Markers

| Marker | Meaning |
|--------|---------|
| sensitive | value is masked in every output |
| restricted | an untrusted project file may not set it |
| tighten-only | a project file may tighten it but not loosen it |
| union | layers combine by union instead of replacing |
| volatile | excluded from the settings fingerprint |

## Reserved process variables

Other `CODEKAVACH_*` variables are errors (CK-CFG-060), so a misspelt setting is not silently ignored.

| Variable | Meaning |
|----------|---------|
| `CODEKAVACH_ACCEPT_EGRESS` | Approve sending sanitised payloads to a remote provider (CI). |
| `CODEKAVACH_ADMIN_PASSWORD` | Server: first password of the admin account; unset, the server generates one. |
| `CODEKAVACH_ADMIN_PASSWORD_FILE` | Server: file that holds the first password of the admin account. |
| `CODEKAVACH_AGENTROUTER_API_KEY` | Secret: API key of the agentrouter provider. |
| `CODEKAVACH_CONFIG` | Configuration file to use instead of the discovered project file. |
| `CODEKAVACH_DEBUG` | Print tracebacks and debug logs on stderr. |
| `CODEKAVACH_DEV` | Server: allow the Vite development server through CORS when true. |
| `CODEKAVACH_FORCE_PASSWORD_CHANGE` | Server: 0 lets accounts keep a password that somebody else set for them. |
| `CODEKAVACH_GOOGLE_ALLOWED_DOMAINS` | Server: e-mail domains that may sign in with Google. |
| `CODEKAVACH_GOOGLE_ALLOWED_EMAILS` | Server: e-mail addresses that may sign in with Google. |
| `CODEKAVACH_GOOGLE_CLIENT_ID` | Server: OAuth client id of the Google sign-in. |
| `CODEKAVACH_GOOGLE_CLIENT_SECRET` | Secret: OAuth client secret of the Google sign-in. |
| `CODEKAVACH_GOOGLE_CLIENT_SECRET_FILE` | Server: file that holds the Google client secret. |
| `CODEKAVACH_GOOGLE_DEFAULT_ROLE` | Server: role of an account made by a first Google sign-in. |
| `CODEKAVACH_HOME` | Directory of the user configuration, state and trust store. |
| `CODEKAVACH_JSON` | Write machine-readable JSON to stdout (the --json option). |
| `CODEKAVACH_LOG_FORMAT` | Format of log events on stderr: console or json. |
| `CODEKAVACH_LOG_LEVEL` | Lowest level of log events on stderr. |
| `CODEKAVACH_LOG_THIRD_PARTY` | Show log events of third-party libraries when true. |
| `CODEKAVACH_MODEL` | Model of the selected provider (the --model option). |
| `CODEKAVACH_NO_COLOR` | Disable colour in terminal output. |
| `CODEKAVACH_NO_USER_CONFIG` | Ignore the user configuration file when true. |
| `CODEKAVACH_OFFLINE` | Open no connection outside this machine (the --offline option). |
| `CODEKAVACH_OIDC_ALLOWED_DOMAINS` | Server: e-mail domains that may sign in with OpenID Connect. |
| `CODEKAVACH_OIDC_CLIENT_ID` | Server: client id registered with the OpenID Connect issuer. |
| `CODEKAVACH_OIDC_CLIENT_SECRET` | Secret: client secret of the OpenID Connect sign-in. |
| `CODEKAVACH_OIDC_CLIENT_SECRET_FILE` | Server: file that holds the OpenID Connect client secret. |
| `CODEKAVACH_OIDC_DEFAULT_ROLE` | Server: role of an account made by a first OpenID sign-in. |
| `CODEKAVACH_OIDC_ISSUER` | Server: https URL of the OpenID Connect issuer. |
| `CODEKAVACH_OIDC_NAME` | Server: label of the OpenID Connect button. |
| `CODEKAVACH_OLLAMA_MODEL` | Model of the built-in ollama provider, which exists when OLLAMA_HOST is set too. |
| `CODEKAVACH_OLLAMA_TRUST_TIER` | Trust tier of the built-in ollama provider: local when its container is on this machine; unset, a server elsewhere is private. |
| `CODEKAVACH_ORG_NAME` | Server: organisation named in reports until one is saved. |
| `CODEKAVACH_ORG_POLICY` | Organisation policy file, applied after any system policy. |
| `CODEKAVACH_ORG_POLICY_PUBKEY` | Public key for organisation policy signatures. |
| `CODEKAVACH_ORG_POLICY_SHA256` | SHA-256 that the organisation policy file must match. |
| `CODEKAVACH_PERF_FACTOR` | Test harness: multiplier for performance budgets. |
| `CODEKAVACH_PRIVACY_LEVEL` | Privacy level for this run (the --privacy-level option). |
| `CODEKAVACH_PROFILE` | Name of the profile to apply (for example offline or ci). |
| `CODEKAVACH_PROVIDER` | LLM provider id to use (the --provider option). |
| `CODEKAVACH_PUBLIC_URL` | Server: URL people open the dashboard at, behind a proxy. |
| `CODEKAVACH_QUIET` | Print only results and errors (the --quiet option). |
| `CODEKAVACH_SERVER_DATABASE_URL` | Server: PostgreSQL URL to use instead of SQLite. |
| `CODEKAVACH_SERVER_DATA_DIR` | Server: data directory (the --data-dir option). |
| `CODEKAVACH_SERVER_INVARIANTS_REPORT` | Server: JUnit XML of the recorded privacy suite. |
| `CODEKAVACH_SERVER_JOB_MODE` | Server: run scans here (local) or in workers (queue). |
| `CODEKAVACH_SERVER_KEY` | Secret: 64 hex characters that wrap every tenant's data key. |
| `CODEKAVACH_SERVER_KEY_FILE` | File that holds `CODEKAVACH_SERVER_KEY` instead. |
| `CODEKAVACH_SERVER_PROVIDER_KEY_REFS` | Server: further secret references a provider key may name (comma-separated). |
| `CODEKAVACH_SERVER_REQUIRE_EXTERNAL_KEYS` | `1`: refuse to start while the vault passphrase or the server key lies in the data directory. |
| `CODEKAVACH_SERVER_ROW_LEVEL_SECURITY` | Server: PostgreSQL row-level security when true. |
| `CODEKAVACH_SERVER_SAMPLE_PROJECT` | Server: 1 adds the KavachBank sample project, once. |
| `CODEKAVACH_SERVER_SCAN_ISOLATION` | Server: run a queued scan in a thread or a process. |
| `CODEKAVACH_SERVER_TRUSTED_PROXIES` | Server: addresses or networks of the reverse proxies whose X-Forwarded-For and X-Forwarded-Proto it believes (comma-separated). |
| `CODEKAVACH_SERVER_VAULT_KEY_REFS` | Server: the secret references a tenant's vault key may name (comma-separated). |
| `CODEKAVACH_SERVER_VAULT_PASSPHRASE` | Secret: vault passphrase of the server. |
| `CODEKAVACH_SERVER_VAULT_PASSPHRASE_FILE` | File that holds `CODEKAVACH_SERVER_VAULT_PASSPHRASE` instead. |
| `CODEKAVACH_SKIP_PERF` | Test harness: skip the performance budget tests. |
| `CODEKAVACH_TEST_NETWORK` | Test harness: allow tests marked network to open sockets. |
| `CODEKAVACH_TRUST_PROJECT_CONFIG` | Trust restricted keys in the project configuration. |
| `CODEKAVACH_UPDATE_GOLDEN` | Test harness: rewrite golden files instead of comparing. |
| `CODEKAVACH_UPDATE_SNAPSHOTS` | Test harness: rewrite the CLI help snapshots. |
| `CODEKAVACH_VERBOSE` | More diagnostics on stderr (the --verbose option). |

## Command-line flags and the keys they set

| Flag | Sets | Notes |
|------|------|-------|
| `--privacy-level` | `privacy.level` |  |
| `--provider` | `llm.default_provider` |  |
| `--model` | `llm.model` |  |
| `--offline` | `llm.allow_remote`, `integrations.github.enabled`, `integrations.mcp.enabled` | sets the keys to `false` when given; keys that are not part of this build are skipped |
| `--no-llm` | `llm.enabled` | sets the keys to `false` when given |
| `--fail-on` | `scan.fail_on` |  |
| `--gate-rule` | `gate.rules` |  |
| `--decisions` | `gate.decisions_file` |  |
| `--include` | `scan.include` |  |
| `--exclude` | `scan.exclude` |  |
| `--engine` | `engines.enabled` |  |
| `--skip-engine` | `engines.disabled` |  |
| `--rules` | `engines.rule_paths` |  |
| `--format` | `reporting.formats` |  |
| `--output-dir` | `reporting.output_dir` |  |
| `--jobs` | `scan.jobs` |  |
| `--log-level` | `logging.level` |  |
| `--log-format` | `logging.format` |  |

## Conventional provider key variables

When a provider has no `api_key` reference, the variables below are tried in order. Configuration holds a reference to a key, not the key: a plaintext key is refused (CK-CFG-010, ADR-0006 D4).

| Provider kind | Variables |
|---------------|-----------|
| `anthropic` | `ANTHROPIC_API_KEY` |
| `openai` | `OPENAI_API_KEY` |
| `gemini` | `GEMINI_API_KEY`, `GOOGLE_API_KEY` |
| `xai` | `XAI_API_KEY` |
| `azure-openai` | `AZURE_OPENAI_API_KEY` |
| `vertex` | `VERTEX_ACCESS_TOKEN` |
| `github` | `GITHUB_TOKEN`, `GH_TOKEN` |

## Tighten-only keys

A project file, and a profile it selects, may tighten these keys but not loosen them (CK-CFG-041).

| Key | Rule |
|-----|------|
| `privacy.level` | a project file may not lower the level |
| `privacy.min_level` | a project file may not lower the level |
| `privacy.provider_tier_levels.*` | a project file may not lower the level |
| `llm.allow_remote` | a project file may not switch it on |
| `llm.allow_command_providers` | a project file may not switch it on |
| `llm.enabled` | a project file may not switch it on |
| `llm.tasks` | a project file may not add `discover` or `authz` |
| `llm.discovery_limit` | a project file may not raise it |
| `llm.authz_groups` | a project file may not raise it |
| `llm.verify` | a project file may not switch it off |
| `llm.verify_share` | a project file may not lower it |
| `llm.budget.max_requests` | a project file may not raise it |
| `llm.budget.max_total_input_tokens` | a project file may not raise it |
| `llm.budget.max_total_output_tokens` | a project file may not raise it |
| `llm.budget.max_cost_usd` | a project file may not raise it |
| `llm.budget.max_cost_usd_per_day` | a project file may not raise it |
| `gate.allow_decisions` | a project file may not switch it on |
| `gate.fail_on_blocked_payloads` | a project file may not switch it off |
| `gate.fail_on_ledger` | a project file may not switch it off |
| `gate.require_level` | a project file may not lower the level |
| `scan.follow_symlinks` | a project file may not switch it on |
| `scan.skip_stages` | a project file may not skip a protected stage |
| `llm.require_zero_retention` | a project file may not switch it off |
| `llm.defence.datamark` | a project file may not switch it off |
| `llm.defence.canary` | a project file may not switch it off |
| `llm.defence.canary_fail_closed` | a project file may not switch it off |
| `llm.defence.injection_finding` | a project file may not switch it off |
| `llm.defence.dismissal_requires_citation` | a project file may not switch it off |
| `llm.defence.max_candidates_per_scan` | a project file may not raise it |
| `llm.defence.max_payload_lines` | a project file may not raise it |
| `llm.defence.instruction_globs` | a project file may not remove an entry |
