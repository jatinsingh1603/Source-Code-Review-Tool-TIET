# Configuration guide

This guide shows how to get common configuration tasks done. For the meaning of every key see the [key reference](reference.md); for what an error code means see the [error codes](error-codes.md); what a finding does to the gate is in [gate rules and team decisions](gate.md); administrators who roll out an organisation policy should read the [organisation policy guide](organisation-policy.md). The design decisions are in [ADR-0006](../adr/0006-configuration-layering-secrets-and-trust.md).

Every `toml` block here is parsed by a test, every block marked as a project file or user file is loaded by the real loader, and every `codekavach` command in a `console` block is checked to exist (`tests/unit/config/test_docs_examples.py`). The worked precedence example is reproduced by `tests/integration/config/test_guide_precedence_example.py`.

Contents: [Quick start](#quick-start) · [Where configuration lives](#where-configuration-lives) · [Precedence](#precedence) · [Profiles](#profiles) · [Providers and keys](#providers-and-keys) · [Privacy settings](#privacy-settings) · [Project trust](#project-trust) · [Troubleshooting](#troubleshooting)

## Quick start

From the root of a repository:

```console
codekavach init
codekavach config validate
codekavach scan .
```

`init` writes a commented `codekavach.toml` rendered from the settings models, with your directory name as the project name. It tells you what to do next, and it will not replace an existing file unless you pass `--force` (the old file is kept as a `.bak` copy). `config validate` checks what a scan would use without scanning anything; it exits 0 when the configuration is valid and 2 when it is not.

With no key configured, `llm.default_provider = "auto"` falls back to the local mock provider, so the first scan works offline and sends nothing.

Useful `init` options: `--profile NAME` selects a profile in the file, `--minimal` writes only the active settings without comments, `--stdout` prints the file instead of writing it, and `--update-gitignore` adds `codekavach-report/` and everything in `.codekavach/` but the suppressions and the baseline to `.gitignore` (without it, `init` recommends doing so).

## Where configuration lives

There are four places, and `codekavach config path` lists every one with whether it exists. It creates nothing.

| What | Where | Notes |
|------|-------|-------|
| Project file | `codekavach.toml` at the repository root | Found by walking up from the scan target; the search stops at the repository boundary (`.git`) and at your home directory, so a file above the repository is not used. |
| User file | `config.toml` in the user configuration directory | See below. |
| Organisation policy | `policy.toml` in a system location, or the file named by `CODEKAVACH_ORG_POLICY` | See the [organisation policy guide](organisation-policy.md). |
| State | `.codekavach/` in the project (setting `project.state_dir`) | The vault, ledger, local database and cache. It is created with owner-only access and a `.gitignore` of its own, which lets git see `suppressions.yaml` and `baseline.json` only: commit these two. |

The user configuration directory is the first of: `$CODEKAVACH_HOME`; `$XDG_CONFIG_HOME/codekavach`; the platform default, which is `~/.config/codekavach` on Linux, `~/Library/Application Support/codekavach` on macOS and `%APPDATA%\codekavach` on Windows. The trust store (`trusted-projects.json`) and the per-user consent state live in the same directory.

Organisation policies are read from `/etc/codekavach/policy.toml` on Linux, from `/Library/Application Support/CodeKavach/policy.toml` and `/etc/codekavach/policy.toml` on macOS, and from `%PROGRAMDATA%\CodeKavach\policy.toml` on Windows. A policy inside the project being scanned is refused (CK-CFG-051).

Two variables select a file explicitly: `CODEKAVACH_CONFIG` (or `--config`) replaces the discovered project file, and `CODEKAVACH_NO_USER_CONFIG=1` skips the user file. Relative paths inside any file are relative to the project root, not to the file.

## Precedence

Settings are merged from these layers, lowest to highest:

```text
defaults < user config < project config < profile < CODEKAVACH_* env < CLI flags
```

The organisation policy is not a layer. It is a set of constraints applied after the merge, and it can reject a value or clamp it to a compliant one; it cannot loosen anything (see [Project trust](#project-trust) for the project side of the same idea).

How layers combine:

- Tables merge key by key.
- Scalars and arrays replace: a higher layer's list is the list, not an addition.
- Two keys are the exception and only grow, so that a higher layer cannot drop an entry a lower one added: `privacy.never_send` and `privacy.domain_terms`. This is covered exhaustively by `tests/integration/config/test_precedence_matrix.py`.

A profile sits above the project file. That surprises people: a project that selects `profile = "ci"` gets the profile's `scan.fail_on` even when its own `[scan]` table sets another value.

### A worked example

A fictitious project `payments-api` for `examplebank`. The user file:

<!-- user-file -->
```toml
[scan]
fail_on = "critical"
jobs = 4

[privacy]
never_send = ["**/secrets/**"]
```

The project file, which selects the built-in `ci` profile:

<!-- project-file -->
```toml
config_version = 1
profile = "ci"

[project]
name = "payments-api"
client = "Example Bank"

[scan]
fail_on = "medium"
exclude = ["vendor/**", "generated/**"]

[privacy]
never_send = ["config/prod/**"]
```

`codekavach config show --origin` prints every effective key with a comment saying where its value came from. For the `[scan]` table it shows lines such as these (paths shortened):

```text
exclude = [
    "vendor/**",
    "generated/**",
]  # project: payments-api/codekavach.toml:10
jobs = 4                  # user: ~/.config/codekavach/config.toml:3
fail_on = "high"          # profile: builtin:ci
```

Tracing `scan.fail_on` through the layers: the default is `"high"`, the user file says `"critical"`, the project file says `"medium"`, the `ci` profile says `"high"`, and the profile wins over both files. Each run below changes one layer:

<!-- guide-precedence -->
| Run | `scan.fail_on` | Set by |
|-----|----------------|--------|
| `codekavach config show --origin` | `high` | `profile` |
| `codekavach config show --origin --profile airgapped` | `medium` | `project` |
| `CODEKAVACH_SCAN__FAIL_ON=low codekavach config show --origin` | `low` | `env` |
| `CODEKAVACH_SCAN__FAIL_ON=low codekavach config show --origin --set scan.fail_on=critical` | `critical` | `cli` |

The `airgapped` profile does not set `scan.fail_on`, so the project's value shows through. The other keys of the example:

<!-- guide-precedence-keys -->
| Key | Effective value | Set by |
|-----|-----------------|--------|
| `scan.jobs` | `4` | `user` |
| `scan.exclude` | `["vendor/**", "generated/**"]` | `project` |
| `privacy.never_send` | the defaults plus `**/secrets/**` and `config/prod/**` | `default, user, project` |

`privacy.never_send` is a union key, so the defaults, the user entry and the project entry are all present and the origin lists every contributor.

Flags have a variable twin. A single-underscore variable such as `CODEKAVACH_PROVIDER` feeds the `--provider` option, so it enters through the CLI layer and outranks the settings variable `CODEKAVACH_LLM__DEFAULT_PROVIDER` for the same key; `config show --origin` then reports `cli: --provider`. The full list is in the reference, under "Reserved process variables".

## Profiles

A profile is a named overlay of settings, selected with `--profile`, `CODEKAVACH_PROFILE` or `profile = "..."` in a file. The built-in profiles:

| Profile | Purpose | What it sets |
|---------|---------|--------------|
| `offline` | A scan with no key: nothing leaves the machine | Provider `mock`, remote providers off, level L3, HTML, PDF, SARIF and JSON reports, `scan.fail_on = "none"`. |
| `ci` | A non-interactive pipeline run | `scan.fail_on = "high"`, SARIF, JSON and HTML reports, one retry, at most 200 LLM requests. |
| `airgapped` | Nothing leaves the machine | Level L0 and floor L0, remote providers off, GitHub and MCP integrations off. |
| `bank-strict` | A regulated financial client | Floor L3, public providers at L4, extra `never_send` globs, the full compliance annex, GitHub integration in dry-run. |

`codekavach config profiles` lists the built-in and your own profiles with where each is defined. Define your own in the user file or the project file as a `[profiles.<name>]` table. `extends` names one parent, built-in or yours, and `description` is shown in the list:

<!-- project-file -->
```toml
[profiles.nightly]
extends = "ci"
description = "Nightly run: lower threshold, more LLM requests."

[profiles.nightly.scan]
fail_on = "medium"

[profiles.nightly.llm.budget]
max_requests = 500
```

Rules worth knowing:

- A profile may not reuse a built-in name (CK-CFG-022), so a repository cannot redefine `airgapped`.
- Profile chains may not loop and may not name an unknown parent (CK-CFG-021).
- A profile selected by the project file is checked with the same tighten-only rules as the file itself, because it sits above it.
- A profile is a convenience that you can override with a higher layer. It is not a control. The binding control is the organisation policy.

## Providers and keys

A provider is a table under `[llm.providers.<id>]` in your **user** file, because a provider decides where code goes and an untrusted project file may not set one (see [Project trust](#project-trust)). A configuration file holds a reference to a secret, not the secret. Three reference forms exist:

| Reference | Reads the secret from | Use it for |
|-----------|-----------------------|------------|
| `env:NAME` | The environment variable `NAME` | CI, where the platform injects secrets |
| `keyring:SERVICE/USERNAME` | The operating system keyring (service defaults to `codekavach`) | A developer machine |
| `file:/absolute/path` | A file, with trailing newline removed | Container secrets mounted at `/run/secrets/...` |

A hosted provider with its key in the keyring, and an internal endpoint with its key in a mounted secret:

<!-- user-file -->
```toml
[llm]
default_provider = "primary"

[llm.providers.primary]
kind = "anthropic"
model = "claude-sonnet-5-5"
api_key = "keyring:codekavach/primary" # pragma: allowlist secret

[llm.providers.internal]
kind = "openai-compatible"
base_url = "https://llm.internal.examplebank.example/v1"
model = "internal-model"
api_key = "file:/run/secrets/llm_key" # pragma: allowlist secret
trust_tier = "private"

[privacy.egress]
provider_host_allowlist = ["api.anthropic.com", "llm.internal.examplebank.example"]
```

Store a key from a hidden prompt, or from standard input in automation. The value is not accepted as an argument, so it does not reach your shell history or the process list:

```console
codekavach config key set primary
codekavach config key status
codekavach config key delete primary
```

For automation, pipe the value in: `printf %s "$KEY" | codekavach config key set primary --stdin`. `config key status` shows which references each enabled provider and integration would try and whether each resolves; `config show --check-secrets` does the same inside the full listing. Neither prints a value.

What is refused, and why:

- A plaintext key anywhere in a file is an error in every layer (CK-CFG-010), and the message names the key and the line, not the value. Use a reference.
- A malformed reference is CK-CFG-011; one that cannot be resolved is CK-CFG-012.
- A secret file readable by group or others produces a warning (CK-CFG-013). Fix the mode with `chmod 600`.
- A keyring backend that is not secure enough to hold keys is refused (CK-CFG-014); use `env:` or `file:` instead.
- Plain `http` to a host outside your machine or private network is refused unless the provider sets `allow_insecure_http` (CK-CFG-034). The setting alone is not enough: the host must also be on the allow-list, `trust_tier` must be written out as `private` or `local`, and the name must resolve to private addresses only ([ADR-0012](../adr/0012-provider-endpoints-and-plain-http.md)).
- A named default provider whose host is not on `privacy.egress.provider_host_allowlist` is CK-CFG-034, and the message names the host to add.
- A remote provider while `llm.allow_remote` is false is CK-CFG-031, and so is a named hosted provider not declared `zero_retention` while `llm.require_zero_retention` is true (`test_031_hosted_provider_without_zero_retention`); with `auto`, such providers are skipped and the run falls back to `mock` with reason `zero_retention_required` (`test_a_hosted_provider_without_zero_retention_is_skipped`). A project file cannot switch `require_zero_retention` off (`tests/unit/config/test_trust_tighten_only.py`). And a remote default provider at privacy level L0 is CK-CFG-032.
- A provider of kind `cli-bridge` runs a program, and is refused with CK-CFG-031 until `llm.allow_command_providers` is true (`test_naming_a_command_without_the_switch_is_a_configuration_error`); `auto` passes it over with reason `command_providers_not_allowed`. The switch is restricted and tighten-only, and a project file can neither set it nor name a command ([guide](../guide/providers.md#a-provider-that-is-a-command)).

For a hosted provider with no explicit `api_key`, the loader tries the conventional variable (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `GEMINI_API_KEY` or `GOOGLE_API_KEY`, `XAI_API_KEY`, `AZURE_OPENAI_API_KEY`).

## Privacy settings

`privacy.level` picks how much of your code a provider sees. The default is L3. The levels:

| Level | What leaves the machine |
|-------|-------------------------|
| L0 | Nothing. Local engines and local models only. |
| L1 | Code with secrets, personal data and the business terms that are listed or recognised replaced by typed placeholders. Every other name, comment and business term is sent as written. |
| L2 | L1, plus identifiers, literals and comments pseudonymised. |
| L3 | L2, but only the minimal slice of code relevant to one suspected weakness. |
| L4 | No code. Abstract data-flow facts and questions only. |

For floors and for "the stricter wins" the order is by strictness, not by the digit: **L1 < L2 < L3 < L4 < L0**. L0 is strictest because nothing leaves; L4 is next because no code leaves. This matters for a floor: a floor of L3 accepts L0.

None of these levels removes all disclosure. At L2 and L3 the control flow of a slice, the shape of string literals and the names of public library APIs are still visible to the provider, and the automated check shows that recorded original names and secrets do not appear verbatim, not that no meaning can be inferred. Read "Known limits" in the [repository README](../../README.md) before you rely on a level for a sensitive path.

The settings, in the order you will usually reach for them:

- `privacy.level` is the default level for every path. `privacy.min_level` is a floor that no configured level may go below (CK-CFG-037).
- `privacy.provider_tier_levels` sets the minimum level per provider trust tier (`local`, `private`, `public`). The defaults are L1, L2 and L3. A public provider configured below L3 produces a warning (CK-CFG-038).
- `privacy.paths` assigns a level, or a `never_send` rule, to files by glob. The stricter of the path rule and the provider tier applies.
- `privacy.never_send` lists globs whose content is not prepared for egress at any level. It starts with `.env` files, keys and certificates, and it only grows: layers add entries and cannot remove them.
- `privacy.domain_terms` lists business words that must not appear verbatim in any payload; `privacy.domain_terms_file` reads them from a file with one term per line and `#` comments. Terms are treated as sensitive: `config show` masks them unless you pass `--reveal-domain-terms`.
- `privacy.pii_locales` chooses which personal-data formats are detected: `intl`, `in`, `us`, `uk`, `sg`, `au`, `ca`, `br` and `passport` ([the formats of each](../reference/detection-extras.md#personal-data-formats)). The default is `["intl", "in"]`. An entry that is not one of these is a configuration error, not a silent no-op.
- `privacy.detect` (restricted) turns on a local name recogniser (`ner`) and the external scanners Gitleaks and detect-secrets (`external`), and says whether a scan may go on without them ([details](../reference/detection-extras.md)).
- `privacy.domain_miner` (restricted) finds the business words of the code. With `apply = "redact"`, the default, a scan hides them although nobody listed them ([details](../reference/detection-extras.md#business-words)).
- `privacy.redact.label_detail` (restricted) says whether a placeholder names the exact type of the value it replaces or only its class. By default a provider of the public tier is told the class ([details](../reference/privacy-levels.md#what-a-placeholder-says)).

- `privacy.egress` bounds what the egress guard lets out. `provider_host_allowlist` names the hosts a remote provider may be reached on, exactly or as `*.example.com` for subdomains; it starts empty, and an empty list allows no remote host. The host is that of `base_url` or, without one, the vendor's own ([table](../guide/providers.md#configuring-any-provider)); only the unchanged endpoint of a preset needs no entry. `max_payload_bytes`, `rate_per_minute` and `aggregation_budget_pct` are budgets, `ticket_ttl_seconds` is how long a checked request may wait to be sent, and `scanner_timeout_seconds` limits each leak check, a check over the limit blocks the request. `encrypt_at_rest` covers the payloads stored with the egress ledger. No key switches a check off: each limit has a lower bound above zero (CK-CFG-003), and no key names a scanner or grants consent. Local, mock and replay providers do not use the allow-list.

- `privacy.pseudonym.link_mode` chooses how an identifier is renamed across requests. `per_scan` (the default) gives one identifier one name for the whole scan, which keeps data flow readable and lets the verdict cache work, at the cost that a provider can link requests of one scan. `per_request` renames it afresh in every request: requests are harder to link, the verdict cache stops hitting, and the model cannot reason about one function across two slices. Neither mode is claimed to be safer; the leakage harness measures the difference.
- `privacy.pseudonym.role_hints` (restricted, off by default) appends an analysis-derived role such as `_authz` to a pseudonym, which tells the provider what the local analysis concluded ([details](../reference/privacy-levels.md#roles-behind-a-stand-in)). Leave it off in a client engagement until the leakage arm has measured it; no result is claimed for it here.
- `llm.provider_terms_file` (restricted, an absolute path) names your own record of what providers keep; its entries replace those of `data/llm/providers.yaml` ([guide](../guide/providers.md#what-a-provider-does-with-payloads)). A file that cannot be read is CK-CFG-005 and an invalid one CK-CFG-003. A provider that the file calls an intermediary needs an explicit `trust_tier` when its address is on this machine (CK-CFG-033).
- `privacy.vault.retention_days` (restricted, unset by default) is how many days a scan's mappings may stay in the vault. It is accepted and validated now; removing expired mappings is done by the vault tooling of E10-03, so setting it changes nothing yet. A vault holds the mapping that undoes pseudonymisation, so a shorter retention narrows what an insider with local access could recover, and a longer one keeps old reports restorable. The salt does not expire with the mappings.
- `privacy.slice.max_tokens` (restricted, default 2048) is the budget of one slice, estimated locally at about 3.5 characters per token; no provider token-counting endpoint is called, because it would transmit the content (`test_estimating_needs_no_network` runs with sockets blocked). A slice over budget is shrunk in a fixed order (import lines, then the window around module-level code, then the interior of the largest function) and, if it still does not fit, is refused rather than sent over budget. The candidate's own lines, the function signature and every guard that dominates the candidate are kept by every shrink step (`TestShrinkOrder` in `tests/unit/privacy/slicing/test_enclosing.py`). `privacy.slice.default_strategy` (restricted) is the richest slice a candidate may get. The default, `taint_path`, shows every function on the path from the source to the sink; a candidate without a recorded path falls back to its def-use slice (`backward_slice`), then to `enclosing_function`, then to `sink_window`, and the slice records why. Set `enclosing_function` to keep every slice inside one function, at the cost of showing a cross-function flow only through a summary of the function that is called. [ADR-0010](../adr/0010-privacy-level-semantics.md) records the measured cost.
- `privacy.slice.max_needs_context_rounds` (restricted, default 2) is how many times the model may ask for more code about one candidate: the body of a function, up to two callers of a function, or the signatures of a type. Each round is a new request with its own guard decision and ledger entry, and is counted against the exposure budgets. When the cap is reached, a model that is still undecided is asked once more to decide with what it has. `0` turns the loop off. In `per_request` link mode every request for more code is refused, because the names of one request mean nothing in the next.

**What `privacy.domain_terms` does and does not do.** A listed term is matched without regard to case or to the separators `-`, `_`, `.` and white space, so `festival-bonus` also matches `festivalBonusRate`, `calculate_festival_bonus` and the text `festival bonus`. At L2 and L3 a term inside a name of your own code goes with the name, which is replaced as a whole. Everywhere else (a string, a comment, any text at L1) only the matched part is replaced, by a `<TERM:domain:n>` placeholder. The same holds where a word is part of the syntax and cannot be a placeholder: a loop label, the tag of a heredoc, the path of an `#include <...>`. A name of a public library that holds a term (`request`) is replaced like a name of your own, so the model no longer sees which library the code calls. A term that is a keyword of the language (`return`) cannot be hidden without breaking the code at L2 and L3: such a finding is not sent, and the scan says so with `warning[not_prepared]`. A keyword that only contains a term (`import` with `port` listed) stays as it is, because it is the same in every program. `codekavach doctor` counts such terms beforehand (`privacy:domain-terms`) and `codekavach privacy terms check` names them on your terminal. A term shorter than four characters is ignored. The mechanism is verbatim and dictionary-driven: it removes the words you list and no others. What nobody listed is left to `privacy.domain_miner`, which hides the words that are frequent in your code and rare in other code. Neither can stop a reader from inferring the business domain from structure, such as the shape of the call graph or the data fields that remain. The leakage harness measures that exposure.

A project that protects its payments code more strictly and lists two business terms:

<!-- project-file -->
```toml
[privacy]
level = "L3"
domain_terms = ["examplebank", "interest-ladder"]

[[privacy.paths]]
pattern = "src/payments/**"
level = "L4"

[[privacy.paths]]
pattern = "src/legacy/keys/**"
never_send = true
```

And a terms file kept next to it, referenced from the same table:

```toml
[privacy]
domain_terms_file = "domain-terms.txt"
```

Paths that must not be disclosed in any form should be given L4, L0 or `never_send`, as the README says. The vault key source (`privacy.vault.key_source`), the vault retention (`privacy.vault.retention_days`), the slice budget and strategy (`privacy.slice`), the extra public allow-list, the detected locales (`privacy.pii_locales`), the detector confidence floor (`privacy.detect.min_confidence`), the egress limits (`privacy.egress`) and `privacy.pseudonym.role_hints` are restricted settings: a project file may not set them unless it is trusted.

There is no setting that turns off the egress guard, the ledger or redaction, and consent to send to a remote provider is not a setting either, because a scanned repository could set it. Consent is a per-user state, the `--accept-egress` flag, or `CODEKAVACH_ACCEPT_EGRESS=1` for CI (decision D8 of ADR-0006).

## Project trust

In CI and pull-request scans the project file is written by whoever opened the pull request, so it is only partly trusted. Two rules follow.

**It may tighten privacy but not loosen it.** A project file that lowers `privacy.level`, switches on `llm.allow_remote` or `llm.allow_command_providers`, or otherwise loosens a tighten-only key is refused (CK-CFG-041). The keys marked "tighten-only" in the reference are the ones concerned.

**An untrusted project may not set what decides where code goes, what runs or what the analysis can see.** Providers, endpoints, secret references, executable paths, plugin allow-lists and integration targets are among the keys marked "restricted" in the reference. So are the built-in analysers (`engines.native.*`), their rule packs (`engines.rule_packs`, `engines.rule_paths`), `sca.enabled`, `sca.min_severity`, the whole `[taint]` and `[analysis]` sections and `[privacy.literals]`: a repository that could empty the rule packs, set `taint.unknown_callee = "block"` or a very low limit could hide its own flaws from the review. It may name one of your providers in `llm.default_provider`, but not a preset that you have not configured, because naming one adds it (`test_a_project_cannot_add_a_preset_by_naming_it`). An untrusted project file that sets one is refused (CK-CFG-040):

<!-- expect: CK-CFG-040 -->
```toml-invalid
[llm.providers.hosted]
kind = "openai-compatible"
base_url = "https://llm.internal.examplebank.example/v1"
model = "internal-model"
```

and so is one that loosens a tighten-only key:

<!-- expect: CK-CFG-041 -->
```toml-invalid
[privacy]
level = "L1"
```

The prompt-injection defence, `[llm.defence]`, is restricted as a whole, because the scanned repository is the attacker in that threat model: even a trusted project may only tighten it. Its keys:

- `canary` and `canary_fail_closed` (both on): every reviewer puts a random token in the material and tells the model never to write it. An answer that contains it, even with changed case or inserted spaces, is discarded (`test_a_canary_is_new_each_time_and_found_after_mangling`); with `canary_fail_closed` the scan also stops sending anything further, and the candidates not yet reviewed are recorded as `llm_defence_halted` with their engine findings intact (`test_a_leaked_canary_stops_every_reviewer_of_the_scan`).
- `datamark` (off): prefixes every line of extra context and earlier answers with a per-request mark. The payload itself is never changed, because the egress guard checks its exact bytes (`test_datamarking_touches_only_codekavach_text`).
- `dismissal_requires_citation` (on): a model that calls a high-confidence engine finding "not vulnerable" without citing a line of the material leaves the finding as it was.
- `injection_finding` (on) and `instruction_globs`: report text addressed to a model in code, configuration and the files coding agents read as instructions (`AGENTS.md`, `CLAUDE.md`, `.cursorrules` and the rest of the default list).
- `max_candidates_per_scan` (500): the most candidates one scan sends for review, most severe first; the rest are recorded as not reviewed. `max_payload_lines` (400): a longer payload is not sent and is recorded as `llm_payload_too_long`. A slice is cut to fit: at L1 and L2 a file that is longer falls back to the function of the finding.

The material is always fenced with a delimiter built from a fresh 128-bit nonce; this is not a setting. If the material already contains the delimiter after one regeneration, the request is refused rather than sent with an ambiguous boundary.

The fix for the first is to move the provider to your user file, as in [Providers and keys](#providers-and-keys). If you have reviewed the file and want its restricted keys honoured, trust the project:

```console
codekavach config trust
codekavach config trust --list
codekavach config untrust
```

Trust is stored by the SHA-256 of the file, so it lapses as soon as the file changes and you are asked again. Other ways to grant it for one run are the `--trust-project-config` flag and `CODEKAVACH_TRUST_PROJECT_CONFIG=1`; an organisation policy can switch all three off (`project_config.allow_trust = false`).

For CI on pull requests from forks: do not trust the checkout. Keep restricted settings in a file outside the repository and pass it with `--config`. A file named by `--config` that lies outside the project root is treated as operator-supplied, like your user file; one inside the project root is treated like a discovered project file. The project root is derived from the scan target, not from the `--config` path.

## Troubleshooting

Start with three commands:

```console
codekavach config validate
codekavach config path
codekavach config show --origin
```

`config validate` reports every problem with its code, the file and the line, and exits 2 when there is an error. `config path` shows which files exist and where the trust store and the policy would be. `config show --origin` shows where each value came from, which answers most "why is this value set?" questions; add `--section scan` to see one table.

| Symptom | Likely code | What to do |
|---------|-------------|------------|
| "unknown key" | CK-CFG-002 | A misspelt key or section. The message suggests the nearest known key. |
| "may not be set by an untrusted project configuration" | CK-CFG-040 | Move the key to your user file, or trust the project (see above). |
| "loosens a setting that it may only tighten" | CK-CFG-041 | Remove it from the project file. |
| "looks like a secret value" | CK-CFG-010 | Replace the value with a reference. |
| A key reference does not resolve | CK-CFG-012 | `codekavach config key status` shows which reference failed. |
| "privacy level below the floor" | CK-CFG-037 | Raise the level, or ask for the floor to be changed at its source (`config show --origin` names it). |
| "organisation policy" | CK-CFG-050 to CK-CFG-056 | The policy is read from a system location; its file and your organisation's administrator are the source. |
| An environment variable is ignored or rejected | CK-CFG-060 | Settings variables use the form `CODEKAVACH_<SECTION>__<KEY>`, with two underscores between parts. |

Every code, with its cause and fix, is in the [error codes](error-codes.md). The generated [key reference](reference.md) lists each setting with its type, default, environment variable and markers.
