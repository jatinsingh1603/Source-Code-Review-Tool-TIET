# Using the command line

Owning epic: E05 (issue E05-33). Related: the generated [command-line reference](../reference/cli.md), [exit codes](../reference/exit-codes.md), [JSON output](../reference/cli-json-output.md), [global options](../reference/cli-global-options.md), [consent](../reference/cli-consent.md), [network behaviour](../reference/cli-network-behaviour.md), [`doctor`](../reference/cli-doctor.md) and the [configuration guide](../configuration/README.md).

This guide takes you from an installed tool to an audited report, and from there to a gated pipeline. It is written for two readers: a security engineer at a client (sections 1 to 6, 9 and 10) and a DevOps engineer (sections 7 and 8). Every section can be read on its own, so a command is repeated where it is needed instead of pointing back. The reference pages list every option; this page says which ones to reach for.

In the examples the program is called `codekavach`. From a checkout without an activated environment, put `uv run` in front of it. The examples use synthetic values only (`kavachbank`, `accrue_premium_interest`).

## What CodeKavach does and does not do

- It reviews source code and reports findings. It does not fix code and does not open pull requests.
- The evidence in a report is text snippets from the code, so a report holds client code. Treat it with the classification of the code.
- With the `mock` or `replay` provider, the ledger shows what would have been sent. Nothing was transmitted.
- A check that a listed term does not occur verbatim in the stored payloads does not measure structural leakage, which is what the shape of the code can reveal. The leakage evaluation measures that.

## What needs an extra

Every command on this page is part of the program. Two need packages that are installed on request: `codekavach serve` the extra `server`, and PDF, Word and Excel reports the extra `reports`. Without them the message names the extra. The guide is checked against the command tree by `tests/docs/test_cli_guide_commands.py`, and `tests/unit/cli/test_backends_resolve.py` checks that each command finds the code behind it.

## 1 Install and check your setup

CodeKavach needs Python 3.12 or later. From a checkout:

```console
$ uv sync
$ codekavach version
codekavach 0.1.0.dev0
$ codekavach doctor
PASS  runtime:python              3.12.3
PASS  runtime:package             0.1.0.dev0
PASS  runtime:platform            Linux x86_64, stdout utf-8
PASS  config:valid                profile none, 0 warnings
PASS  config:data-files           the 8 data files are there
PASS  storage:state-dir           does not exist yet and can be created
PASS  storage:artefacts           0 scan(s), 0 stored result(s)
PASS  storage:database            no database yet; the first scan creates it
PASS  parsing:grammar:python      grammar loads, version 0.9.0
PASS  parsing:grammar:javascript  grammar loads, version 0.9.0
PASS  parsing:grammar:typescript  grammar loads, version 0.9.0
PASS  parsing:grammar:java        grammar loads, version 0.9.0
PASS  parsing:grammar:go          grammar loads, version 0.9.0
PASS  parsing:grammar:kotlin      grammar loads, version 0.9.0
PASS  parsing:grammar:php         grammar loads, version 0.9.0
PASS  parsing:grammar:csharp      grammar loads, version 0.9.0
PASS  parsing:grammar:ruby        grammar loads, version 0.9.0
PASS  parsing:grammar:c           grammar loads, version 0.9.0
PASS  parsing:grammar:cpp         grammar loads, version 0.9.0
PASS  privacy:ner-model           name recognition is off (privacy.detect.ner)
PASS  privacy:secret-engines      none configured (privacy.detect.external)
PASS  privacy:domain-terms        no domain terms are listed
WARN  secrets:keyring             the keyring backend is insecure and is refused
PASS  plugins:load                every allowed plugin loads
PASS  plugins:pipeline            0 stages resolve into a valid order
PASS  provider:mock:configured    kind mock
SKIP  provider:mock:reachable     use --probe-providers
hint  secrets:keyring             install a keyring backend or use passphrase mode
22 passed, 1 warning, 0 failed, 1 skipped
```

Versions, platform and the keyring line differ between machines. `doctor` diagnoses and changes nothing. It exits with 1 when a required check failed (with `--strict`, also on a warning) and with 0 otherwise. A `WARN` is an optional tool that is missing, such as a keyring or an analysis engine, and the checks are listed in [cli-doctor.md](../reference/cli-doctor.md). `doctor` sends nothing over the network unless you pass `--probe-providers`.

## 2 First scan without any API key

The `offline` profile uses the `mock` provider, so nothing leaves the machine and no key is needed.

```console
$ codekavach init
wrote /path/to/proj/codekavach.toml
recommended: add .codekavach/* and codekavach-report/ to .gitignore (or run again with
--update-gitignore)
Next steps:
  1. Provide a key: export ANTHROPIC_API_KEY=... or codekavach config key set primary
  2. Check the configuration: codekavach config validate
  3. Scan: codekavach scan .
$ codekavach scan . --profile offline
         Scan
scan_01M4AZVWZEBM2972Q1
       4GCY9GS8
┌──────────┬──────────┐
│ Severity │ Findings │
├──────────┼──────────┤
│ critical │        0 │
│ high     │        0 │
│ medium   │        0 │
│ low      │        0 │
│ info     │        0 │
└──────────┴──────────┘
findings: 0
threshold: none; the severity gate is disabled
LLM provider: mock (local), level L3, payloads recorded: 0, blocked by guard: 0
provider is local/mock: payloads were recorded but not transmitted
next: codekavach privacy inspect --scan scan_01M4AZVWZEBM2972Q14GCY9GS8
next: codekavach report --scan scan_01M4AZVWZEBM2972Q14GCY9GS8
```

`init` writes a commented `codekavach.toml` and changes nothing else; `--stdout` prints it instead and `--minimal` leaves out the comments. The caption of the table is the scan id, wrapped to the width of the table, and the rows are the findings by severity. Then come the threshold, the provider with its privacy level, and the number of payloads that were recorded or blocked by the egress guard. The `next:` lines name the commands that continue from this scan. When `auto` finds no provider it may use, the warning `provider_fallback_mock` gives the reason before the scan starts ([notices](providers.md#notices-about-the-model-review)). The warning `no_stages` goes to stderr, as every diagnostic does: stdout holds the result and stderr holds the rest.

The `offline` profile switches the severity gate off (`threshold: none`). A scan with another profile has a gate, so its exit code can be 1 (section 7).

### Other targets and narrower scans

The target can also be one file, an archive, a git URL or standard input:

```console
$ codekavach scan services/pay/app.py
$ codekavach scan code.tar.gz
$ codekavach scan https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET.git --ref v1.2 --git-credential env:GIT_TOKEN
$ cat handler.py | codekavach scan - --stdin-filename handler.py
$ codekavach scan . --diff-since main --subproject services/api
```

A file you name is scanned where it lies, also when an ignore rule matches it; nothing beside it is read, so a data flow that crosses into another file is not seen, and its scan leaves the findings of other files as they were. An archive is extracted into a private directory under the scan state, with limits on size, entry count, compression ratio and path shape; an entry that would leave that directory, and every link, is refused or skipped. A clone is shallow (`--depth`, default 1), runs no hooks, checks out no symlinks and fetches no submodule or LFS object; the credential is read from the reference you give and sent to git through its environment. `--diff-since` reviews a change; the next section describes it. `--subproject` is repeatable and takes a directory that holds a detected manifest. What a narrowing left out is recorded in the `ingest.coverage` artefact and stated in the limitations section of the report, so a smaller scan is not reported as a complete one. A `not_analysed` warning after the scan names the files that were too large or not readable, the languages without rules or data-flow analysis, and the engines and stages the configuration switched off. The working directory is removed at the end of the scan; `--keep-state` keeps it. A local repository is only read: git fetches nothing for it and runs no program that its configuration names. If that configuration names a content filter of its own, the uncommitted-changes flag is not known and `--diff-since` cannot compare: every finding counts, with a warning.

### Review a change

```console
$ codekavach scan . --diff-since origin/main
$ codekavach scan . --diff-since origin/main --gate all
$ codekavach scan . --diff-since origin/main --diff-files-only
```

`--diff-since BASE` reads the whole project and then says which findings the change is answerable for. BASE is a git ref, or the id of an earlier scan of the project. The base commit is exported into a private directory in the state directory, analysed there by the same rules and engines, and removed; no model is asked about it. Uncommitted and untracked files belong to the change.

| State | The finding |
|-------|-------------|
| `introduced` | is new, and the change wrote a line of it |
| `exposed` | is new although its own lines did not change, for example because the change removed a check in another file |
| `existing` | is in the base too |
| `unknown` | could not be compared: the base cannot be read, or an engine gave no result for it |

- **Gate.** `--gate new` is the default with `--diff-since`: existing findings are listed and do not fail the scan, all others count. `--gate all` counts every open finding.
- **Review.** Only findings that count are prepared for a model. An existing one keeps its deterministic result and says "not reviewed: existed before this change".
- **Suppressions.** An entry that the change adds to the suppressions file or the baseline, or an inline marker it adds, has no effect on its own findings; the summary says how many it names.
- **Settings.** What is scanned, how it is analysed and what counts follows the `codekavach.toml` of the base, so a change cannot exclude its own files or lower `scan.fail_on`; a warning says when that made a difference. When git cannot find the base, as in a shallow clone, a `scan.fail_on` of `critical` or `none` in the project file is not used and the default applies; pass `--fail-on` to choose. Privacy settings of the change apply at once, and so do flags, environment variables and a `--config` file outside the repository.
- **No base.** A ref that does not exist, or a shallow clone without the commit, makes no finding old: every finding counts and a warning says why. Fetch the base first (`git fetch origin main`).
- **Unread files.** A warning says when a source file that the change adds or alters could not be read or parsed (too large, too deep, too slow to parse, too many syntax errors, binary content, an unknown encoding, or a link to a file of another kind). Nothing was looked for in it, so read it yourself, or set `scan.fail_on_unread = true` to fail the gate on it. The setting is read from the `codekavach.toml` of the base, so a change cannot switch it off for itself; your user file, `CODEKAVACH_SCAN__FAIL_ON_UNREAD` and an organisation policy (`[lock]`) can set it too. A changed file in a directory that the scan leaves out, such as `build/` or `vendor/`, is not among them; a second warning says how many there are.
- **Files only.** `--diff-files-only` reads the changed files and nothing else. It is faster and does not see what the change does to other files; every finding counts.

The reasons are in [ADR-0030](../adr/0030-a-change-is-judged-by-its-base.md).

## 3 See exactly what would be sent

Before you let any code go to a provider, look at what would be sent. Three commands show it, and they apply to the `mock` provider too, where the ledger records what would have been sent.

```console
$ codekavach privacy inspect --list
$ codekavach privacy ledger show
$ codekavach privacy ledger verify --check-terms terms.txt
```

- `privacy inspect` shows the original code next to the exact payload prepared for the model. `--list` prints only the table of payloads, `--limit` and `--file` select pairs, and `--candidate` picks a candidate by its id.
- `privacy ledger show` lists the recorded requests as metadata. It does not print payload text. `--outcome blocked` lists what the guard refused.
- `privacy ledger verify` recomputes the hash chain of the ledger and checks the stored payloads against their hashes. `--check-terms` takes a file with one sensitive term per line (four characters or more) and fails when a term occurs verbatim in a stored payload. `--ignore-case` also matches other capitalisation. A failed check exits with code 3.

`privacy inspect` shows the original code next to the exact payload recorded in the ledger; `--html PATH` also writes both columns to one local page (it contains client code, so keep it out of anything you send). The ledger commands are in this build: a project whose scans sent nothing has an empty ledger and `privacy ledger verify` says `nothing to verify: the ledger has 0 records`. When the stored scans say more was sent than the ledger holds, because entries or the whole chain were removed, it fails with exit code 3.

A terms file for the check holds terms like these:

```text
accrue_premium_interest
kavachbank
```

`codekavach privacy notice` prints the notice that the first run shows, for the effective settings, without marking it as shown.

> **What this does not protect.** What a payload still discloses is measured by the evaluation harness, not assumed to be zero. At levels L2 and L3 the control flow of a slice, the shape of string literals and the names of public library APIs are still visible to the provider. The term check shows that the terms you listed do not occur verbatim. It does not show that no meaning can be inferred from what remains; read "Known limits" in the repository `README.md` before you rely on a level for a sensitive path.

## 4 Choosing a privacy level and a provider

The privacy level says how much of the code is changed before it is sent. The strictness order is L1, L2, L3, L4, then L0, so L0 is the strictest.

| Level | What is sent | Meant for |
|-------|--------------|-----------|
| L0 | Nothing leaves. Only local engines or a local model | Air-gapped |
| L1 | Secrets and personal data replaced by typed placeholders | Trusted local or private model |
| L2 | L1, and identifiers, literals and comments pseudonymised | Private cloud tenancy |
| L3 | L2 applied to the minimal slice only (the default) | Public LLM APIs |
| L4 | No code; abstract data-flow facts and questions | Crown-jewel paths |

`--privacy-level` sets the level for one run and cannot go below the floor in `privacy.min_level`. The minimum of the provider's trust tier and the path rules in the configuration can make the level stricter for a provider or a file.

List the providers and the state of their credentials. Nothing is contacted.

```console
$ codekavach providers list --check-secrets
   id    kind  model  enabled  locality  host  tier   min level  credential    adapter
*  mock  mock  -      yes      local     -     local  L1         not-required  missing
default: mock (llm.default_provider = "auto")
```

The `adapter` column says whether this build has the adapter for the kind. `codekavach providers test` sends a constant probe and reports whether the provider answers; the probe is recorded in the egress ledger.

A provider and its key belong in your user configuration file, not in the project file. A project file is written by whoever controls the repository, so an untrusted one may not set providers, endpoints or secret references (see "Project trust" in the [configuration guide](../configuration/README.md)). The key is a reference, not a value (the loader refuses a plaintext key, E03-19):

```toml
[llm.providers.primary]
kind = "anthropic"
model = "claude-sonnet-5-5"
api_key = "env:ANTHROPIC_API_KEY" # pragma: allowlist secret

[privacy.egress]
provider_host_allowlist = ["api.anthropic.com"]
```

`codekavach config path` shows where the user file is, and `codekavach config key status` says whether a reference resolves.

**Consent.** CodeKavach does not contact a remote provider until a person has approved it for that provider and level ([consent](../reference/cli-consent.md)). A `mock`, a `replay` or a local provider needs none. The approval comes from, in this order: a stored grant, `--accept-egress` for one run, `CODEKAVACH_ACCEPT_EGRESS=1` for one process, or the question that `scan` asks on a terminal. Without one the run stops with exit code 3 before any work is done:

```console
$ codekavach scan . --provider primary
error[consent_required]: remote provider 'primary' has not been approved for level L3
hint: run 'codekavach privacy consent grant --provider primary' on a terminal, or pass --accept-egress for this run
```

Grants are kept per user, and a grant covers the level it was given for and every stricter one.

```console
$ codekavach privacy consent status
no consent has been recorded
store: /path/to/home/consent.json
$ codekavach privacy consent grant --provider primary
$ codekavach privacy consent revoke --provider primary
```

`privacy consent grant` shows the provider, the host, the model and the level, and asks. `--yes` approves without asking, and revoking with `--all` removes every grant.

## 5 Working offline

`--offline` opens no connection outside the machine: no remote provider and no integration. A command that needs the network is skipped or refused.

```console
$ codekavach scan . --offline --no-llm
$ codekavach scan . --profile airgapped
```

`--no-llm` runs the deterministic engines only. The built-in `airgapped` profile goes further: it sets the privacy level and its floor to L0, forbids remote providers (`llm.allow_remote = false`) and switches the GitHub and MCP integrations off. With it, `scan` prints `LLM provider: mock (local), level L0`. Which commands can reach the network at all is listed in [network behaviour](../reference/cli-network-behaviour.md), together with the tests that measure it.

## 6 Reports

`scan` writes the report formats that the profile or `--format` names, into the directory of `--output-dir` (default `codekavach-report`). The formats are `html`, `pdf`, `sarif` and `json`. The `report` command renders the reports of a stored scan again, without scanning:

```console
$ codekavach report --scan latest --format html --format sarif --output-dir codekavach-report
```

`--format` can be repeated or given as a comma-separated list, `--name` sets the file name without the extension, and `--no-overwrite` keeps existing files. Without `--format` it writes the configured formats that have a renderer (HTML, and PDF with the `reports` extra) and warns about the others. PDF output needs system libraries and a font that covers Devanagari; `codekavach doctor --category report` checks both. The paths of the written files are in the `report_files` list of the JSON result (section 8).

A report holds code snippets as evidence. Keep the report directory out of version control and give it the access of the code itself; `codekavach init --update-gitignore` adds it to `.gitignore`.

### Signing a report, and checking one you received

```console
$ openssl genpkey -algorithm ed25519 -out ~/keys/report-signing.pem && chmod 600 ~/keys/report-signing.pem
$ openssl pkey -in ~/keys/report-signing.pem -pubout -out report-signing.pub
$ export CODEKAVACH_REPORTING__INTEGRITY__SIGNING_KEY_REF=file:$HOME/keys/report-signing.pem
$ codekavach report --scan latest --format html,pdf
$ codekavach verify codekavach-report --public-key report-signing.pub
```

With a signing key, `report.manifest.json` carries an Ed25519 signature, which covers every report file through its hash. Give `report-signing.pub` to the recipient by another route than the report. `verify` takes a report folder, a manifest or a downloaded `attestation.json` and exits 3 when a file is missing or changed, the digest does not recompute, or the signature does not fit. With `--public-key` it also fails for another signer and for an unsigned document; without it, it warns that the signer is not confirmed. The key is a secret reference (`env:`, `keyring:` or `file:`), an untrusted project configuration cannot set it, and a key that cannot be used stops `report` before anything is written.

### Findings of a stored scan, and scans of a sub-directory

```console
$ codekavach scan services/pay                      # one directory of a repository
$ codekavach --json findings services/pay           # its findings, for a script or an editor
$ codekavach findings services/pay --format sarif   # the same as SARIF, for code scanning
```

A scan is stored with the project, which is the directory of `codekavach.toml` or else the top of the git repository, also when it read only a directory below it. `findings`, `report`, `baseline create`, `diff` and `sync github` accept any directory of the project. `latest` is the newest scan that read all of that directory; without one it is the newest scan of a directory inside it.

- `findings` prints only the findings that lie in the directory you name, with paths relative to it. The SARIF form and the issues of `sync github` name files from the top of the repository, because that is where GitHub looks for them.
- `scanned_directory` in the JSON result is the directory the scan read, relative to the project (`.` for all of it). `complete` is `false` when the scan or the directory you asked for covers only part of the project, the scan was narrowed with `--diff-files-only` or `--subproject`, or a stage of it failed (`failed_stages` names it). `change` says what a `--diff-since` scan was compared with and counts its findings by state; `suppressed_and_known` lists what a suppression or the baseline names, with who approved it, why and until when, and every entry that has no effect. `sync github` closes no issue of a scan that is not `complete`, because a finding that is absent may only not have been looked for.
- The fingerprint of a finding includes its path from the project directory, so a scan of the whole project and a scan of one of its directories give the same defect the same fingerprint, and a baseline or an issue made from one covers the other. A directory with its own `codekavach.toml` is a project of its own. Baselines and issues of older versions, whose paths started at the scanned directory, are still recognised ([ADR-0020](../adr/0020-fingerprints-start-at-the-project-root.md)).

### One finding in full, and what a coding assistant may read

```console
$ codekavach findings show find_01ABC...            # one finding with its text and code, for you
$ codekavach findings show find_01ABC... --project services/pay
```

`codekavach-mcp` lets a coding assistant scan a project and read its findings. The assistant may send what it reads to the provider of its model, so the server is off until you set `integrations.mcp.enabled = true` in your user configuration, and what it tells depends on where that model runs:

| `integrations.mcp.assistant_tier` | The assistant reads |
|---|---|
| `public` (default) | Id, severity, status, weakness class, engine, lines, the text of a rule that ships with CodeKavach, a token for the file and the command above for you to run. No file name, no title, no text about your code and no text of your own rules. |
| `private` | Also the title, the description and the advice, after secrets, personal data and your listed domain terms were replaced. Names of functions and tables stay in them. |
| `local` | The whole finding, for a model that runs on this machine. |

`share_paths = true` adds file names, and `share_code = true` adds the evidence lines at `private` and `local`. A finding in a file that your [policy](privacy-policy.md) keeps from every model gives only its id and severity at every tier, and one in a file at L0 at every tier but `local`. The same holds for code and values that you registered with `codekavach privacy protect`, and for the copies of that code. A finding in a file at L4 is told as at `public`, except at `local`. An assistant can ask for a scan at a stricter privacy level than yours, not at a weaker one, and only with the provider you configured.

Every answer is recorded beside the egress ledger before it is given: the tool, the tier, the finding ids, the size and the SHA-256, but no text of it. `codekavach privacy ledger show` and `verify`, the reports and the attestation list these answers apart from the payloads. When an answer cannot be recorded, for example because the key of the ledger is not available, the assistant gets an error and no data. The assistant names the directory it asks about, and a setting in your user configuration holds for every project you can open; to allow one project only, set `CODEKAVACH_INTEGRATIONS__MCP__ENABLED` in the assistant's configuration of that project. The settings govern this server only: an assistant that can open your files or run commands reads them without it.

### Check what changed before the commit

`codekavach hook check` compares the files on disk with the last commit and reports only what the change introduced, or exposed in another file by removing a check. It runs the deterministic engines on this machine. No model is asked and nothing is sent, whatever provider is configured.

```console
$ codekavach hook check                      # everything that changed since HEAD
app/find.py:20: critical, introduced: A database call receives query text that was built by string interpolation. (CWE-89) [find_01ABC...]
1 new since the last commit, 62 older, checked in 8.4 s
$ codekavach hook check app/find.py          # this file, and what it exposed elsewhere; others are counted
$ codekavach hook recheck find_01ABC...      # is it still reported after the fix?
$ codekavach hook print --for claude-code    # configuration for claude-code, cursor, copilot or git
```

- Exit code 1 means a new finding at or above `--fail-on` (default `scan.fail_on`), 4 that nothing, or not everything, was checked. `--timeout` (60 seconds) ends a check that takes too long with "not checked". `--advisory` reports and always exits with 0. A [gate rule](../configuration/gate.md) counts here too, and a line below the finding says which one decided. All codes are in the [reference](../reference/exit-codes.md#codekavach-hook).
- The whole project is analysed, so the time grows with it. The first check fills a cache below `.codekavach/hook`; raise `--timeout` for a large repository. A check is no scan: `findings` and `report` still use your last one.
- In a directory without a commit there is nothing to compare with, and every finding counts as new. A named file that no engine reads is listed as `not analysed`.
- An edit of `codekavach.toml` or of the suppressions does not decide about its own findings; the settings of the last commit do.
- `recheck` takes an id or a fingerprint of a check or of the last scan. It answers `not_reported`, `still_reported`, `changed` (another statement with the same weakness at that place) or `not_checked`, for example for a finding that only a model made.

`hook print` shows the text and the file it belongs in; it changes no file. For the pre-commit framework, use the hook `codekavach-changes` of this repository.

**With a coding assistant.** The printed hook runs after each edit and gives the assistant the findings of its change. What it may read follows the settings of the section above: nothing until `integrations.mcp.enabled` is true, then by `assistant_tier`, and every answer is recorded. The assistant hears nothing when a check found nothing new, and reads `"checked": false` when it did not finish. Claude Code is asked to act on a finding at or above the threshold; Cursor and GitHub Copilot get it as context. None of them can undo an edit, and an assistant can ignore what it reads, so keep the gate of the pull request.

The MCP server offers the same as the tools `scan_changes` and `recheck_finding`. It supports the protocol versions 2024-11-05 to 2025-11-25 and 2026-07-28, and a client can cancel a running call.

### Baselines, suppressions, secrets and diffs

These commands work on stored scans and local files; none of them opens a connection.

```console
$ codekavach baseline create .            # record the latest scan's findings as accepted
$ codekavach baseline show .
$ codekavach baseline clear .
$ codekavach suppress list .
$ codekavach secrets scan . --history
$ codekavach diff scan_01H... latest --target .
```

- `baseline create PATH` writes the fingerprints, rule ids and locations of a stored scan (`--scan ID`, default the latest) to `aggregate.baseline_file`, by default `.codekavach/baseline.json`. A finding that a suppression names is left out, because its entry may end. Later scans treat the recorded findings as known: they are listed as such, not counted by the gate and not sent for review. An existing baseline is replaced only with `--force`. The file holds no code and no secret values: commit it, and the suppressions file with it, because the scan of a change believes only what its base holds. The `.gitignore` that CodeKavach writes into `.codekavach` lets git see these two files; if the `.gitignore` of your project names the whole directory, `config init --update-gitignore` or an edit by hand replaces that line. It is read again on every scan, also when no file changed. `baseline show` lists the entries and `baseline clear` deletes the file.
- `suppress list PATH` lists the entries of `aggregate.suppressions_file` (default `.codekavach/suppressions.yaml`) and every inline `codekavach:ignore` marker, with the justification and who approved it. A suppressed finding stays in every report with those details; it is not counted by the gate and not sent for review. An inline marker names a rule, may name an end and gives a reason: `codekavach:ignore[rule] until 2027-01-31 -- reason`. An entry without a justification or past its `expires` date, and a marker without a reason, is shown as `invalid` or `expired` because it silences nothing. The `path` of an entry may start at the project directory or at the scanned one. The command exits 1 when any such entry exists.
- `secrets scan PATH` runs the secret detectors over the files of a directory and prints one row per hit with the type, the confidence and a mask: at most the first two characters and the length. The value is not printed, logged or put in the JSON result. `--history` (or `secrets.history = true`) also reads the lines added by the last `secrets.history_max_commits` commits and reports credentials that are no longer in the working tree, with the short commit hash. The exit code is 1 when anything is found. A credential found in history is still valid until it is rotated; deleting the line does not revoke it.
- `diff SCAN_A SCAN_B` compares two stored scans of the project in `--target` (default the current directory) by finding fingerprint and lists what is new in B, what is fixed (only in A) and how many are unchanged. A finding outside the directory that B read is counted as `not_scanned`, not as fixed. `latest` is accepted for either argument. The exit code is 1 when there are new findings, so a pipeline can gate on regressions.

The `--json` results of these commands use the envelope of section 8; they carry titles, severities and locations of findings, without evidence.

## 7 CI pipelines

The `ci` profile is meant for a pipeline run. It fails the scan on findings of high severity, writes SARIF, JSON and HTML reports, limits the model requests to 200 and does not ask questions. A session is non-interactive when `CI` is set, when `--json` or `--no-input` is given, or when stdin or stderr is not a terminal. A question that cannot be asked is answered no, so a missing approval fails with an error that names the flag to pass.

| Option | Effect |
|--------|--------|
| `--gate-rule RULE` | Watch (`monitor`), show (`comment`) or `block` the findings that match: `"monitor rule=taint.*"`. Repeatable; see [gate rules](../configuration/gate.md) |
| `--decisions FILE` | Apply the approved decisions of the team, exported from the server |
| `--fail-on LEVEL` | Exit 1 when a finding at or above `critical`, `high`, `medium`, `low` or `info` exists; `none` switches the gate off |
| `--strict-privacy` | Exit 3 when the egress guard blocked a payload (without it the guard still refuses the payload and the exit code follows the findings) |
| `--strict` | Exit 4 when a stage failed and the scan went on, or when the model review did not work and no code finding got one |
| `--accept-egress` or `CODEKAVACH_ACCEPT_EGRESS=1` | Approve sending to the remote provider for this run |

**Exit codes.** `0` is clean. `1` is findings at or above the threshold. `2` is a usage, configuration or missing back end problem. `3` is a privacy control that refused the run. `4` is an internal failure, and `130` is a cancelled run. When several apply, the most severe wins: 4, then 3, then 1, then 0 ([exit codes](../reference/exit-codes.md)). A shell step that tells them apart:

```console
$ codekavach scan . --profile ci --json > result.json; code=$?
$ case $code in
    0) echo "clean" ;;
    1) echo "findings at or above threshold"; exit 1 ;;
    3) echo "privacy control refused the run"; exit 1 ;;
    *) echo "tool error ($code)"; exit $code ;;
  esac
```

**GitHub Actions.** The job installs CodeKavach, scans with the `mock` provider (no secret is needed), uploads the report directory and fails on every non-zero exit code. A finding (1) and a refusal (3) are reported as results; an internal failure (4) gets its own message.

```yaml
name: codekavach
on: pull_request
permissions:
  contents: read
jobs:
  review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: astral-sh/setup-uv@c18668ad3cf93ea998bef934396af7bb5c839dc7 # v10.2.0
      - name: Install CodeKavach
        run: |
          uv tool install git+https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET
          uv tool dir --bin >> "$GITHUB_PATH"
      - name: Scan
        run: |
          code=0
          codekavach scan . --profile ci --provider mock --json > result.json || code=$?
          case $code in
            0) echo "clean" ;;
            1) echo "::error::findings at or above the threshold" ;;
            3) echo "::error::a privacy control refused the run" ;;
            4) echo "::error::internal failure in CodeKavach; report it with the output of codekavach doctor" ;;
            *) echo "::error::codekavach exited with $code" ;;
          esac
          exit "$code"
      - name: Keep the reports
        if: always()
        uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a # v7.0.1
        with:
          name: codekavach-report
          path: |
            codekavach-report/
            result.json
          if-no-files-found: ignore
```

The tool is installed from the project repository. Pin the reference to a commit (`...Tool-TIET@<commit>`), as you pin the actions, so that the pipeline does not change when the repository does.

**GitLab CI.**

```yaml
codekavach:
  image: python:3.12
  variables:
    UV_TOOL_BIN_DIR: /usr/local/bin
  script:
    - pip install uv
    - uv tool install git+https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET
    - |
      code=0
      codekavach scan . --profile ci --provider mock --json > result.json || code=$?
      case $code in
        0) echo "clean" ;;
        1) echo "findings at or above the threshold" ;;
        3) echo "a privacy control refused the run" ;;
        4) echo "internal failure in CodeKavach; report it with the output of codekavach doctor" ;;
        *) echo "codekavach exited with $code" ;;
      esac
      exit "$code"
  artifacts:
    when: always
    paths:
      - codekavach-report/
      - result.json
```

**A real provider in CI.** The key comes from the secret store of the platform, as an environment variable that the configuration refers to as `env:`. The provider belongs in a file that the pipeline writes outside the checkout and names with `--config`: a provider in the project file would be refused as untrusted, and a file outside the project root is treated as supplied by the operator. Consent for the run is given with `CODEKAVACH_ACCEPT_EGRESS`, because a configuration file cannot give it.

```yaml
      - name: Scan with a provider
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
          CODEKAVACH_ACCEPT_EGRESS: "1"
          CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE: passphrase
          CODEKAVACH_PRIVACY__VAULT__PASSPHRASE: env:CK_VAULT_PASSPHRASE
          CK_VAULT_PASSPHRASE: ${{ secrets.CK_VAULT_PASSPHRASE }}
        run: |
          cat > "$RUNNER_TEMP/codekavach.toml" <<'EOF'
          [llm.providers.primary]
          kind = "anthropic"
          model = "claude-sonnet-5-5"
          api_key = "env:ANTHROPIC_API_KEY" # pragma: allowlist secret
          [privacy.egress]
          provider_host_allowlist = ["api.anthropic.com"]
          EOF
          codekavach scan . --profile ci --provider primary --config "$RUNNER_TEMP/codekavach.toml" --strict --json > result.json
```

**When the model reviewed nothing.** The names in the code are replaced before anything is sent, and the vault that keeps the pairs needs a key. A CI runner has no keyring, so the example gives it a passphrase. Without a usable key nothing is sent: the scan reports what the analysis found, and says on stderr, in `data.notices`, in `data.review` and in the report that no code finding was reviewed, why, and the command that fixes it. The exit code then still follows the findings, because they are complete without a model and a pipeline should not stop on an outage of a provider. Pass `--strict` where a scan without its model review must not pass; it ends with 4.

A workflow that runs for a pull request from a fork does not receive the secret, so use the `mock` job there. Do not trust the project file of such a pull request (`--trust-project-config`), because its author controls it.

## 8 Machine-readable output

With `--json`, stdout holds exactly one JSON document, the envelope, on one line. Progress, warnings for people and errors go to stderr, so do not merge the two streams with `2>&1`.

```console
$ codekavach scan . --profile ci --json
{"schema_version":"1","codekavach_version":"0.1.0.dev0","command":"scan","ok":true,"exit_code":0,"data":{"threshold":{"fail_on":"high","exceeded":false,"counted":0},"scan_id":"scan_01M4AZNDNJN3G9J7N6886NSV4C","target":".","privacy_level":"L3","provider":{"id":"mock","kind":"mock","remote":false,"model":null},"summary":{"findings_total":0,"by_severity":{"critical":0,"high":0,"medium":0,"low":0,"info":0}},"egress":{"recorded":0,"blocked":0},"consent":{"source":"not-required"},"degraded_stages":[],"report_files":[],"state_dir":"/path/to/proj/.codekavach"},"warnings":[{"code":"no_stages","message":"no stages are installed; nothing was analysed","hint":null}],"errors":[]}
```

`ok` is true exactly when `exit_code` is 0, and the process exit code stays the authority. A scan with findings has `ok: false`, `exit_code: 1` and an empty `errors` list, so a consumer tells "completed with findings" from "failed" by `exit_code`. Keys that a consumer does not know are ignored; the envelope grows by adding keys ([JSON output](../reference/cli-json-output.md)).

`data.review` says what the model review came to: `status` (`complete`, `partial`, `none` or `nothing_to_review`), `code_findings`, `not_reviewed`, `reasons` (a count per reason code) and `by_model`, which is false when the `mock` or `replay` provider answered. It is `null` for a scan without a review.

Six recipes for `result.json`:

```console
$ jq '{ok, exit_code}' result.json
$ jq '.data.summary.by_severity' result.json
$ jq -r '.data.report_files[]' result.json
$ jq '.data.egress' result.json
$ jq -r '.data.review.status // "no review"' result.json
$ jq -r '.errors[0].code // "none"' result.json
```

They give, in this order: whether the run passed and with which code; the number of findings per severity; the paths of the report files; the totals of payloads recorded and blocked by the egress guard; whether the model reviewed the code findings; and the code of the first error, or `none`.

`--progress json` writes one JSON object per line to stderr while the scan runs, for a dashboard or a log collector:

```console
$ codekavach scan . --profile offline --progress json 2> progress.jsonl
$ jq -r '.event' progress.jsonl
scan.started
plan.resolved
scan.finished
```

The `--progress` modes are `auto`, `bar`, `plain`, `json` and `off`. The events of a stage run appear between `plan.resolved` and `scan.finished` once stages are installed.

Before the first request to a model server, `llm.estimated` (a line starting with `LLM estimate` in the `plain` and `bar` modes) says how many candidates, requests and tokens the review is expected to need, its cost when the provider has prices, and which limit of `llm.budget` would stop it early. See [prices and limits](providers.md#prices-and-limits).

## 9 Housekeeping

Each project keeps its state in `.codekavach/` (the vault, the ledger, the local database and the cache; `project.state_dir` changes it). Consent and the user configuration are per user, under the directory named by `CODEKAVACH_HOME` when it is set. Neither belongs in version control.

The vault holds the mapping between the original names and the pseudonyms that the provider saw. Its contents are not part of any output (invariant I3 in `docs/ARCHITECTURE.md`).

```console
$ codekavach vault status
$ codekavach vault rotate
$ codekavach vault destroy
```

- `vault status` shows metadata of the vault. `--unlock` unlocks it to count the entries. A warning says when the vault is under another key source than the configuration names, because a scan could not open it.
- `vault rotate` re-encrypts the vault under a new key and seals the egress ledger beside it with the same new key. Older mappings and payloads stay readable, with the new key only.
- `vault destroy` makes the mappings unreadable, then deletes the vault and its key. Past scans can no longer be mapped back, and an interrupted scan can no longer be resumed. It asks you to type the project name; `--yes` skips the question. The ledger stays: it is the record of what was sent, and holds pseudonyms.

Both changes are refused while a scan runs (`scan_in_progress`) or another process has the vault open (`vault_in_use`).

### Changing the key of the vault

| You want | Command | Then |
|---|---|---|
| a new key in the same place | `codekavach vault rotate` | nothing, for the keyring |
| a new passphrase | `codekavach vault rotate --new-passphrase env:NEW_VAULT_PASSPHRASE` | put the new passphrase where `privacy.vault.passphrase` looks for it |
| the key in another place | `codekavach vault rotate --key-backend keyring` (or `passphrase`, `kms`) | set `privacy.vault.key_source` to it |
| another key of the key-management service | `rotate --key-backend keyring`, change `privacy.vault.kms.key_id`, `rotate --key-backend kms` | set `privacy.vault.key_source` back to `kms` |

The command prints what the configuration still needs (`next_steps` in the JSON). It does not edit the configuration, and it takes no passphrase on the command line, where other users of the machine could read it: `--new-passphrase` takes a reference (`env:NAME`, `file:PATH` or `keyring:NAME`), and without one the passphrase is typed on the terminal. A passphrase needs 12 characters or more.

An interruption (Ctrl-C, a crash, a full disk, a power cut) leaves either the old key opening the vault and the ledger, or the new one opening both. The next command that opens either of them finishes the change or takes it back; it needs no key for that. [ADR-0045](../adr/0045-a-change-of-the-vault-key-is-journalled.md) has the design.

What a rotation and a destruction cannot do:

- A backup, a snapshot or a copy of the state directory keeps the old vault, and the old key opens it. After a leaked passphrase, delete those copies as well.
- `vault destroy` removes the key from the keyring. A passphrase you know and a key in a key-management service still open such a copy; the command says so. Overwriting a file does not reach every block of an SSD.
- The payloads in the ledger keep their data key, which is sealed under the new key. Whoever has an old copy of the ledger and the old key can still open its payloads, later ones included. They hold what a provider has received, not the mappings.
- Registered protected content (`codekavach privacy protect`) is keyed by the vault. After a destruction, scans send nothing until `protected.json` is deleted and the content is registered again.

Shell completion is generated for your shell and printed to stdout:

```console
$ codekavach completion bash > ~/.local/share/bash-completion/completions/codekavach
```

`bash`, `zsh`, `fish` and `powershell` are supported; [cli-completion.md](../reference/cli-completion.md) has the line for each.

## 10 Troubleshooting

| Symptom | Exit | What to run |
|---------|------|-------------|
| `error[server_extra_missing]`, or a format reported as `missing_optional_extra` | 2 | Install the extra the message names, for example `pip install 'codekavach[reports]'`. |
| `warning[no_stages]` and zero findings | 0 | Nothing was analysed because no analysis stage is installed. `codekavach plugins list` and `codekavach doctor --category plugins` show what is installed. |
| `error[consent_required]` | 3 | Approve the provider: `codekavach privacy consent grant --provider ID` on a terminal, or `--accept-egress`, or `CODEKAVACH_ACCEPT_EGRESS=1` in a pipeline. |
| `error[confirmation_required]` in a pipeline | 2 | The session is non-interactive. Pass the flag that the hint names (for example `--yes`). |
| Configuration refused as untrusted (`CK-CFG-040`, `CK-CFG-041`) | 2 | `codekavach config validate`. Move the provider to your user file, or pass a file outside the project with `--config`, or review the file and run `codekavach config trust`. |
| `warning[vault_key_unavailable]`, or `No code finding was reviewed by the model` | 0, or 4 with `--strict` | The vault has no usable key. Run the `export` line that the message gives and scan again. |
| `error[data_files_missing]`, or a warning with that code | 2 or 0 | `CODEKAVACH_DATA_DIR` names a directory without some of the files of `data/`. Copy the files the message names into it, or unset the variable. |
| `scan` exits with 1 | 1 | There are findings at or above the threshold. Read the summary and the report, or change the threshold with `--fail-on`. |
| `scan` exits with 3 under `--strict-privacy` | 3 | The egress guard blocked a payload. `codekavach privacy ledger show --outcome blocked` lists it. |
| `WARN provider:ID:configured` | 0 | The reference does not resolve. `codekavach config key status`, then set the variable or change the reference. |
| `WARN report:pdf` or `report:fonts` | 0 | `codekavach doctor --category report` prints the install hint for your platform. |
| The JSON is not parseable | | stdout and stderr were merged. Redirect stdout only, as in section 8. |
| An `error[...]` line that names an exception type | 4 | Run the command again with `--debug` for a traceback on stderr, and include the output of `codekavach doctor` in the report. Exception text is not printed because it can quote code. |
| The run was interrupted | 130 | Run it again. |

Two settings help in most cases: `--verbose` prints more diagnostics on stderr, and `--log-file PATH` writes redacted debug logs to a file with mode `0600`.
