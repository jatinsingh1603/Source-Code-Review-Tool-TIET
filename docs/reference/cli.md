# Command-line reference

This page is produced by tools/gen_cli_docs.py from the command tree. Do not edit it by hand.

Every command accepts `--help` / `-h`. The global options below are accepted before or after the sub-command. For a walk-through by task, see the [CLI user guide](../guide/cli.md).

## Contents

- [Global options](#global-options)
- [Exit codes](#exit-codes)
- [codekavach](#codekavach)
- [codekavach admin](#codekavach-admin)
- [codekavach admin reset-password](#codekavach-admin-reset-password)
- [codekavach baseline](#codekavach-baseline)
- [codekavach baseline clear](#codekavach-baseline-clear)
- [codekavach baseline create](#codekavach-baseline-create)
- [codekavach baseline show](#codekavach-baseline-show)
- [codekavach completion](#codekavach-completion)
- [codekavach config](#codekavach-config)
- [codekavach config init](#codekavach-config-init)
- [codekavach config key](#codekavach-config-key)
- [codekavach config key delete](#codekavach-config-key-delete)
- [codekavach config key set](#codekavach-config-key-set)
- [codekavach config key status](#codekavach-config-key-status)
- [codekavach config path](#codekavach-config-path)
- [codekavach config policy](#codekavach-config-policy)
- [codekavach config policy show](#codekavach-config-policy-show)
- [codekavach config policy sign](#codekavach-config-policy-sign)
- [codekavach config policy verify](#codekavach-config-policy-verify)
- [codekavach config profiles](#codekavach-config-profiles)
- [codekavach config schema](#codekavach-config-schema)
- [codekavach config show](#codekavach-config-show)
- [codekavach config trust](#codekavach-config-trust)
- [codekavach config untrust](#codekavach-config-untrust)
- [codekavach config validate](#codekavach-config-validate)
- [codekavach diff](#codekavach-diff)
- [codekavach doctor](#codekavach-doctor)
- [codekavach eval](#codekavach-eval)
- [codekavach eval detection](#codekavach-eval-detection)
- [codekavach eval leakage](#codekavach-eval-leakage)
- [codekavach eval redaction](#codekavach-eval-redaction)
- [codekavach eval techniques](#codekavach-eval-techniques)
- [codekavach findings](#codekavach-findings)
- [codekavach hook](#codekavach-hook)
- [codekavach hook check](#codekavach-hook-check)
- [codekavach hook print](#codekavach-hook-print)
- [codekavach hook recheck](#codekavach-hook-recheck)
- [codekavach init](#codekavach-init)
- [codekavach plugins](#codekavach-plugins)
- [codekavach plugins check](#codekavach-plugins-check)
- [codekavach plugins list](#codekavach-plugins-list)
- [codekavach privacy](#codekavach-privacy)
- [codekavach privacy consent](#codekavach-privacy-consent)
- [codekavach privacy consent grant](#codekavach-privacy-consent-grant)
- [codekavach privacy consent revoke](#codekavach-privacy-consent-revoke)
- [codekavach privacy consent status](#codekavach-privacy-consent-status)
- [codekavach privacy explain](#codekavach-privacy-explain)
- [codekavach privacy inspect](#codekavach-privacy-inspect)
- [codekavach privacy ledger](#codekavach-privacy-ledger)
- [codekavach privacy ledger show](#codekavach-privacy-ledger-show)
- [codekavach privacy ledger verify](#codekavach-privacy-ledger-verify)
- [codekavach privacy notice](#codekavach-privacy-notice)
- [codekavach privacy protect](#codekavach-privacy-protect)
- [codekavach privacy protect add](#codekavach-privacy-protect-add)
- [codekavach privacy protect add-values](#codekavach-privacy-protect-add-values)
- [codekavach privacy protect check](#codekavach-privacy-protect-check)
- [codekavach privacy protect list](#codekavach-privacy-protect-list)
- [codekavach privacy protect remove](#codekavach-privacy-protect-remove)
- [codekavach privacy score](#codekavach-privacy-score)
- [codekavach privacy terms](#codekavach-privacy-terms)
- [codekavach privacy terms check](#codekavach-privacy-terms-check)
- [codekavach privacy terms suggest](#codekavach-privacy-terms-suggest)
- [codekavach providers](#codekavach-providers)
- [codekavach providers list](#codekavach-providers-list)
- [codekavach providers test](#codekavach-providers-test)
- [codekavach report](#codekavach-report)
- [codekavach rules](#codekavach-rules)
- [codekavach rules bundle](#codekavach-rules-bundle)
- [codekavach rules list](#codekavach-rules-list)
- [codekavach rules show](#codekavach-rules-show)
- [codekavach rules test](#codekavach-rules-test)
- [codekavach rules validate](#codekavach-rules-validate)
- [codekavach sbom](#codekavach-sbom)
- [codekavach sca](#codekavach-sca)
- [codekavach sca list](#codekavach-sca-list)
- [codekavach sca sbom](#codekavach-sca-sbom)
- [codekavach sca status](#codekavach-sca-status)
- [codekavach sca update](#codekavach-sca-update)
- [codekavach scan](#codekavach-scan)
- [codekavach secrets](#codekavach-secrets)
- [codekavach secrets scan](#codekavach-secrets-scan)
- [codekavach selftest](#codekavach-selftest)
- [codekavach serve](#codekavach-serve)
- [codekavach serve init-admin](#codekavach-serve-init-admin)
- [codekavach suppress](#codekavach-suppress)
- [codekavach suppress list](#codekavach-suppress-list)
- [codekavach sync](#codekavach-sync)
- [codekavach sync github](#codekavach-sync-github)
- [codekavach sync pull-request](#codekavach-sync-pull-request)
- [codekavach vault](#codekavach-vault)
- [codekavach vault destroy](#codekavach-vault-destroy)
- [codekavach vault rotate](#codekavach-vault-rotate)
- [codekavach vault status](#codekavach-vault-status)
- [codekavach verify](#codekavach-verify)
- [codekavach version](#codekavach-version)

## Global options

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--config` | PATH |  | Configuration file to use instead of the discovered project file. |
| `--profile` | TEXT |  | Profile to apply (for example offline or ci). |
| `--privacy-level` | [L0\|L1\|L2\|L3\|L4] |  | Privacy level for this run; cannot go below the configured floor. Environment: `CODEKAVACH_PRIVACY_LEVEL`. |
| `--provider` | TEXT |  | LLM provider id to use. Environment: `CODEKAVACH_PROVIDER`. |
| `--model` | TEXT |  | Model of the selected provider. Environment: `CODEKAVACH_MODEL`. |
| `--offline` | flag | off | Open no connection outside this machine (no remote provider or integration). Environment: `CODEKAVACH_OFFLINE`. |
| `--json` | flag | off | Write machine-readable JSON to stdout. Environment: `CODEKAVACH_JSON`. |
| `--quiet`, `-q` | flag | off | Print only results and errors. Environment: `CODEKAVACH_QUIET`. |
| `--verbose`, `-v` | count |  | More diagnostics on stderr; repeat for more. Environment: `CODEKAVACH_VERBOSE`. |
| `--debug` | flag | off | Print tracebacks and debug logs on stderr. |
| `--log-level` |  |  | Lowest level of log events on stderr; wins over --verbose and --quiet. Environment: `CODEKAVACH_LOG_LEVEL`. |
| `--log-format` |  |  | Format of log events on stderr. Environment: `CODEKAVACH_LOG_FORMAT`. |
| `--log-file` | PATH |  | Also write redacted debug logs to this file (created with mode 0600). |
| `--no-input` | flag | off | Never prompt; a question that cannot be asked is answered no. |
| `--no-user-config` | flag | off | Ignore the user configuration file. |
| `--trust-project-config` | flag | off | Trust restricted keys in the project configuration for this run. |
| `--set` | KEY=VALUE (repeatable) |  | Override one setting; may be repeated. |

## Exit codes

```text
Exit codes:
  0    OK             completed; nothing at or above the threshold
  1    FINDINGS       completed; problems at or above the threshold
  2    USAGE          cannot run as invoked (options, configuration, input, missing back end)
  3    PRIVACY_BLOCK  a privacy control refused the operation
  4    INTERNAL       unexpected failure inside CodeKavach
  130  CANCELLED      interrupted by the user
Precedence at the end of a command: 4 over 3 over 1 over 0; 2 only before work starts.
```

## codekavach

Privacy-preserving, LLM-assisted secure source code review.

```text
Usage: codekavach [OPTIONS] COMMAND [ARGS]...
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--version`, `-V` | flag | off | Show the version and exit. |

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach admin

Recover access to the server's local accounts.

```text
Usage: codekavach admin [OPTIONS] COMMAND [ARGS]...
```

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach admin reset-password

Set a new temporary password for a server account.

The account must choose its own password at the next sign-in; its open sessions and personal API tokens stop working. A generated password is printed once.

```text
Usage: codekavach admin reset-password [OPTIONS]
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--username`, `-u` | TEXT | admin | Account whose password is reset. |
| `--data-dir` | PATH |  | Server data directory (default: $CODEKAVACH_SERVER_DATA_DIR or the platform data directory). |
| `--password-stdin` | flag | off | Read the new password from the first line of standard input instead of generating one. |
| `--activate` | flag | off | Also re-enable the account when it is disabled. |

Global options apply.

## codekavach baseline

Record, show and clear the baseline of accepted findings.

```text
Usage: codekavach baseline [OPTIONS] COMMAND [ARGS]...
```

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach baseline clear

Delete the baseline; every finding counts as new again.

```text
Usage: codekavach baseline clear [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | PATH | . | Project directory. |

Global options apply.

## codekavach baseline create

Record the findings of a stored scan as the baseline, without the suppressed ones.

```text
Usage: codekavach baseline create [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | PATH | . | Project directory. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--scan` | TEXT | latest | Scan id or latest. |
| `--force` | flag | off | Replace an existing baseline. |

Global options apply.

## codekavach baseline show

List the entries of the baseline.

```text
Usage: codekavach baseline show [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | PATH | . | Project directory. |

Global options apply.

## codekavach completion

Print a shell completion script.

Redirect it into your shell's completion directory; see docs/reference/cli-completion.md.

```text
Usage: codekavach completion [OPTIONS] [shell]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `SHELL` | TEXT |  | bash, zsh, fish or powershell; detected from SHELL when omitted. |

Global options apply.

## codekavach config

Inspect and manage configuration.

```text
Usage: codekavach config [OPTIONS] COMMAND [ARGS]...
```

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach config init

Write a commented starter codekavach.toml rendered from the settings models.

```text
Usage: codekavach config init [OPTIONS] [path]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `PATH` | PATH |  | Directory to write codekavach.toml into. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--profile` | TEXT |  | Profile to select in the file. |
| `--minimal` | flag | off | Only the active settings, without comments. |
| `--force` | flag | off | Replace an existing file; keeps a .bak copy. |
| `--stdout` | flag | off | Print the file instead of writing it. |
| `--update-gitignore` | flag | off | Add the state and report directories. |

Global options apply.

## codekavach config key

Store API keys in the OS keyring. The value is read from a hidden prompt or from standard input, never from an argument. Automation: printf %s "$KEY" | codekavach config key set primary --stdin

```text
Usage: codekavach config key [OPTIONS] COMMAND [ARGS]...
```

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach config key delete

Remove a key from the OS keyring; deleting a missing entry is not an error.

```text
Usage: codekavach config key delete [OPTIONS] {name}
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `NAME` | TEXT | required | Entry name. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--service` | TEXT | codekavach | Keyring service. |
| `--yes` | flag | off | Delete without asking. |

Global options apply.

## codekavach config key set

Store a key in the OS keyring and print the reference to use.

```text
Usage: codekavach config key set [OPTIONS] {name}
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `NAME` | TEXT | required | Entry name, usually the provider id. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--service` | TEXT | codekavach | Keyring service. |
| `--stdin` | flag | off | Read the key from standard input. |

Global options apply.

## codekavach config key status

Show which references each enabled provider and integration would try, and their state.

```text
Usage: codekavach config key status [OPTIONS]
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--format` | text \| json | text | Output format. |

Global options apply.

## codekavach config path

List every location CodeKavach reads, and whether it exists; creates nothing.

```text
Usage: codekavach config path [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | PATH |  | Project directory (default: here). |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--format` | text \| json | text | Output format. |

Global options apply.

## codekavach config policy

Inspect organisation policies and sign or verify their detached Ed25519 signatures. No key material is ever taken from an argument or printed.

```text
Usage: codekavach config policy [OPTIONS] COMMAND [ARGS]...
```

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach config policy show

Show the organisation policies that apply here, with their signature state.

```text
Usage: codekavach config policy show [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | PATH |  | Project directory; default: the current directory. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--format` | text \| json | text | Output format. |

Global options apply.

## codekavach config policy sign

Sign a policy file with an Ed25519 key and write the detached signature.

Meant for the policy owner's workstation, not for pipelines: keep the private key offline. An encrypted key's passphrase is asked for with hidden input. Create a key pair with `openssl genpkey -algorithm ed25519 -out policy.key` and `openssl pkey -in policy.key -pubout -out policy.pub`.

```text
Usage: codekavach config policy sign [OPTIONS] {policy}
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `POLICY` | PATH | required | The policy file to sign. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--key` | PATH | required | Ed25519 private key, PEM PKCS#8 (mode 600). |
| `--out` | PATH |  | Signature file; default: POLICY.sig. |

Global options apply.

## codekavach config policy verify

Verify a policy's detached Ed25519 signature; exit 2 with code 054 when it fails.

```text
Usage: codekavach config policy verify [OPTIONS] {policy}
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `POLICY` | PATH | required | The policy file to verify. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--pubkey` | PATH | required | Ed25519 public key, PEM SubjectPublicKeyInfo. |
| `--sig` | PATH |  | Signature file; default: POLICY.sig. |

Global options apply.

## codekavach config profiles

List the built-in and user-defined profiles.

```text
Usage: codekavach config profiles [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | PATH |  | Project directory (default: here). |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--format` | text \| json | text | Output format. |

Global options apply.

## codekavach config schema

Print the JSON Schema of codekavach.toml, for editors and validation tools.

```text
Usage: codekavach config schema [OPTIONS]
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--policy` | flag | off | The schema of an organisation policy.toml instead. |
| `--output` | PATH |  | Write the schema to this file. |

Global options apply.

## codekavach config show

Print the configuration in force, masked, optionally with the origin of every key.

```text
Usage: codekavach config show [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | PATH |  | Project directory (default: here). |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--effective` | flag | on | Show the effective configuration (default). |
| `--layer` | TEXT |  | Show one layer: default, user, project, profile, env, cli. |
| `--format` | toml \| json | toml | Output format. |
| `--origin` | flag | off | Annotate every key with where its value came from. |
| `--section` | TEXT |  | Show one top-level table only. |
| `--check-secrets` | flag | off | Report whether each key reference resolves. |
| `--reveal-domain-terms` | flag | off | Print privacy.domain_terms in clear. |

Global options apply.

## codekavach config trust

Trust a project's configuration file, as it is now.

```text
Usage: codekavach config trust [OPTIONS] [path]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `PATH` | PATH |  | Project directory (default: here). |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--yes` | flag | off | Trust without asking. |
| `--list` | flag | off | List trusted projects instead of trusting one. |
| `--format` | text \| json | text | Format of --list. |

Global options apply.

## codekavach config untrust

Forget the trust granted to a project.

```text
Usage: codekavach config untrust [OPTIONS] [path]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `PATH` | PATH |  | Project directory (default: here). |

Global options apply.

## codekavach config validate

Check the configuration a scan would use, without scanning anything.

```text
Usage: codekavach config validate [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | PATH |  | Project directory (default: here). |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--format` | text \| json | text | Output format. |
| `--strict` | flag | off | Exit 1 when warnings are present. |
| `--check-secrets` | flag | off | Resolve the keys that a scan would use. |

Global options apply.

## codekavach diff

Show the findings that are new, fixed and unchanged between two stored scans.

```text
Usage: codekavach diff [OPTIONS] {scan_a} {scan_b}
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `SCAN_A` | TEXT | required | The earlier scan id, or latest. |
| `SCAN_B` | TEXT | required | The later scan id, or latest. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--target`, `-t` | PATH | . | Project directory the scans belong to. |

Global options apply.

## codekavach doctor

Check that this machine is ready to scan.

```text
Usage: codekavach doctor [OPTIONS]
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--category` | TEXT (repeatable) |  | Run this category only; repeatable. |
| `--check` | TEXT (repeatable) |  | Run this check only; repeatable. |
| `--strict` | flag | off | Warnings count as failures. |
| `--list` | flag | off | List the checks and run nothing. |
| `--timeout` | FLOAT >= 0.1 | 10.0 | Seconds allowed per check. |
| `--probe-providers` | flag | off | Also send a constant probe to each enabled provider (a few tokens on a paid API); remote providers need consent. |
| `--accept-egress` | flag | off | Approve contacting remote providers for the probe in this run. |

Global options apply.

## codekavach eval

Run the detection and leakage evaluations.

```text
Usage: codekavach eval [OPTIONS] COMMAND [ARGS]...
```

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach eval detection

Measure detection quality (precision, recall) on a benchmark dataset.

Runs the scan on a labelled dataset at each requested privacy level and with each requested provider, and compares the findings with the labels. Without --provider it uses the mock provider. Without --level it uses L1 to L4, but only the configured level when a dataset that is not synthetic would go to a remote provider. A remote provider needs consent, as for scan.

```text
Usage: codekavach eval detection [OPTIONS]
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--dataset` | NAME_OR_PATH | required | Benchmark dataset to evaluate on. |
| `--level` | Lx (repeatable) |  | Privacy level to evaluate; repeat for several (L0 to L4). |
| `--provider` | ID (repeatable) |  | Provider to evaluate; repeat for several. |
| `--out` | PATH |  | Directory to write the results to. |
| `--limit` | INTEGER >= 1 |  | Evaluate at most this many cases. |
| `--accept-egress` | flag | off | Approve sending the dataset's sanitised payloads to the remote provider. |

Global options apply.

## codekavach eval leakage

Measure what a curious provider could reconstruct from the prepared payloads.

Attacks the payloads of a stored scan of TARGET, read from its egress ledger, or scans a labelled dataset at each requested privacy level and attacks that. Takes --scan or --dataset, not both; without either it uses the latest scan. A client scan has no labels, so its sector inference and detection quality are not applicable.

A dataset is measured blind: the privacy layer is told none of the business terms planted in it, and values made up for this run are planted as well. --dictionary supplied measures the other arm, where the terms are listed.

The model attacks ask --attacker-provider for the original names, for the business behind the code and for the code itself, over the same guarded way out as a review. A remote attacker needs eval.allow_remote_attacker and consent, and reads synthetic or registered public code only.

Exits with code 3 when a secret, personal datum, business term or, from L2 up, an original identifier is found in a payload.

```text
Usage: codekavach eval leakage [OPTIONS] [TARGET]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `[TARGET]` | [TARGET] | . | Project whose stored scan to attack. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--scan` | [SCAN_ID\|latest] |  | A stored scan to attack. |
| `--dataset` | NAME_OR_PATH |  | A dataset to prepare and attack. |
| `--level` | Lx (repeatable) |  | Privacy level to evaluate; repeat for several (L0 to L4). Only with --dataset. |
| `--provider` | ID |  | Provider of the scans of a dataset. |
| `--attacker` | NAME (repeatable) |  | Attack to run: canary, identifier, inference, stitching, reidentification, model-identifier, model-domain or model-reconstruction; repeat for several. |
| `--attacker-provider` | ID |  | Who carries out the model attacks: a provider, or offline for a baseline without a model. Only with --dataset. |
| `--attacker-seeds` | INTEGER 1..20 |  | Repetitions of each model attack (3 when not given). |
| `--ablations / --no-ablations` | flag | on | Also scan the dataset with one privacy setting changed at a time. |
| `--dictionary` | ARM |  | What the privacy layer is told of the planted business terms: none (blind, the default) or supplied. Only with --dataset. |
| `--seed` | INTEGER >= 0 |  | Seed of the held-out planted values; drawn and recorded when not given. Only with --dataset. |
| `--out` | PATH |  | Directory to write the results to. |
| `--accept-egress` | flag | off | Approve sending the dataset's sanitised payloads to the remote provider. |

Global options apply.

## codekavach eval redaction

Count the names that get out of a published benchmark of marked code.

Runs 300 code samples, in which other people marked every name that must not leave, through detection, redaction, pseudonymisation and the guard. No model is asked, nothing is sent and no name is listed. The corpus is not part of the tool: fetch it once with python -m codekavach.eval.datasets ensure llm-redactor-wl4.

```text
Usage: codekavach eval redaction [OPTIONS]
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--level` | Lx (repeatable) |  | L1, L2 or L3; repeat for several. |
| `--out` | PATH |  | Directory to write the results to. |

Global options apply.

## codekavach eval techniques

Measure what each pseudonymisation technique costs and buys.

Scans the dataset with each technique on and off, and reports precision, recall, F1, how many verdicts flip and how much the visible text changes. With the mock provider only the pipeline and the disclosure figures are meaningful. Writes files only with --out.

```text
Usage: codekavach eval techniques [OPTIONS]
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--dataset` | NAME_OR_PATH | kavachbank | Labelled dataset to measure on. |
| `--provider` | ID |  | Provider to measure with (default mock). |
| `--level` | Lx |  | Privacy level to measure at (default L3). |
| `--out` | PATH |  | Directory to write the results to. |
| `--accept-egress` | flag | off | Approve sending the dataset's sanitised payloads to the remote provider. |

Global options apply.

## codekavach findings

Print the findings of a stored scan, or one of them with show ID.

The project directory may be any directory of the scanned project; only findings in it are printed. Paths are relative to it, or to the top of the git repository with --format sarif. The JSON result also says what a change scan was compared with and who suppressed what. Evidence is masked in every format.

```text
Usage: codekavach findings [OPTIONS] [target] [finding]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | TEXT | . | Project directory, or show to print one finding. |
| `FINDING` | TEXT |  | After show: the id of the finding to print in full. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--scan` | TEXT | latest | Scan id or latest. |
| `--min-severity` | TEXT | info | Lowest severity to include. |
| `--format` | TEXT | json | json (use with --json) or sarif. |
| `--project` | TEXT | . | With show: the project directory. |
| `--audience` | person \| assistant | person | assistant: the recorded answer codekavach-mcp gives to a coding assistant. |
| `--tool` | TEXT | list_findings | With --audience assistant: scan, list_findings, get_finding, privacy_summary. |
| `--id` | TEXT |  | With --audience assistant: the finding of get_finding. |
| `--status` | TEXT |  | With --audience assistant: only findings in this status. |
| `--limit` | INTEGER | 50 | With --audience assistant: findings to list. |

Global options apply.

## codekavach hook

Check what changed since the last commit, locally and without a model.

```text
Usage: codekavach hook [OPTIONS] COMMAND [ARGS]...
```

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach hook check

Report the findings a change introduced or exposed since the last commit.

The whole project is analysed on this machine by deterministic engines and compared with HEAD; uncommitted and new files count. No model is asked, whatever the configuration says. Exit code 1: a new finding at or above the threshold. Exit code 4: not checked, or not all of it.

```text
Usage: codekavach hook check [OPTIONS] [files]...
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `FILES` | TEXT |  | Report on these files, and on what the change exposed elsewhere. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--project` | PATH | . | Project directory. |
| `--event` | claude-code \| cursor \| copilot |  | Read a hook event of this assistant on standard input and print its reply. |
| `--audience` | person \| assistant | person | assistant: the recorded answer codekavach-mcp gives to a coding assistant. |
| `--fail-on` | critical \| high \| medium \| low \| info \| none |  | Severity of a new finding that fails the check. Default: scan.fail_on. |
| `--timeout` | INTEGER 1..3600 | 60 | Seconds until it says 'not checked'. |
| `--advisory` | flag | off | Report, and exit with 0 whatever was found or went wrong. |

Global options apply.

## codekavach hook print

Print the hook configuration for a coding assistant or git, and where to put it.

Nothing is written: another tool's settings are yours to change.

```text
Usage: codekavach hook print [OPTIONS]
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--for` | claude-code \| cursor \| copilot \| git | required | The tool whose configuration is printed. |

Global options apply.

## codekavach hook recheck

Say whether one finding is still reported after an edit.

Exit code 0: no analyser reports it any more. Exit code 1: it is still reported, or its statement changed and the same weakness is reported at its place. Exit code 4: not checked, which is also the answer for a finding only a model made.

```text
Usage: codekavach hook recheck [OPTIONS] {finding}
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `FINDING` | TEXT | required | Id or fingerprint of a finding of a check or the last scan. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--project` | PATH | . | Project directory. |
| `--audience` | person \| assistant | person | assistant: the recorded answer codekavach-mcp gives to a coding assistant. |
| `--timeout` | INTEGER 1..3600 | 60 | Seconds until it says 'not checked'. |
| `--advisory` | flag | off | Report, and exit with 0 whatever was found or went wrong. |

Global options apply.

## codekavach init

Write a commented starter codekavach.toml rendered from the settings models.

```text
Usage: codekavach init [OPTIONS] [path]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `PATH` | PATH |  | Directory to write codekavach.toml into. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--profile` | TEXT |  | Profile to select in the file. |
| `--minimal` | flag | off | Only the active settings, without comments. |
| `--force` | flag | off | Replace an existing file; keeps a .bak copy. |
| `--stdout` | flag | off | Print the file instead of writing it. |
| `--update-gitignore` | flag | off | Add the state and report directories. |

Global options apply.

## codekavach plugins

Inspect installed plugins and check that their stages form a pipeline.

Loads every installed plugin that the  settings allow.

```text
Usage: codekavach plugins [OPTIONS] COMMAND [ARGS]...
```

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach plugins check

Check that the installed stages resolve into a valid order. Loads every installed plugin.

```text
Usage: codekavach plugins check [OPTIONS]
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--strict` | flag | off | Also fail when two plugins share a name. |

Global options apply.

## codekavach plugins list

List every installed plugin with its status. Loads every installed plugin.

```text
Usage: codekavach plugins list [OPTIONS]
```

Global options apply.

## codekavach privacy

Inspect what is prepared for, and recorded as sent to, LLM providers.

```text
Usage: codekavach privacy [OPTIONS] COMMAND [ARGS]...
```

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach privacy consent

Show, grant and revoke consent for sending payloads to remote providers.

```text
Usage: codekavach privacy consent [OPTIONS] COMMAND [ARGS]...
```

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach privacy consent grant

Approve sending sanitised payloads to a remote provider at a level or stricter.

```text
Usage: codekavach privacy consent grant [OPTIONS]
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--provider` | TEXT | required | Provider id to approve. |
| `--level` | TEXT |  | Least strict level to approve; default: effective level. |
| `--yes` | flag | off | Approve without asking. |

Global options apply.

## codekavach privacy consent revoke

Remove recorded consent; the next remote run asks again.

```text
Usage: codekavach privacy consent revoke [OPTIONS]
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--provider` | TEXT |  | Provider id whose grants to remove. |
| `--all` | flag | off | Remove every grant. |

Global options apply.

## codekavach privacy consent status

List the recorded grants.

```text
Usage: codekavach privacy consent status [OPTIONS]
```

Global options apply.

## codekavach privacy explain

Explain the effective privacy level of a file or candidate, axis by axis.

For a path, --rule adds the rule axis (a CWE- value is matched as a CWE) and --language replaces the detected language; a candidate id carries both already.

```text
Usage: codekavach privacy explain [OPTIONS] {subject}
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `SUBJECT` | TEXT | required | A project file path or a candidate id. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--project` | PATH | . | Project directory. |
| `--scan` | TEXT | latest | Scan id, or latest. |
| `--rule` | TEXT |  | Rule id or CWE to resolve a path for. |
| `--language` | TEXT |  | Language of the path, if not detected. |

Global options apply.

## codekavach privacy inspect

Show original code next to the exact payload prepared for the LLM.

```text
Usage: codekavach privacy inspect [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | TEXT | . | Project directory. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--scan` | TEXT | latest | Scan id, or latest. |
| `--candidate` | TEXT (repeatable) |  | Candidate id; repeatable. |
| `--file` | TEXT |  | Only candidates with a location matching. |
| `--limit` | INTEGER | 5 | Pairs to show; 0 shows all. |
| `--layout` | auto \| columns \| stacked | auto | auto, columns or stacked. |
| `--list` | flag | off | Only the table of payloads, no code. |
| `--include-payload` | flag | off | JSON mode: add the sanitised text. |
| `--html` | PATH |  | Also write a two-column page of every pair. |

Global options apply.

## codekavach privacy ledger

Audit the egress ledger.

```text
Usage: codekavach privacy ledger [OPTIONS] COMMAND [ARGS]...
```

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach privacy ledger show

List ledger entries as metadata (never payload text).

```text
Usage: codekavach privacy ledger show [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | TEXT | . | Project directory. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--scan` | TEXT | latest | Scan id, latest or all. |
| `--outcome` | sent \| blocked \| completed \| failed \| not_sent_dry_run (repeatable) |  | Outcome to list; repeatable. |
| `--limit` | INTEGER | 50 | Records to show; 0 shows all. |
| `--since` | TEXT |  | Only records at or after this ISO 8601 time. |

Global options apply.

## codekavach privacy ledger verify

Recompute the hash chain and check stored payloads against their hashes.

```text
Usage: codekavach privacy ledger verify [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | TEXT | . | Project directory. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--require-payloads` | flag | off | Fail when a payload is missing or unreadable. |
| `--check-terms` | PATH (repeatable) |  | File of sensitive terms (one per line, 4+ characters) that must not occur verbatim in any stored payload; repeatable. Avoid generic words: a term equal to a placeholder subtype such as email matches the placeholders. |
| `--ignore-case` | flag | off | Also match terms case-insensitively. |
| `--include-blocked` | flag | off | Hits in blocked payloads also fail the check. |
| `--expect-head` | HASH |  | Entry hash (64 hex characters) that the chain must still contain, for example the ledger head hash printed in a report; fails when no entry has it. |

Global options apply.

## codekavach privacy notice

Show the privacy notice for the effective settings; it is not marked as shown.

```text
Usage: codekavach privacy notice [OPTIONS]
```

Global options apply.

## codekavach privacy protect

Register code and values whose copies must not be sent either.

```text
Usage: codekavach privacy protect [OPTIONS] COMMAND [ARGS]...
```

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach privacy protect add

Protect the code at PATH, and every copy of its functions elsewhere in the project.

A copy is recognised when its names, constants, comments and layout were changed, and when it was edited up to a point: at least 60 percent of the fingerprints of the shorter function must be the same. Nothing of the code is stored, only keyed fingerprints.

```text
Usage: codekavach privacy protect add [OPTIONS] {path}
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `PATH` | PATH | required | A file or directory of the project. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--as` | TEXT | block | block: never send. l4: abstract facts only. |
| `--label` | TEXT | protected code | A name for your own use; it stays on this machine. |
| `--project` | PATH | . | Project directory. |

Global options apply.

## codekavach privacy protect add-values

Block every request that holds one of the values in FILE.

For what has no recognisable shape: customer numbers, project names, credentials of your own format. Case and separators do not matter. A value needs six letters or digits; when one is shorter, nothing is registered. Values are stored as keyed hashes. Someone who has both the vault key and the store can still test guesses, so a value that is easy to guess is not hidden from them. Delete FILE afterwards, or keep it outside the project.

```text
Usage: codekavach privacy protect add-values [OPTIONS] {file}
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `FILE` | PATH | required | One value per line, or - for standard input. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--label` | TEXT | protected values | A name for your own use; it stays on this machine. |
| `--project` | PATH | . | Project directory. |

Global options apply.

## codekavach privacy protect check

Show which files the next scan keeps back, and check that the store can be read.

Names every file that holds registered code, the function that matched and how much of it is the same. Values are searched in each request and not in files, so they are only counted.

```text
Usage: codekavach privacy protect check [OPTIONS]
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--project` | PATH | . | Project directory. |

Global options apply.

## codekavach privacy protect list

List what is registered: labels, actions and counts.

```text
Usage: codekavach privacy protect list [OPTIONS]
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--project` | PATH | . | Project directory. |

Global options apply.

## codekavach privacy protect remove

Stop protecting one entry, or everything with --all. The next scan may send that code.

```text
Usage: codekavach privacy protect remove [OPTIONS] [entry]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `ENTRY` | TEXT |  | The id that list shows. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--all` | flag | off | Remove the store, also one that can no longer be read. |
| `--yes` | flag | off | Do not ask before --all. |
| `--project` | PATH | . | Project directory. |

Global options apply.

## codekavach privacy score

Show the privacy score of a stored scan with every component and its kind.

```text
Usage: codekavach privacy score [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | PATH | . | Project directory. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--scan` | TEXT | latest | Scan id, or latest. |

Global options apply.

## codekavach privacy terms

Domain terms: suggestions to review before anything is redacted.

```text
Usage: codekavach privacy terms [OPTIONS] COMMAND [ARGS]...
```

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach privacy terms check

Name the listed domain terms that are also public names.

A term such as "request" is also the name of a library object. It is replaced like a name of yours, so the model no longer sees which library the code calls. A term that is a word of the language, such as "return", cannot be replaced: code that uses it is not sent. The terminal names such terms; the JSON output carries their positions in the effective list, never a word.

```text
Usage: codekavach privacy terms check [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | TEXT | . | Project directory. |

Global options apply.

## codekavach privacy terms suggest

Suggest domain terms mined from a scan, and add the ones you accept to your list.

Words that are common in this repository and rare in general code (for example "accrual") are written to a file in the state directory, in the format of a terms file. A scan hides such words by itself while privacy.domain_miner.apply is "redact". A term you accept is hidden in every scan and matched inside longer words too: --accept adds the lines you left in a reviewed file to the file that privacy.domain_terms_file names, and --write-top adds the best N without a review. The list is a summary of your code's vocabulary, so it is written to the private state directory and not to the project, and the terminal shows only a few words; the JSON output carries counts and the file path, never a word.

```text
Usage: codekavach privacy terms suggest [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | TEXT | . | Project directory. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--scan` | TEXT | latest | Scan id, or latest. |
| `--limit` | INTEGER | 200 | Most terms to suggest. |
| `--accept` | PATH |  | Add the terms of this reviewed file to your terms file. |
| `--write-top` | INTEGER |  | Add the N best suggestions to your terms file. |

Global options apply.

## codekavach providers

Inspect and test LLM providers.

```text
Usage: codekavach providers [OPTIONS] COMMAND [ARGS]...
```

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach providers list

List the configured providers; contacts nothing.

```text
Usage: codekavach providers list [OPTIONS]
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--kinds` | flag | off | List the installed adapter kinds instead. |
| `--check-secrets` | flag | off | Report whether each credential reference resolves. |
| `--all` | flag | off | Include disabled providers. |

Global options apply.

## codekavach providers test

Send a constant probe to a provider and report whether it answers.

```text
Usage: codekavach providers test [OPTIONS] [provider_id]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `PROVIDER_ID` | TEXT |  | Provider id; default: the provider a scan would use. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--model` | TEXT |  | Model to use for this test. |
| `--structured` | flag | off | Also run the structured-output probe. |
| `--accept-egress` | flag | off | Approve contacting a remote provider for this run. |
| `--timeout` | FLOAT >= 1.0 | 30.0 | Seconds allowed per provider. |
| `--all` | flag | off | Test every enabled provider in turn. |

Global options apply.

## codekavach report

Render the report of a stored scan.

```text
Usage: codekavach report [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | TEXT | . | Project directory whose stored scans are used. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--scan` | TEXT | latest | Scan id, or latest. |
| `--format` | TEXT (repeatable) |  | Report format(s); repeatable or comma-separated. |
| `--output-dir` | PATH |  | Directory for the report files. |
| `--name` | TEXT | report | File name without extension. |
| `--overwrite / --no-overwrite` | flag | on | Replace existing files. |
| `--fail-fast` | flag | off | Stop at the first format that fails. |
| `--baseline` | TEXT |  | Earlier scan id: also write a retest delta report (default for --format delta: reporting.delta.previous_scan). |
| `--org` | TEXT |  | Organisation that prepared the report. |
| `--client` | TEXT |  | Organisation the report is prepared for. |
| `--manifest / --no-manifest` | flag | off | Write a SHA-256 integrity manifest (default: reporting.integrity.write_manifest). |
| `--terms` | PATH |  | Zero-leak terms file (one confidential term per line) checked against every recorded payload for the attestation; defaults to .codekavach-terms.txt if present. |
| `--accept-egress` | flag | off | With reporting.narrative.mode = llm_assisted: approve sending the scan's aggregated counts (no code) to the remote provider for the executive summary. |

Global options apply.

## codekavach rules

List, show, validate, test and bundle native rule packs.

```text
Usage: codekavach rules [OPTIONS] COMMAND [ARGS]...
```

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach rules bundle

Write a deterministic, checksummed archive of the configured packs.

```text
Usage: codekavach rules bundle [OPTIONS]
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--out` | PATH | required | Where to write the bundle (.ckrules). |

Global options apply.

## codekavach rules list

List every rule of the configured packs.

```text
Usage: codekavach rules list [OPTIONS]
```

Global options apply.

## codekavach rules show

Print one rule with its metadata, pack and fixture paths.

```text
Usage: codekavach rules show [OPTIONS] {rule_id}
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `RULE_ID` | TEXT | required | Rule id. |

Global options apply.

## codekavach rules test

Check each rule against its annotated fixture and print what differs.

```text
Usage: codekavach rules test [OPTIONS]
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--pack` | TEXT |  | Only this pack id. |
| `--rule` | TEXT |  | Only this rule id. |
| `--fixtures` | PATH |  | Fixture root (default: tests/fixtures/rules). |
| `--update` | flag | off | Rewrite annotations from actual matches (never in CI). |

Global options apply.

## codekavach rules validate

Check packs and print each problem with its file, code and message.

```text
Usage: codekavach rules validate [OPTIONS] [path]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `PATH` | PATH |  | A pack, or a directory of packs. |

Global options apply.

## codekavach sbom

Generate a CycloneDX 1.5 or SPDX 2.3 bill of materials from the manifests of a project.

```text
Usage: codekavach sbom [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | PATH | . | Project directory. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--format`, `-f` | TEXT | cyclonedx | cyclonedx (default) or spdx. |
| `--output`, `--out`, `-o` | PATH |  | Write to this file instead of stdout. |

Global options apply.

## codekavach sca

Refresh the advisory mirror and list vulnerable dependencies.

```text
Usage: codekavach sca [OPTIONS] COMMAND [ARGS]...
```

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach sca list

List the vulnerable dependencies of a project against the local mirror.

```text
Usage: codekavach sca list [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | PATH | . | Project directory. |

Global options apply.

## codekavach sca sbom

Generate a CycloneDX 1.5 or SPDX 2.3 bill of materials from the manifests of a project.

```text
Usage: codekavach sca sbom [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | PATH | . | Project directory. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--format`, `-f` | TEXT | cyclonedx | cyclonedx (default) or spdx. |
| `--output`, `--out`, `-o` | PATH |  | Write to this file instead of stdout. |

Global options apply.

## codekavach sca status

Show what the advisory mirror holds, how old it is and whether it is intact.

```text
Usage: codekavach sca status [OPTIONS]
```

Global options apply.

## codekavach sca update

Download OSV snapshots, KEV and EPSS into the local data directory (the one network action).

```text
Usage: codekavach sca update [OPTIONS]
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--ecosystem`, `-e` | TEXT (repeatable) |  | Ecosystem to mirror (repeatable). |
| `--kev / --no-kev` | flag | on | Fetch the CISA KEV catalogue. |
| `--epss / --no-epss` | flag | on | Fetch the FIRST EPSS scores. |

Global options apply.

## codekavach scan

Scan a code base and print a severity summary.

```text
Usage: codekavach scan [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | TEXT | . | Directory, file, archive or git URL to scan. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--fail-on` | critical \| high \| medium \| low \| info \| none |  | Severity that fails the scan. |
| `--no-llm` | flag | off | Run deterministic engines only. |
| `--format` | TEXT (repeatable) |  | Report format(s); repeatable or comma-separated. |
| `--output-dir` | PATH |  | Directory for report files. |
| `--jobs` | INTEGER |  | Worker processes. |
| `--include` | TEXT (repeatable) |  | Glob to include; repeatable. |
| `--exclude` | TEXT (repeatable) |  | Glob to exclude; repeatable; replaces configured ones. |
| `--rules` | PATH (repeatable) |  | Extra rule path; repeatable. |
| `--engine` | TEXT (repeatable) |  | Engine to enable; repeatable. |
| `--skip-engine` | TEXT (repeatable) |  | Engine to disable; repeatable. |
| `--strict` | flag | off | Exit 4 when a stage failed and the scan continued, or when the model review did not work and no code finding got one. |
| `--strict-privacy` | flag | off | Exit 3 when the egress guard blocked a payload. |
| `--resume` | [SCAN_ID\|latest] |  | Continue an interrupted scan (latest when no id is given). A scan with a model needs the vault it started with: its key gives the same pseudonyms again. |
| `--no-cache` | flag | off | Run every stage again; use no cached result. |
| `--refresh-stage` | TEXT (repeatable) |  | Stage or group to run again; repeatable. |
| `--accept-egress` | flag | off | Approve sending sanitised payloads to the remote provider for this run. |
| `--ref` | TEXT |  | Branch, tag or commit to clone (git URL targets). |
| `--depth` | INTEGER >= 1 | 1 | History depth of a git clone. |
| `--git-credential` | REF |  | Secret reference (env:NAME) for an https git remote; never the secret. |
| `--stdin-filename` | NAME |  | File name for the code read from standard input (target '-'). |
| `--diff-since` | REF_OR_SCAN_ID |  | Report what changed since a git ref or an earlier scan: the whole tree is analysed, and only findings the change introduced or exposed count. |
| `--diff-files-only` | flag | off | With --diff-since, read the changed files only. Faster, but blind to what the change does to the other files. |
| `--gate` | new \| all |  | Findings that --fail-on counts: new (introduced or exposed by the change) or all. Default: new with --diff-since, otherwise all. |
| `--gate-rule` | RULE (repeatable) |  | What findings do, as a mode (monitor, comment or block) and conditions: 'monitor rule=taint.*' or 'block cwe=89 path=src/**'. Repeatable; the strictest of all sources wins. |
| `--decisions` | FILE |  | Approved decisions of the team, exported from the server. |
| `--include-deleted / --no-include-deleted` | flag | off | Count files deleted since the --diff-since base in the coverage record. |
| `--subproject` | PATH (repeatable) |  | Scan only this directory; repeatable. |
| `--keep-state` | flag | off | Keep the working copy made for a git, archive or standard-input target. |
| `--progress` | auto \| bar \| plain \| json \| off | auto | Progress on stderr: auto picks bar on a terminal, plain when piped, off under --quiet or --json. |

Global options apply.

## codekavach secrets

Find hard-coded credentials; values are always masked.

```text
Usage: codekavach secrets [OPTIONS] COMMAND [ARGS]...
```

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach secrets scan

Scan a directory for hard-coded credentials and print masked results.

```text
Usage: codekavach secrets scan [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | PATH | . | Directory to scan. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--history` | flag | off | Also scan lines added by past commits that are gone from the tree. |

Global options apply.

## codekavach selftest

Check this installation offline: scan the sample project, verify the ledger, write a report.

Runs, in order, on the mock provider: a scan of the sample project, the inspection page, the ledger verification with the zero-leak check and the report, and writes the results below --out. Nothing leaves the machine. Fails when a listed term occurs in a ledger payload.

```text
Usage: codekavach selftest [OPTIONS]
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--fixture` | NAME_OR_PATH | kavachbank | The sample project to scan. |
| `--out` | PATH | codekavach-selftest/ | Directory for the results. |
| `--keep-state` | flag | off | Keep the state directory after the run. |

Global options apply.

## codekavach serve

Run the REST API server and the web dashboard.

`codekavach serve init-admin` creates the first administrator of an organisation.

```text
Usage: codekavach serve [OPTIONS] COMMAND [ARGS]...
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--host` | TEXT | 127.0.0.1 | Address to listen on. |
| `--port` | INTEGER 1..65535 | 8080 | Port. |
| `--data-dir` | PATH |  | Server data directory (database, scans, uploads). |
| `--ui-dir` | PATH |  | Built dashboard to serve at / (default: the shipped one, or ui/dist). |
| `--workers` | INTEGER 1..32 | 2 | Scans that may run at once. |
| `--sample / --no-sample` | flag | off | Add the bundled KavachBank sample project. It is added once; deleted, it stays deleted. Default: CODEKAVACH_SERVER_SAMPLE_PROJECT, else no. |
| `--print-openapi` | flag | off | Print the OpenAPI document and exit. |
| `--worker` | flag | off | Run queued scans only, no API (for CODEKAVACH_SERVER_JOB_MODE=queue). |

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach serve init-admin

Create the first administrator of an organisation; the password is read from stdin only.

```text
Usage: codekavach serve init-admin [OPTIONS]
```

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--email` | TEXT | required | The administrator's e-mail (user name). |
| `--password-stdin` | flag | off | Read the password from standard input. |
| `--tenant` | TEXT | default | Short name of the organisation (created if missing). |
| `--data-dir` | PATH |  | Server data directory (database, scans, uploads). |
| `--force` | flag | off | Replace the organisation's administrator password. |

Global options apply.

## codekavach suppress

List the suppressions of a project.

```text
Usage: codekavach suppress [OPTIONS] COMMAND [ARGS]...
```

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach suppress list

List suppression-file entries and inline markers; exit 1 if any is inactive.

```text
Usage: codekavach suppress list [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | PATH | . | Project directory. |

Global options apply.

## codekavach sync

Send findings to a client system.

```text
Usage: codekavach sync [OPTIONS] COMMAND [ARGS]...
```

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach sync github

Send a scan's findings to GitHub: issues, a project board, a check run, code scanning.

Creates or updates one issue per finding in the client's repository and places the items on the client's Projects v2 board. It does not modify code, open pull requests or push commits. Without --apply, or dry_run = false in the configuration, it only shows what it would do: it reads the existing issues when a token is set (GET only) and prints what would be created, updated or closed. A real run also needs integrations.github.enabled = true. The token comes from the secret reference integrations.github.token, never from an option. A real run needs the network and refuses --offline.

```text
Usage: codekavach sync github [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | TEXT | . | Project directory. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--scan` | [SCAN_ID\|latest] | latest | The scan to send. |
| `--repo` | OWNER/NAME |  | Repository for the issues; default: integrations.github.repository. |
| `--project` | NUMBER_OR_URL |  | Projects v2 board to update. |
| `--issues / --no-issues` | flag | off | Create or update one issue per finding; default: integrations.github.issue_sync. |
| `--checks / --no-checks` | flag | off | Create a check run with one annotation per finding on the scanned commit; default: integrations.github.checks. |
| `--sarif / --no-sarif` | flag | off | Upload the findings to code scanning; default: integrations.github.sarif_upload. |
| `--board / --no-board` | flag | on | Place the items on the project board. |
| `--dry-run / --apply` | flag | off | Show what would change, or write it; default: integrations.github.dry_run, which is true. |
| `--commit` | SHA |  | Commit for --checks and --sarif; default: the scanned commit. |
| `--ref` | REF |  | Git reference for --sarif, such as refs/heads/main; default: the scanned branch. |
| `--max-issues` | INTEGER >= 1 |  | Create or update at most this many issues. |

Global options apply.

## codekavach sync pull-request

Report the scan of a pull request on that pull request.

Writes a comment on each line of the diff where the change introduced or exposed a finding, and one summary comment. A second run updates its own comments, answers in the thread of a finding that is gone and resolves it. It does not modify code, suggest changes, approve or push commits. Without --apply, or dry_run = false in the configuration, it only shows what it would write. A real run also needs integrations.github.enabled = true and a token.

A pull request from a fork has no token that may write. Its job writes the report with --export, and a job that runs on the base branch publishes it with --from. That file is treated as untrusted: --commit must come from the workflow event and not from the file.

```text
Usage: codekavach sync pull-request [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | TEXT | . | Project directory. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--commit` | SHA | required | The newest commit of the pull request's branch. |
| `--pull` | NUMBER |  | The pull request; not with --from. |
| `--scan` | [SCAN_ID\|latest] | latest | The scan to report. |
| `--repo` | OWNER/NAME |  | Repository of the pull request; default: integrations.github.repository. |
| `--checks / --no-checks` | flag | off | Create a check run too; default: integrations.github.checks. |
| `--dry-run / --apply` | flag | off | Show what would change, or write it; default: integrations.github.dry_run, which is true. |
| `--export` | FILE |  | Write the report to a file for a later --from; GitHub is not contacted. |
| `--from` | FILE |  | Publish the report of an earlier --export. |

Global options apply.

## codekavach vault

Manage the local mapping vault. Its contents never appear in any output.

```text
Usage: codekavach vault [OPTIONS] COMMAND [ARGS]...
```

Run a sub-command with `--help` for its options.

Global options apply.

## codekavach vault destroy

Delete the vault; past scans can then no longer be mapped back. Refused during a scan.

```text
Usage: codekavach vault destroy [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | TEXT | . | Project directory. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--yes` | flag | off | Delete without asking for the project name. |

Global options apply.

## codekavach vault rotate

Re-encrypt the vault under a new key. Refused while a scan is running.

```text
Usage: codekavach vault rotate [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | TEXT | . | Project directory. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--key-backend` | keyring \| passphrase \| kms |  | Move the key to another backend. |
| `--new-passphrase` | REFERENCE |  | Where the new passphrase is: env:NAME, file:PATH or keyring:NAME. Without it the passphrase is typed on the terminal. |

Global options apply.

## codekavach vault status

Show metadata of the project's vault; nothing is unlocked without --unlock.

```text
Usage: codekavach vault status [OPTIONS] [target]
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | TEXT | . | Project directory. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--unlock` | flag | off | Unlock the vault to count its entries. |

Global options apply.

## codekavach verify

Check the files and the signature of a report or an attestation you received.

```text
Usage: codekavach verify [OPTIONS] {target}
```

**Arguments**

| Argument | Type | Default | Description |
|---|---|---|---|
| `TARGET` | PATH | required | Report folder, report.manifest.json or attestation.json. |

**Options**

| Option | Type or choices | Default | Description |
|---|---|---|---|
| `--public-key` | PATH |  | Ed25519 public key (PEM) of the signer, received by another route than the report; the check then fails for any other key and for an unsigned document. |

Global options apply.

## codekavach version

Show the version and exit.

```text
Usage: codekavach version [OPTIONS]
```

Global options apply.
