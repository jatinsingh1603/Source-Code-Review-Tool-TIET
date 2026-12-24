# Writing an engine adapter

This is the guide for anyone who adds an external analysis engine to CodeKavach (the adapters of
E15, E19 and E20). It states the rules of [ADR-0002](../adr/0002-external-engines-as-subprocesses.md)
as they are implemented in `codekavach.analysis.engines`, what an adapter has to provide, and the
checklist a reviewer applies.

An engine is a separate program. CodeKavach starts it as a process, hands it a read-only copy of
the source and reads its output. An adapter does not import the engine, and no engine package is
listed as a dependency.

## The rules of ADR-0002 and where each is implemented

| Rule | What it means for an adapter | Implemented in |
|------|------------------------------|----------------|
| No import | Do not import the engine or add it to `[project.dependencies]`. An import contract fails the build for the common engine packages. | `.importlinter` contract `adr0002-no-engine-imports` |
| No shell | Return an argument vector in `EngineInvocation.argv`. Do not build a command line from a string. | `sandbox.py` (`shell=False`) |
| Timeout | You do not set one. It comes from `engines.options.<id>.timeout_seconds`, the manifest row, or `engines.timeout_seconds`, and is cut to the remaining scan budget. | `scheduler.py`, `sandbox.py` |
| Output limit | Output over `engines.sandbox.max_output_bytes` is cut and the run is marked truncated. | `sandbox.py`, `runner.py` |
| Captured exit status | List the exit codes that mean success in `EngineSpec.expect_exit_codes`. Any other code is an `engine_error`. | `runner.py` |
| Scrubbed environment | The engine sees `PATH`, a private `HOME` and `TMPDIR`, `LANG`, the manifest's telemetry variables and only the names the operator lists in `env_passthrough`. A `CODEKAVACH_*` name is not passed (`tests/unit/analysis/engines/test_sandbox.py`). | `sandbox.py` (`build_environment`) |
| No network | A container runs with `--network=none`. The subprocess sandbox isolates the network on Linux when `unshare --user --net` works, and otherwise records `engine_network_not_isolated`. | `sandbox.py` |
| Read-only view | The engine runs in a read-only copy of the source with the repository's own engine configuration hidden. Write results only to the output directory. | `worktree.py` |
| Telemetry off | Record the engine's documented opt-out in the manifest. If it has none, say so there and pass its explicit disable flag in your argument vector. | `manifest.py`, your adapter |
| Version recorded | `probe` returns the version. It is stored with every run and every candidate. | `base.py`, `scheduler.py` |
| SARIF in | Convert at the boundary; the pipeline reads `Candidate` objects. An engine that writes SARIF calls `ingest_engine_run` from `parse` (see below). | your `parse`, `sarif/ingest.py` |

## What an adapter provides

An adapter is an object with a `spec: EngineSpec` and five methods (`EngineAdapter` in `base.py`).

| Member | Purpose |
|--------|---------|
| `spec` | Static facts, see the table below. |
| `probe(settings)` | Is the engine installed, and which version? Run `<engine> --version` or look the executable up; do not scan. |
| `applies_to(languages, files)` | Does the engine have anything to do for this scan? |
| `build_invocation(root, files, settings)` | The process to run, or `None` when nothing applies. Use `ROOT_TOKEN` and `OUTPUT_TOKEN` instead of real paths. |
| `parse(run, root)` | Candidates from `run.output_path`. Raise on malformed output; the scheduler records an `engine_error` and caches nothing. |
| `install_hint()` | One line telling the user how to install the engine. No network access. |

`root` is the read-only view, not the client's tree. It holds nothing the scan leaves out: no file
or directory named by `ingest.excludes`, `scan.exclude`, `.gitignore` or `.codekavachignore`, no
earlier report and no state directory. Files outside `scan.include`, `--diff-since` or
`--subproject` are there, because the reviewed files may use them; a finding in one of them is
dropped. An argument vector such as
`("opengrep", "scan", "--sarif-output", OUTPUT_TOKEN + "/out.sarif", ROOT_TOKEN)` stays valid
whatever temporary directory a run uses, which also keeps the cache key stable.

### `EngineSpec` fields

| Field | Meaning |
|-------|---------|
| `id` | Lower-case, starts with a letter, at most 32 characters of `a-z`, `0-9`, `-`. It is the key in `engines.enabled`, `engines.disabled` and `engines.options`. |
| `name` | Human-readable name for reports. |
| `languages` | `Language` members the engine handles; `UNKNOWN` is not allowed. |
| `tier` | `no_build` or `build` (the project must build first). |
| `output_format` | `sarif`, `json`, `xml` or `text`. |
| `spdx_licence` | SPDX identifier of the engine. |
| `distribution` | `bundled`, `client_installed` or `evaluation_only`. |
| `hosted_allowed` | False for network-copyleft tools: they are refused in a hosted deployment. |
| `scans_proprietary_code` | False when the licence does not clearly allow scanning proprietary code: the engine then needs a licence attestation. |
| `default_enabled` | Whether an empty `engines.enabled` includes it. |
| `homepage` | Where to read about the engine. |
| `config_filenames` | Names or patterns of the engine's own configuration files; they are hidden from the engine. |
| `silencers` | Pairs of an ASCII pattern and an ending: the comments and annotations by which code tells the engine to leave a result out. The ending is written over the end of each match in the engine's copy of the source, so nothing moves. Only for an engine that has no option against them. |
| `obeys` | A pattern for the comments and annotations the engine obeys all the same. Where the code has one, a notice says that results of the engine may be missing. |
| `expect_exit_codes` | Exit codes that mean the run worked (some engines exit 1 when they find issues). |
| `code_flow_order` | `source_first` or `sink_first`; read by the SARIF conversion. |
| `default_kind` | The `CandidateKind` of the engine's results. |
| `needs_build_inputs` | True for an engine that cannot work without installed dependencies or files the client made for it (`psalm-taint`, `gosec`, `external-sarif`, `codeql`). Its view also holds what `.gitignore` names and the default excludes `vendor`, `build`, `dist` and `codekavach-report`; its findings in them are dropped. An engine of the `build` tier always gets that view. |
| `weight` | Scheduling cost from 1 to 16; a JVM side-car uses a high weight. |

**Nothing is hidden by the code.** A `# nosemgrep`, `#nosec`, `NOPMD` or `NOLINT` in a pull request would
make the engine silent, and no report would show that a finding was hidden. The adapters therefore
switch such comments off, with the engine's own option (`bandit`, `eslint-security`, `flawfinder`,
`gosec`, `opengrep`, `rubocop-security`, `semgrep-ce`) or with `silencers` (`clang-sa`, `clang-tidy`,
`detekt`, `devskim`, `mobsfscan`, `njsscan`, `pmd`, `psalm-taint`, `security-code-scan`). What a team accepts goes into
the suppressions of CodeKavach, where every report shows it
([ADR-0029](../adr/0029-a-change-cannot-silence-its-own-findings.md)). Two cases stay with the engine: `spotbugs-fsb` obeys
`@SuppressFBWarnings`, which the compiler has put into the class files, and `security-code-scan` obeys
a `#pragma warning disable` that names no rule. When the code has one of these, the scan says that
results of that engine may be missing.

The manifest row, when there is one, takes precedence over the licence, hosting and weight facts
in the spec, so a correction is a data change.

## The shipped adapters (E15-01)

| Engine id | Module | Languages | Licence | Pinned | How it is fed |
|-----------|--------|-----------|---------|--------|---------------|
| `opengrep` | `adapters/opengrep.py` | Python, JavaScript, TypeScript, Java, Go, PHP, C#, Ruby, C, C++ | LGPL-2.1 | 1.33.1 | SARIF; rules only from `engines.rule_paths`, never a registry, `auto` or a URL |
| `bandit` | `adapters/bandit.py` | Python | Apache-2.0 | 1.9.4 | JSON converted to SARIF in memory; `--exit-zero --ignore-nosec`; the quoted value of B105 to B107 is dropped |
| `eslint-security` | `adapters/eslint_security.py` | JavaScript | MIT | 10.14.0 | JSON converted to SARIF in memory; CodeKavach's own flat config; the repository's ESLint config is neither read nor passed |

* Without a rule directory Opengrep has nothing to run and is skipped; the shipped rule pack arrives with E16-03.
* ESLint and its plugins (`eslint-plugin-security` 4.2.1, `eslint-plugin-no-unsanitized` 4.1.5) are installed in a
  CodeKavach-owned directory (`engines.options.eslint-security.options.tools_dir`, a restricted setting), never in the
  scanned project's `node_modules`. `codekavach doctor` reports a missing plugin by name.
* `eslint-plugin-no-unsanitized` is MPL-2.0 (file-level copyleft). It is installed unmodified from npm; none of its files is copied into this repository.
* TypeScript is linted by `eslint-security` only when `@typescript-eslint/parser` and `typescript` are also installed in the tools directory; the flat config loads the parser dynamically, so without it TypeScript files are skipped and JavaScript is unaffected. No TypeScript conformance case is recorded yet.
* The conformance cases for Bandit and ESLint are real recorded runs. The Opengrep case is written by hand from the documented
  SARIF shape (its spec.json says so); re-record it with `--engines-live` once the binary is installed.
* ESLint's `security/*` rules carry no CWE; `data/cwe_fallback.toml` maps only the rules whose documentation names the weakness.

## The command-line family (E15-02, E15-03, E15-04)

These adapters share `adapters/cli_engine.py` (`CliAdapter`): a subclass names the executable and
returns its options and targets, and the base class does probing, the argument vector, telemetry
flags, extra arguments and SARIF ingestion. Every one runs as a subprocess, is client-installed,
and is skipped with an install hint when its binary is absent. None of the conformance cases below
was captured from a real run (no engine was installed when they were written): each `spec.json`
says so, and `--engines-live` re-records them.

| Engine id | Module | Languages | Licence | Notes |
|-----------|--------|-----------|---------|-------|
| `gosec` | `adapters/gosec.py` | Go | Apache-2.0 | `-fmt=sarif -no-fail -nosec`, generated files included; vendored modules read offline; on a package-loading failure candidates carry `engine.degraded=no_module_graph` and the scan notes reduced Go coverage |
| `flawfinder` | `adapters/flawfinder.py` | C, C++ | GPL-2.0+ | SARIF on stdout, confidence forced low, off by default |
| `cppcheck` | `adapters/cppcheck.py` | C, C++ | GPL-3.0+ | XML v2 converted to SARIF; DTDs refused |
| `detekt` | `adapters/detekt.py` | Kotlin | Apache-2.0 | CodeKavach config only; low severity |
| `psalm-taint` | `adapters/psalm.py` | PHP | MIT | needs `psalm.xml` and `vendor/autoload.php` |
| `brakeman` | `adapters/brakeman.py` | Ruby | Brakeman Public Use | needs a Rails app; off until licence attestation |
| `semgrep-ce` | `adapters/semgrep_ce.py` | many | LGPL-2.1 | rules only from `engines.rule_paths`; metrics off; off by default |
| `njsscan` | `adapters/njsscan.py` | JavaScript, TypeScript | LGPL-3.0+ | off by default |
| `mobsfscan` | `adapters/mobsfscan.py` | Java, Kotlin | LGPL-3.0+ | Android rules only; needs `semgrep` on PATH; findings marked `engine.domain=android`; off by default |
| `rubocop-security` | `adapters/rubocop_security.py` | Ruby | MIT | Security cops only, CodeKavach config; repository RuboCop files hidden; JSON converted to SARIF |
| `pmd` | `adapters/pmd.py` | Java | BSD-4-Clause | `category/java/security.xml` only; hard-coded key tagged as a secret |
| `spotbugs-fsb` | `adapters/spotbugs.py` | Java, Kotlin | LGPL-2.1+ | Build tier: needs `engines.allow_build`; FindSecBugs plugin required; analyses existing `target/classes`, `build/classes/**`, `out/production/**`, `*.jar`, `*.war`; dependency jars become the auxiliary classpath; no bytecode means no run and a coverage note; off by default |
| `dotnet-analysers` | `adapters/dotnet_analysers.py` | C# | MIT | Build tier: needs `engines.allow_build`; `dotnet build --no-restore` with CodeKavach's ruleset (CA2100, CA3xxx, CA5xxx) and the SARIF 2.1 error log; unrestored packages mean no run and a note asking for `dotnet restore` |
| `security-code-scan` | `adapters/security_code_scan.py` | C# | LGPL-3.0+ | Build tier (loading a project evaluates MSBuild); cross-check only; manifest `unmaintained_since = "2022"` prints a "not current" notice in the tools appendix; off by default |
| `devskim` | `adapters/devskim.py` | C#, C, C++, Java, JS, Python, Go, PHP, Ruby, Kotlin | MIT | off by default |

### C, C++, PHP, the graph platform and the restricted engines (E15-03)

| Engine id | Module | Languages | Licence | Notes |
|-----------|--------|-----------|---------|-------|
| `clang-tidy` | `adapters/clang_tidy.py` | C, C++ | Apache-2.0 WITH LLVM-exception | Build tier; needs a compile database; only `clang-analyzer-security.*`, `bugprone-*`, `cert-*`; YAML fixes converted to SARIF |
| `clang-sa` | `adapters/clang_sa.py` | C, C++ | Apache-2.0 WITH LLVM-exception | Build tier; the deeper, slower Clang engine; `clang --analyze` plist output with the bug path as a code flow |
| `progpilot` | `adapters/progpilot.py` | PHP | MIT | CodeKavach's own source, sink and sanitiser lists; upstream maintenance is sporadic; off by default |
| `joern` | `adapters/joern.py` | many | Apache-2.0 | JVM side-car; CodeKavach's query script in `data/joern/`; 1 hour timeout, weight 8, 8 GiB; off by default |
| `external-sarif` | `adapters/external_sarif.py` | any | MIT (adapter only) | runs nothing; reads the client's own SARIF files; engine is `external-sarif.<sub_id>` |
| `codeql` | `adapters/codeql_sarif.py` | any | CodeQL Terms and Conditions | never runs the CLI; reads a log the client produced; attestation required; off by default |

**Compile databases.** Both Clang engines read `compile_commands.json` at the root, under
`build/`, `out/` or a `cmake-build-*` directory, or at `engines.options.<id>.options.compile_db`.
The database is attacker-influenced: it is size-capped, parsed as JSON and never executed; the
`arguments` form is preferred, and the `command` form is split with `shlex` only to read it.
Entries whose file resolves outside the scan root, or whose arguments would load a compiler
plugin, are dropped. Only include, define and language-standard flags are passed on, rebased
onto the read-only copy of the source. Without a database the engine does not run, the coverage
note says how to generate one (CMake `-DCMAKE_EXPORT_COMPILE_COMMANDS=ON` or Bear), and
`cppcheck` and `flawfinder` remain the floor. CodeChecker is not used: it needs the database on
disk with its original paths, which the sandbox does not have, so `clang-sa` reads the analyser's
plist output directly.

**External SARIF.** List the client's files in `engines.options.external-sarif.options.paths`
(comma-separated, relative to the scan root or `reporting.output_dir`) and name the producing tool
in `options.sub_id`, or before each file (`semgrep=semgrep.sarif, sonar=sonar.sarif`) when they
come from several tools. `tool.driver.name` in the file is never trusted. A path outside both
directories is refused; a file over 64 MiB is refused unread; the log is checked with
`validate_log`; a log with any location outside the scan root is rejected whole. A result about a file or a line the source does not have is left out and
counted in a warning: its log was made from another revision. Every candidate
records its file in `properties["sarif.external_source"]`.

### Licence and distribution

| Engine | CodeKavach bundles it | The client installs it | Attestation |
|--------|-----------------------|------------------------|-------------|
| `cppcheck`, `flawfinder` | no | yes | none; copyleft, so run as a separate process and never linked |
| `clang-tidy`, `clang-sa` | no | yes (LLVM) | none |
| `psalm-taint`, `progpilot` | no | yes (Composer) | none |
| `joern` | no | yes | none; the query script is CodeKavach's own |
| `external-sarif` | the adapter only | the client runs their own scanner | none |
| `codeql` | no, and the CLI is never run | the client produces the log under their own licence | required; refused when hosted |
| `brakeman` | no, and never in a hosted image | yes | required; refused when hosted |

An engine whose manifest row sets `scans_proprietary_code = false` needs
`engines.options.<id>.options.licence_attestation` set. The sentence the operator confirms is in
`data/attestations.toml`, one per engine, and is shown word for word in the
`EngineLicenceBlocked` message, in `codekavach doctor`, and in the report's tools row, which
records that the client enabled the engine under their own licence. Setting the attestation is
the operator's statement, not CodeKavach's: CodeQL's terms allow analysis of open-source code and
academic research only, and the Brakeman Public Use License restricts use as a component of a
value-added service, which an audit engagement is.

### Engines documented but not shipped as adapters

* **MobSF** (Android/iOS, GPL-3.0): a server with an API, not a command-line scanner; it fits the E20 container tier. No adapter.
* **PHPCS security audit** (PHP, GPL-3.0 ruleset): unmaintained, and its JSON has no CWE or
  taint path. Per the recorded verdict (docs/research/INSIGHTS.md section 5.2) there is no
  adapter and no stub; Psalm taint analysis and Progpilot are the PHP engines.

## Build-tier engines

Running a client's build is running code the client did not write: package manager hooks, build
plugins and wrapper scripts all execute. `engines.allow_build` is therefore off by default and is a
restricted key, so a scanned repository's own `codekavach.toml` cannot switch it on. While it is
off, no build-tier adapter plans a run, and the scan's coverage notes name the engine and the
languages it did not analyse. While it is on, the build still runs inside the same network-free
sandbox with a scrubbed environment, so packages must be restored or vendored before the scan.
Discovery of bytecode, archives and project files stays inside the scan root, follows no
symbolic link, and stops at 50,000 entries.

## Adding a manifest row

Rows live in `src/codekavach/analysis/engines/data/manifest.toml`, one table `[engines.<id>]` per
engine. The file explains every key. A row needs `pinned_version`, `min_version`, `spdx_licence`,
`distribution`, `hosted_allowed`, `scans_proprietary_code` and `install`. Add `image` (pinned by
`@sha256:` digest) if the engine can run in a container, and the telemetry opt-out:

```toml
[engines.example]
pinned_version = "1.2.3"
min_version = "1.2.0"
spdx_licence = "MIT"
distribution = "client_installed"
hosted_allowed = true
scans_proprietary_code = true
install = "pipx install example-engine"
telemetry_env = { EXAMPLE_NO_TELEMETRY = "1" }
```

A row without a documented opt-out must say `no_documented_opt_out = true`, and the loader refuses a
row that lists neither. The licence verdict itself is a human decision recorded in
`docs/research/INSIGHTS.md`; do not guess it.

## Reading SARIF

For an engine that writes SARIF, `parse` is one line:

```python
from codekavach.analysis.engines.sarif.ingest import ingest_engine_run

def parse(self, run: EngineRun, root: Path) -> Sequence[Candidate]:
    return ingest_engine_run(self.spec, run, root)
```

`ingest_engine_run` takes the code-flow order and the candidate kind from your `EngineSpec`, the
engine version from the probe, and returns candidates with locations resolved against the read-only
view, CWE, severity, confidence, a `ckfp1` fingerprint computed from the real file lines, and a
taint path where the code flow validates. It raises `SarifFormatError` for a log that is not
usable and `SarifSizeError` for one over the size limit; the scheduler turns either into an
`engine_error`.

What an adapter adds is data, not code:

| Table | Holds | Used for |
|-------|-------|----------|
| `data/cwe_fallback.toml` | rule id or rule-id prefix to CWE numbers, per engine id | engines that put no CWE in their SARIF |
| `data/severity_map.toml` | the engine's level map, confidence words and per-rule severities | engines whose vocabulary is not SARIF's `level` |

The CWE is looked up in the rule properties, then the rule tags, then the SARIF taxonomies, then
the fallback table, and `properties["cwe.source"]` records which one fired. A rule that names only
a Pillar-level weakness gets an empty `cwe` and `properties["cwe.unmapped"]`. Engine severity is an
opinion; the verdict is decided later.

Things the reader does on purpose: it ignores `region.snippet`, drops results whose file is not in
the view or whose URI leaves the root (counted in one `sarif_results_skipped` log event), keeps
engine partial fingerprints only as `sarif.partial_fingerprint.*` properties, carries suppressions
in `sarif.suppressed` without acting on them, and gives a secret candidate the rule's description
as its message instead of the engine's text.

## Recording a conformance case

A conformance case is a small, synthetic project plus the engine's real output saved as a file, in
`tests/fixtures/engines/<engine-id>/<case>/`:

| File | Content |
|------|---------|
| `spec.json` | `engine_version`, `output_file`, `languages`, and optionally `planted_secrets` (synthetic values that must not reach a candidate) |
| the output file | the engine's raw output, exactly as recorded |
| `expected_candidates.json` | the golden candidates, canonical JSON, with the random ids replaced by positions |
| `tree/` | the synthetic project the engine scanned |

`tests/integration/engines/test_conformance.py` runs `run_adapter_contract` over every case with no
engine installed. It checks the declared languages and tier, the argument vector (an executable
first, no shell metacharacter), the golden comparison, that every candidate validates and names only
files of the tree, and that no planted secret appears. Register your adapter in
`adapter_for` there, record a case with `uv run pytest --engines-live` (refused when `CI` is set;
it needs the engine installed), review the diff, and write the golden with
`CODEKAVACH_UPDATE_GOLDEN=1`. Use only synthetic code and the vendor-documented example values from
`AGENTS.md` section 3.

## Reviewer checklist

- [ ] The adapter imports no engine package and `argv` is a tuple of separate arguments.
- [ ] Paths are tokens, not temporary directories.
- [ ] `expect_exit_codes` lists every exit code that means success.
- [ ] The manifest row exists with a pinned version, a licence, and a telemetry opt-out or the
      explicit statement that there is none.
- [ ] `parse` raises on malformed output instead of returning an empty list.
- [ ] No engine output (stderr, snippets) goes into a log message or an error text.
- [ ] A secret candidate's `message` and `properties` hold no secret value.
- [ ] `config_filenames` lists the files the engine would otherwise read from the repository.
- [ ] There is a conformance case, and `probe` and `parse` are tested with the engine absent.
- [ ] The engine id is registered through the `codekavach.engines` entry-point group, and the
      distribution is one the operator allowed in `[plugins]`.

## Limits worth stating in a report

- The subprocess sandbox isolates the network only on Linux when user namespaces are available.
  On macOS and Windows an engine run that way can reach the network; the scan records
  `engine_network_not_isolated`.
- The read-only view uses file modes. It stops an engine that does not change modes itself; the
  container sandbox is the stronger control.
- A failing engine does not stop the scan. The failure is recorded as an item failure with one of
  `engine_unavailable`, `engine_timeout`, `engine_error`, `engine_output_truncated`,
  `engine_licence_blocked` or `engine_sandbox_error`, so the report can say which engine did not run.
