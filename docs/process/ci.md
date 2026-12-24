# Continuous integration

What the pipeline checks on every push to `main`, so that a green badge can be read for what it shows. The workflow is [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml). To run CodeKavach in the pipeline of your own repository, see the [GitHub Action guide](../guide/github-action.md).

## Jobs


| Job | Command | What a green result means |
|-----|---------|---------------------------|
| `lint` | `make lock-check fmt-check lint changelog-check telemetry-check docs-check` plus schema drift, schema examples, CLI reference and schema compatibility | `uv.lock` matches `pyproject.toml`; Ruff format and lint clean; no telemetry package in the lock file; documentation links and anchors resolve; the published JSON Schemas and the command-line reference match the code; no breaking schema change without a version bump. |
| `typecheck` | `make type` | mypy in strict mode over `src/codekavach`. |
| `contracts` | `make contracts` (`lint-imports`) | The import contracts in `.importlinter` hold. The ones to name: **I1** only `privacy.egress.transport` may import a network client; **I2** the LLM layer never imports raw-code packages; **I3** the vault is not importable from analysis, LLM, risk, report or integrations; the CLI does not import the egress transport or the vault; no analysis engine is imported as a library (ADR-0002). |
| `hooks` | `pre-commit run --all-files`, then the secret scan as its own step | The same hooks a contributor runs: workflow schema, YAML/TOML/JSON, mypy, contracts, schema drift. The secret scan (detect-secrets against the audited `.secrets.baseline`) fails on a new finding; a baseline entry whose line number only moved does not fail it. |
| `commits` | `tools/dev/check_commit_msg.py --ci` | Every pushed commit follows `<area>: <summary>` with an issue reference and no tool attribution. |
| `test` (4 cells) | `make cov` with `-n auto --dist worksteal -m "not network and not perf"` | The whole suite on Linux and macOS, Python 3.12 and 3.13, on every core, with branch coverage and an 85 % gate. Sockets are disabled for every test (`pytest-socket`). This includes the privacy tests in `tests/privacy/`, below. |
| `perf` | `make perf` | The performance budgets on an unloaded runner: one process, no parallel workers, no coverage tracing. |
| `build` | `make build` | The wheel and sdist build; the wheel holds no tests, ships `py.typed` and the database migrations. |
| `licences` | `make licences` | Every runtime dependency's licence is allowed by the policy in `pyproject.toml`. |
| `selftest` | `codekavach selftest --out selftest-out` (budget 3 minutes) | The sample project end to end on the mock provider: the scan, the ledger verification, the zero-leak check and the PDF report. The run fails if a listed term occurs in any ledger payload. The pages are kept as the `selftest-output` artefact. |
| `detector-eval` | `tools/detector_eval.py --check` | Recall of every HIGH-confidence secret/PII detector subtype on the labelled corpus is 1.0; the table is in the job summary. |
| `ui` | `npm ci && npm run build && npm test` in `ui/` | The web dashboard type-checks, builds and passes its unit tests. Green and skipped when `ui/package.json` is absent. |
| `vscode` | `make vscode-check` | The VS Code extension type-checks, builds and passes its tests. |
| `docker` | `docker buildx build -f deploy/docker/Dockerfile.server` (no push) | The server image (API, dashboard and CLI) builds from a clean checkout. Publishing is the separate Images workflow. |
| `setup-scripts` | `./setup.sh --local`, `./setup.ps1 -Local`, `./setup.sh --docker`, each followed by `--check` and `--uninstall --purge` | A new user's first command works on a clean Linux runner, and the removal leaves nothing behind. PowerShell runs on Linux here, not on Windows. |
| `privacy-suite` | `make privacy` | The tests of the invariants I1 to I6 on their own, so that a broken invariant is named in the list of checks. |
| `hostile`, `fuzz` | the hostile-input suites; `make fuzz FUZZ_SECONDS=30` | Hostile repositories and inputs, the time budgets of the regular expressions, the limits of the engine sandbox, and a short run of every fuzz target. The nightly workflow fuzzes for longer. |
| `docs` | strict build of the site and the tests in `tests/docs` | The documentation site builds without a warning and loads nothing from another host. |
| `airgapped` | `tools/bundle` | The air-gapped bundle is built, then installed and run in a container without a network. |
| `provider-conformance` | `pytest tests/conformance -m conformance` | Every registered LLM provider adapter (AgentRouter, OpenAI, Anthropic, Gemini and the others) meets the same request and response contract, in offline and recorded-cassette modes; no key and no connection. |
| `ci-ok` | | The single required check: green only when every job above is green. |

### The privacy invariants in the test job

These run in every `test` cell; the test files are under `tests/privacy/` and `tests/integration/`.

| Invariant | What is checked | Tests |
|-----------|-----------------|-------|
| I1 Single egress | Only the transport may import a network client; every other socket is refused; a new locked dependency must be classified as network-capable or reviewed offline before the build passes | `test_i1_single_egress.py`, `test_network_blocked.py`, `test_cli_no_network.py`, `test_core_offline.py` |
| I2 No raw code to the LLM layer | The LLM layer accepts sanitised payloads only; the static guard bites on a planted violation | `test_i2_static_guard.py`, `test_egress_guard.py`, `test_guard_bites.py` |
| I3 Vault locality | Vault contents never leave the vault module or appear in logs | `test_vault_locality.py`, `test_scoped_store.py`, `test_log_redaction_properties.py` |
| I4 Fail closed | An error or timeout in a privacy step blocks that candidate's payload | `test_fail_closed_pipeline.py`, `test_timeout_fail_closed.py` |
| I5 Determinism | Same salt, same input, same pseudonyms | `test_pseudonym_determinism.py`, `test_pipeline_salt_locality.py` |
| I6 Completeness | Property-based: no vault key of four or more characters occurs in any ledger payload; the ledger is hash-chained and tamper-evident | `test_i6_ledger.py`, `test_ledger_tamper.py`, `test_redaction_invariants.py` |
| Zero leak | The whole self-test with sockets refused; no listed term in any ledger payload; a remote provider is refused | `tests/integration/test_selftest_zero_leak.py` |

## The same gates on your machine

```bash
uv sync --all-extras
make check                                                 # format, lint, types, contracts, tests
make privacy                                               # the invariant tests I1 to I6
uv run pytest -q tests/integration/test_selftest_zero_leak.py
```

`make prepush` adds the hooks and the documentation, changelog, licence and telemetry checks.

## Models and keys

No job calls a hosted model or needs a key: every test uses the `mock` or `replay` provider, and sockets are refused in the test suite.

## Reading a red run

| Symptom | Cause | What to do |
|---------|-------|------------|
| The run was cancelled | Several pushes arrived together; the pipeline tests the newest one | Open the next completed run. |
| Only `commits` is red | A commit message broke the convention. History on `main` is not rewritten, and the job reads the commits of each push only | The log names the commit and the rule. |
| Only `hooks` is red, at the secret scan | The scanner flags anything that looks like a credential | A real one: remove and revoke it. A name that is no value gets `# pragma: allowlist secret`. |
| A 3.13 cell lists `unclosed database in <sqlite3.Connection` | A test did not close a database; Python 3.13 reports it on whichever test runs next | Find the test that creates a server or a store without closing it. |
