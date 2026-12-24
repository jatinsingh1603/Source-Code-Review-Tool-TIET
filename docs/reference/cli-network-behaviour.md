# Network behaviour of the CLI

Owning epic: E05 (issue E05-32). Related: invariant I1 in `docs/ARCHITECTURE.md` section 6.3, ADR-0003 (single egress).

This page states which `codekavach` commands can use the network, through which component, and how that is tested. It describes what the tests measure; it is not a statement about code that the tests do not reach (see "Limits" below).

## Policy

1. LLM traffic leaves the process through one component only: `codekavach.privacy.egress.transport`. The command layer (`codekavach.cli`) builds no request and opens no connection.
2. CodeKavach has no telemetry, no update check and no crash reporting. No command contacts a CodeKavach or third-party service on its own account.
3. Every command not listed as network-capable below is local: it opens no socket, performs no DNS lookup and starts no program other than those allow-listed for it.

## Commands that can use the network

| Command | When | Component that connects |
|---------|------|-------------------------|
| `codekavach scan` | A remote LLM provider is selected, remote use is allowed and consent was given. Not with `--no-llm`, `--offline`, or a local provider or test double. | `codekavach.privacy.egress.transport` |
| `codekavach providers test` | The tested provider is remote; same conditions as a scan. `mock` and `replay` are local test doubles. | `codekavach.privacy.egress.transport` |
| `codekavach doctor --probe-providers` | Only when the option is given, for a remote provider that is allowed, whose privacy level sends something and that has consent (`docs/reference/cli-doctor.md`). Not with `--offline` for a remote provider. A local provider is probed also with `--offline`. | `codekavach.privacy.egress.transport` |
| A scan or `providers test` with a provider that has an `identity` table (opt-in) | Before a request that may be sent, when there is no credential or it is about to run out: one sign-in to the cloud of the provider. Not in a dry run and not in the `airgapped` profile. | `codekavach.privacy.egress.identity`, the [ADR-0003 exception for cloud sign-in](../adr/ADR-0003-exception-cloud-sign-in.md). It sends the proof of an identity, never code or findings, to one fixed host per method, and is recorded in `ledger/sign-ins.ndjson` beside the egress ledger. |
| `codekavach sync github` | Only with `integrations.github.enabled = true`. A real run (`--apply`, or `dry_run = false`) always connects to the GitHub API (`integrations.github.api_url`, default `https://api.github.com`). A dry run, which is the default, reads existing issues with GET only when a token is set; without a token, with `--offline` or while the integration is not enabled it opens no connection. A real run with `--offline` is refused. | `codekavach.integrations.github.transport`, the named non-LLM transport of the ADR-0003 exception (an import-linter ignore for `httpx`). It sends masked metadata only, never vault contents, and is not recorded in the egress ledger because it is not LLM egress. It retries with back-off on rate limits and gives up after two minutes of waiting. |
| `codekavach sync pull-request` | As `sync github`. With `--export` it opens no connection. | As `sync github` |
| SCA advisory database updates (planned, E19) | When an update is requested. | As for `sync github`: the non-LLM transport of the owning epic's ADR-0003 exception |
| `python -m codekavach.eval.datasets ensure <id>` (evaluation only) | Only when a registered corpus archive is missing from the cache, `eval.allow_download` is true, `eval.offline_only` is false and the archive host is in `eval.download_hosts`. Off by default. | `codekavach.eval.datasets.fetch`, the [ADR-0003 exception for dataset fetch](../adr/ADR-0003-exception-dataset-fetch.md). It only pulls a fixed public archive URL, verifies the pinned checksum before use, and never sends repository content. |
| `codekavach serve` with Google sign-in (opt-in) | Only when the client id, the secret and an allowed domain or address are set: one request to Google's token endpoint per sign-in. | `codekavach.server.auth.google`, the [ADR-0003 exception for Google sign-in](../adr/ADR-0003-exception-google-sso.md). It sends the authorisation code and the OAuth client credentials, never code or findings, and is not recorded in the egress ledger. |
| `codekavach serve` with OpenID Connect sign-in (opt-in) | Only when the issuer, client id, secret and an allowed domain are set: the issuer's discovery document and key set (cached for an hour) and one request to its token endpoint per sign-in. | `codekavach.server.auth.oidc`, the [ADR-0003 exception for OpenID Connect sign-in](../adr/ADR-0003-exception-oidc-sso.md). It sends the authorisation code and the OAuth client credentials, never code or findings, and is not recorded in the egress ledger. |

Dataset downloads for evaluation follow the same rule as advisory updates.

A send to an LLM provider is recorded in the egress ledger (`codekavach privacy ledger show`). `--offline` and `llm.allow_remote = false` refuse remote providers before anything is sent, and the consent gate runs before the first request (`docs/reference/cli-consent.md`).

## Local commands

`--version`, `--help`, `doctor` (without `--probe-providers`; it starts the version command of an enabled external engine through that engine's adapter, once epic E14 provides adapters), `providers list` (also with `--check-secrets`, which reads the local keyring), `vault status`, `vault rotate`, `vault destroy`, `privacy notice`, `privacy consent ...`, `privacy inspect`, `privacy ledger show`, `privacy ledger verify`, `config ...`, `init`, `report`, and `scan` with `--no-llm`, `--offline` or a local provider.

`scan` may start `git` to read the repository. No other local command starts a program.

## How this is tested

| Test | What it measures |
|------|------------------|
| `tests/privacy/test_cli_no_network.py` | Each listed local command runs with `socket.socket`, `socket.create_connection`, `socket.getaddrinfo` and `ssl.SSLContext.wrap_socket` replaced by functions that record the attempt and raise. The recorded count has to be zero, so an attempt whose exception was swallowed is still seen. `subprocess.Popen` is recorded; a program outside the command's allow-list fails the test. A command whose back end is not built yet exits 2 with `backend_unavailable`. |
| `tests/privacy/test_cli_static_imports.py` | No file under `src/codekavach/cli/` imports `socket`, `ssl`, `http.client`, `urllib.request`, `urllib3`, `httpx`, `requests`, `aiohttp`, `websockets`, `smtplib`, `ftplib`, a provider SDK (`anthropic`, `openai`, `google.generativeai`, `boto3`, `litellm`) or an analytics package (`sentry_sdk`, `posthog`, `segment`, `mixpanel`). This covers code that tests do not execute, such as an error handler. |
| Import contract `cli-no-direct-egress` (`.importlinter`, run by `lint-imports`) | `codekavach.cli` does not import `codekavach.privacy.egress.transport`, `codekavach.llm.providers` or `codekavach.privacy.vault`. The CLI reaches the provider probe and the vault's administrative facade at run time through `codekavach.cli.backends.load_backend`. |
| `tests/privacy/test_no_telemetry_deps.py` | Neither `uv.lock` nor the installed environment contains `sentry-sdk`, `posthog`, `analytics-python`, `mixpanel` or `opentelemetry-exporter-otlp`. An exception needs an ADR. |
| `tests/privacy/test_import_contracts.py` | Each import contract is broken by a planted violation, so the contract is known to detect one. |

The default test run also blocks sockets through `pytest-socket` (`tests/privacy/test_network_blocked.py`).

## Limits

- The dynamic test covers the listed invocations, not every option combination.
- The static checks see `import` statements. They do not see `importlib.import_module`, `__import__`, native extensions or child processes; the socket block and the subprocess record are the runtime controls for those.
- Some provider SDKs and LiteLLM fetch version or pricing data on import or first use. The CLI does not import them (static test). Their behaviour inside the transport and the adapters is for E12 and E22 to test.
- Third-party analysis engines run as external processes (E14); sandboxing them is the concern of E14 and E40, not of this page.
