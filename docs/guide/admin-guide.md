# Admin guide

For the person who deploys CodeKavach for a team, manages accounts and sets what may leave the organisation. Day-to-day use is in the [User guide](user-guide.md); reading reports is in the [Auditor guide](auditor-guide.md).

## 1. Deploy with Docker Compose

The dashboard, the REST API (`/api/v1`) and the CLI ship as one image listening on port 8080, with all state under `/data`, running as an unprivileged user on a read-only root filesystem.

```console
$ git clone https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET.git codekavach
$ cd codekavach
$ cp .env.example .env && chmod 600 .env
$ $EDITOR .env
$ docker compose up -d --build
$ docker compose ps                                  # wait for (healthy)
$ curl -s http://127.0.0.1:8080/api/v1/health
```

`.env` holds:

| Variable | Kind | Meaning |
|----------|------|---------|
| `CODEKAVACH_ADMIN_PASSWORD` | value | First password of the `admin` account. Empty: the server generates one ([First sign-in](deploy.md#first-sign-in)). |
| `CODEKAVACH_AGENTROUTER_API_KEY` | secret | Key for the `agentrouter` provider. Empty keeps the stack offline. |
| `CODEKAVACH_VAULT_PASSPHRASE` | secret | Derives the key of the pseudonym vault. Keep it: changing it makes existing vaults unreadable. |
| `CODEKAVACH_BIND`, `CODEKAVACH_PORT` | value | Where the dashboard listens on the host. The default `127.0.0.1:8080` is reachable from this machine only; use `0.0.0.0` to expose it on the LAN, and then put TLS in front of it. |
| `CODEKAVACH_IMAGE` | value | Image tag compose builds and runs. |

Never commit `.env`. The image build context excludes it, state directories, vaults and key files.

**Data and backups.** The named volume mounted at `/data` holds the database (users, projects, scans, findings, triage, audit log), scan workspaces, uploads and the vault. Back it up as one unit, and the keys apart from it, as [Deployment](deploy.md#backup-and-upgrade) shows; restoring the database without the vaults and their passphrase loses the ability to restore pseudonyms for old scans.

**The server key.** Saved provider keys are sealed with it. Unless you give the server one, in `CODEKAVACH_SERVER_KEY` or in the file that `CODEKAVACH_SERVER_KEY_FILE` names, it writes a key to `server.key` in the data directory at its first start, beside the vault passphrase, and warns that a copy of `/data` then holds both. [Keep the keys away from the data](deploy.md#keep-the-keys-away-from-the-data) says how to separate them. If it is lost or changed, provider keys have to be saved again.

**Upgrading.** Pull, then `docker compose up -d --build`.

Other deployments: a Helm chart (`deploy/helm`), an air-gapped bundle, a compose profile with a local Ollama model (`--profile local-llm`) and a network-less profile (`--profile airgapped`). See [Deployment](deploy.md).

### Without Docker

```console
$ uv sync --extra server --extra reports
$ uv run codekavach serve --host 127.0.0.1 --port 8080
```

The release wheel and the server image carry the dashboard. In a checkout, build it once with `cd ui && npm ci && npm run build`; `serve` finds `ui/dist`, or take `--ui-dir`. Interactive API documentation is at `/api/docs`, for people signed in to the dashboard.

## 2. Users and roles

The first start creates `admin` with a temporary password: yours, or one the server generates and shows once ([First sign-in](deploy.md#first-sign-in)). A password you set for somebody else is temporary too: they choose their own when they sign in, by user name or by e-mail address. For a service account, send `"must_change_password": false` with `POST` or `PATCH /api/v1/users`. An e-mail address that two accounts carry signs in neither. Create further accounts under **Admin, Users** (or `POST /api/v1/users`).

| Role | Can do |
|------|--------|
| **admin** | Everything: users, settings, policy, providers, plus all below. |
| **auditor** | Projects, scans and triage; privacy summary, ledger and ledger verification; the original-versus-sent pair of a ledger entry; protected content; answers to proposed [decisions](../configuration/gate.md); the audit log. |
| **developer** | Projects, scans and triage, also proposals of decisions; privacy summary and ledger metadata. Not the original-versus-sent pair. |
| **viewer** | Read projects, scans, findings and statistics; download reports. |

A server can hold more than one organisation. The table describes a role inside the organisation it is held in: only an admin of the `default` organisation changes settings, policy and providers, which every organisation shares, and creates organisations. An admin of another organisation manages that organisation's accounts and nothing else. See [Hosted mode](../deployment/hosted-mode.md).

The first administrator of another organisation comes from the dashboard, or from the command line of the server, which reads the password from standard input:

```console
$ codekavach serve init-admin --tenant acme --email admin@example.com --password-stdin
```

People can also sign in with **Google** or with your identity provider over **OpenID Connect** (Entra ID, Okta, Keycloak and others). Both are off until you set them up: [Google](deploy.md#google-sign-in), [OpenID Connect](deploy.md#openid-connect-sign-in). You choose which e-mail domains are admitted and the role a new account gets. SAML is not supported.

An organisation can hold the key of its own scans. Under **Admin**, **Organisations**, choose who holds the vault key: this server, a passphrase the organisation keeps, or its own key in a key-management service. With its own passphrase, the dashboard asks for it when a scan starts and when somebody opens a payload, verifies the ledger, downloads the attestation or reviews a finding; a lost passphrase cannot be recovered. The change applies to new scans. What each choice needs from the server is in [Key custody options](../deployment/hosted-mode.md#key-custody-options).

The dashboard keeps its session in a cookie that scripts cannot read; the API takes the same token as a bearer token. A session expires after 12 hours and is revoked on logout, on a role or password change and when a user is deactivated. Passwords are stored as scrypt hashes. A wrong password costs time: after ten wrong guesses an address waits a minute for that account, and twice as long after each further one, up to a quarter of an hour. Guesses made elsewhere do not lock out an address the account has signed in from. One address may also try 30 passwords a minute over all accounts. Every login, every denial (a repeated one is counted, not listed again, within a minute) and every read of an original-versus-sent pair is written to a hash-chained audit log, which only admins and auditors can read.

Audit events and rendered reports are deleted when they are older than the retention period (365 days); the pseudonym vault has its own, `privacy.vault.retention_days`. **Admin** shows what the server holds and since when. To run scans in processes of their own, or on PostgreSQL, see [Hosted mode](../deployment/hosted-mode.md#api-and-workers-in-separate-processes).

Give the original-versus-sent pair only to people who are allowed to see the original code, since it displays it next to what was sent.

## 3. Policy

Two layers decide what may leave.

**Organisation policy** (`policy.toml`, signed or pinned by the security team) constrains the tool's configuration for everyone: a minimum privacy level, a minimum level per provider trust tier, globs that are never prepared for egress, which provider kinds, ids and hosts are allowed, whether the GitHub integration is allowed. It can reject or clamp a value; it cannot loosen one. See the [organisation policy guide](../configuration/organisation-policy.md) and the examples `docs/examples/policy.bank-strict.toml` and `policy.minimal.toml`.

**Project privacy policy** (`codekavach.policy.toml`, edited under **Settings, Privacy policy**) sets levels per path, per language, per rule or CWE, and per classification tag such as `pci`; a file can only tighten what the organisation set, and `never_send = true` overrides every level. See [Privacy levels, policy and score](../privacy/policy-levels-score.md). `codekavach privacy explain <file>` shows which rule decided.

**Protected content** (under **Settings, Privacy policy**, for the selected project) keeps code and values back wherever they turn up, also after a copy, a rename or a reformat. An auditor or administrator registers a file or folder of the newest scan, or pastes a list of values such as customer numbers. The server stores keyed hashes only, under the organisation's data key, and applies them to every scan and on-demand review of the project. What is recognised and what is not: [privacy policy guide](privacy-policy.md#code-and-values-that-are-kept-back-wherever-they-are).

**Dismissals.** By default whoever may triage can close a finding as a false positive alone. `[findings] approve_dismissals_from = "high"` in the organisation policy asks for a second person, and `[gate]` sets which findings block whatever a project says. See [gate rules and team decisions](../configuration/gate.md).

Recommended starting point for a regulated organisation: minimum level L3, public providers at L4, `never_send` for key material and anything under a hardware-security-module path, `llm.allow_remote = false` for the most sensitive repositories, and a local model for those.

## 4. Providers

Open **Providers** in the sidebar to see every provider, whether it is configured, its default model, and whether it runs locally. **Run health checks** sends a tiny request through the egress path and reports success and latency on each card. The [Provider guide](providers.md) covers each one.

Rules of thumb:

- **+ Add provider** defines one for every organisation: a hosted service, or a gateway or model server whose host the server's configuration allows. See [Adding a provider](providers.md#adding-a-provider-on-the-dashboard).
- A hosted provider needs a key and consent to send. Save the key under **Admin**, **Provider keys**: it is sealed at once, never shown again, and used for the scans, finding reviews and provider tests of your organisation only. Choose the provider from the list; one without a default model needs a model name too. Scans use the model saved with the key; the default model in the server settings goes with the server's own key. Deleting a key asks first, because the key cannot be shown or restored.
- Whoever runs the server can instead set the provider's environment variable, or name a file, for every organisation that saved no key of its own. The server stores such references, not the values.
- A key reference set through the API may name only the variable documented for that provider, for example `env:OPENAI_API_KEY` for `openai`. To allow others, list them in `CODEKAVACH_SERVER_PROVIDER_KEY_REFS`, for example `env:TEAM_LLM_KEY,file:/run/secrets/` (a final slash allows every file in that directory). A key alone does not enable a provider that has no model: [define it](deploy.md#hosted-providers) first, or make it the default provider with a default model. Only an operator is shown where such a key is kept. The server's own secrets (`CODEKAVACH_SERVER_*`, the admin password, sign-in client secrets, everything in the data directory) are refused even when listed, because a provider key is sent to that provider.
- `mock` and `replay` answer on the machine and send nothing. Use them to try the product and to check the pipeline.
- **Model on your own network** (under **Settings**, **Organisation defaults**) names the provider that reviews the findings at level L0, which no hosted provider may see, for every organisation. It must have the trust tier `local`. It cannot be deleted or disabled while it is chosen. See [the rules](providers.md#a-model-on-your-network-for-the-strictest-code).
- A provider's trust tier sets the minimum privacy level it may receive.

## 5. Organisation settings and reports

**Settings** holds the organisation name printed on reports, default provider, model and privacy level for new scans. Reports are rendered on the server (HTML, PDF, DOCX, SARIF, JSON, CSV, XLSX, Markdown). The PDF renderer needs the report libraries that the image includes; a checkout needs `--extra reports`.

**Signatures.** The server signs every integrity manifest and downloaded attestation with an Ed25519 key. It makes the key at its first start (`report-signing.key` in the data directory, mode 0600). To keep the key apart from the data, set `CODEKAVACH_REPORTING__INTEGRITY__SIGNING_KEY_REF` in the server's environment (with Docker Compose in `.env.providers`) to a secret reference: `file:/run/secrets/report-signing.pem` for a mounted secret or `env:NAME`. Download the public key on the **Reports** page and send it to the recipients of reports by another route than the reports themselves; they check what they receive with `codekavach verify`.

## 6. GitHub integration

A scan's findings can be synced to issues in the client's repository: `POST /api/v1/scans/{id}/sync/github` with `{repo, token_ref, dry_run}` (the dashboard has a dialog for it). The token is passed as a reference, never stored. Run with `dry_run` first: it returns the issues that would be created, updated and closed. The repository also ships a GitHub Action and a review workflow that uploads SARIF.

## 7. Operations checklist

- [ ] `admin` has signed in and chosen a password; `/data/initial-admin-password` is gone.
- [ ] `CODEKAVACH_VAULT_PASSPHRASE` set, stored in a password manager and included in the disaster-recovery plan.
- [ ] Dashboard reachable only through TLS if it is not bound to localhost.
- [ ] Organisation policy in place; minimum level agreed with the security team.
- [ ] Provider keys stored as secrets, not in the repository or in screenshots.
- [ ] `/data` backed up; a restore was rehearsed.
- [ ] Auditors can open **Egress ledger** and **Verify** passes.
- [ ] `docker compose ps` is healthy; `/api/v1/health` is monitored.
