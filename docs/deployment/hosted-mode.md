# Hosted mode: what the operator can and cannot read

This page is for anyone who runs the CodeKavach server for other teams or clients (a hosted
operator), and for those clients. It states what the operator can read, what it cannot read
without a tenant's key, and how tenants are kept apart.

## Tenants

A server holds one or more tenants (organisations). Every server has the tenant `default`,
created on first start; rows written before tenancy existed belong to it. A server operator creates
more in **Admin**, **Settings** (`POST /api/v1/orgs`) and adds members there (`PUT /api/v1/orgs/{id}/members/{user_id}`). A
request acts in the caller's own tenant (the default one when they belong to it, else the one they
joined first) unless it sends `X-CodeKavach-Tenant: <tenant id>`, and only a member of that tenant
may send it (`403 tenant_forbidden` otherwise). An account that belongs to no tenant can do nothing
(`403 no_organisation`).

Projects, scans, findings, reports, vaults, accounts, tokens and audit events carry their tenant.
A row of another tenant answers `404`, so a guessed identifier does not even reveal that it exists.
Statistics, trends, provider usage, notifications and the audit log count the acting tenant only.

## Who administers what

A role is held in one tenant ([ADR-0014](../adr/0014-server-roles-are-held-per-organisation.md)).

| | Administrator of a tenant | Server operator: administrator of the `default` tenant, acting there |
|---|---|---|
| Projects, scans, findings, reports, vaults | their tenant's | the `default` tenant's |
| Accounts | create accounts in their tenant; change the role of its members; change the password, name, e-mail or active flag, or delete, only while the account belongs to no other tenant (`403 account_shared`) | every account |
| Bring an existing account into a tenant | no (`404`): create one instead | yes |
| Sealed provider keys | their tenant's | the `default` tenant's |
| Settings, privacy policy | read | change; they apply to every tenant's scans |
| Create tenants, retention sweep, evaluation run, server health | no (`403 operator_required`) | yes |
| Projects that read a directory of the server or a repository with its GitHub token, issue sync with the server's GitHub token | no | yes |
| Audit log | their tenant's events, and whether the chain is intact | the `default` tenant's events, and how many the chain holds |

Give the `default` tenant's administrator role only to people who run the server. Create the first
administrator of a client with `codekavach serve init-admin --tenant <short name>`: that account has
no role outside the client's tenant.

**Upgrading.** At the first start the server writes down the memberships that older releases only
implied. An account without any tenant keeps its role in `default`. An account that belongs to
another tenant only loses the access to `default` it used to have; add it there if that was
intended.

These checks run in the application on every request and work the same on SQLite and PostgreSQL.
On PostgreSQL an operator can add row-level security as a second layer
(`CODEKAVACH_SERVER_ROW_LEVEL_SECURITY=1`). The tables of projects, scans, findings and their
history, notices, audit events, report records, jobs, sealed provider keys and provider checks then
carry a policy, and each request names its tenant to the database, so a
query that forgot its tenant condition still returns that tenant's rows only. Work that serves no
signed-in request sees every row: sign-in, a signed report link, scans, the audit writer and the
retention sweep. Accounts, memberships and the server's settings have no policy; the application
alone keeps them apart. PostgreSQL applies no policy to a superuser or a role with `BYPASSRLS`, so the server does
not start with the setting when it connects as one, or when the database is SQLite. Let it connect as
an ordinary role that owns its database.

A report prints the name, title and classification of its own organisation. What the configuration of
the server adds to a report (`reporting.logo`, `reporting.docx.template`, the certificate that signs
the PDF) is the operator's and the same for every organisation: name nobody's client in it.

## What the operator can read

Anyone with access to the server's data directory or database can read:

- every database row: users, projects, scans, findings with their triage history, settings and
  the audit log;
- the source of every project (uploaded archives, clones and copies in the scan workspaces);
- each scan's egress ledger: what was sent when, and, under the custody `operator`, the sanitised
  payloads themselves;
- the model's answers, kept so that an unchanged request is not sent twice;
- the reports written for each scan.

So the operator can read the client's code. Hosted mode does not hide source from the operator;
it keeps tenants apart from each other and keeps secrets sealed.

## What the operator cannot read without a key

- **Provider API keys** saved through the server (`PUT /api/v1/providers/{id}/key`). Each is
  sealed with AES-256-GCM under its tenant's own data key, and bound to the tenant and provider,
  so a sealed value copied to another tenant's row does not open. The tenant data keys are stored
  only wrapped by the server key, which never enters the database: it comes from
  `CODEKAVACH_SERVER_KEY` (64 hex characters), from the file `CODEKAVACH_SERVER_KEY_FILE` names, or
  from `server.key` in the data directory (created on first start, mode 0600). A hosted server sets
  `CODEKAVACH_SERVER_REQUIRE_EXTERNAL_KEYS=1`, so that it does not start in the last case. No route ever returns a stored key; `GET /api/v1/providers/keys`
  says only whether one is stored. An operator who holds the server key can open them.

  A saved key is what that tenant's scans, finding reviews and provider tests send, and it wins
  over any key of the server (`provider_key_refs`, `OPENAI_API_KEY` and the like). It is opened for
  one request or scan, held in the memory of the process that runs it (the API, or the worker in
  queue mode), and sent only to the provider it was saved for, at the address the server knows.
  It is never written to the scan's files, a log or an environment variable. After the key is
  deleted, or when the server key changed and it no longer opens, the provider counts as having
  no key for this tenant; in the second case the server's own key is not used instead.
- **Pseudonym mappings and stored payloads** (the vault and the ledger of each scan), when the
  tenant's key custody keeps the key away from the operator. See below. The ledger's other fields
  (time, provider, model, token counts, hashes) are not sealed.

## Key custody options

Each scan has a mapping vault and an egress ledger, sealed with one key. A tenant's
`vault_key_custody` says who holds that key
([ADR-0018](../adr/0018-vault-key-custody-per-organisation.md)):

| Option | Where the key comes from | Who can decrypt at rest | Trade-off |
|--------|--------------------------|-------------------------|-----------|
| `operator` | The server's vault passphrase, or, with `vault_key_ref`, a passphrase the operator keeps for this tenant alone. | The operator. | Simplest; scans run unattended. |
| `tenant_passphrase` | A passphrase the tenant's people give with each request that needs it. The server holds it in memory for that request or scan and stores nothing that opens the vault. | Nobody without the passphrase. | Scans cannot run unattended or in separate workers. A lost passphrase cannot be recovered. |
| `external_kms` | The tenant's own key in a key-management service. | Whoever may use that key. | Needs a service the server can reach, for scans and for opening payloads later. |

A server operator chooses the custody when creating the tenant (`POST /api/v1/orgs`, or **Admin**,
**Organisations**) and changes it with `PUT /api/v1/orgs/{id}/vault-key`. A change affects new scans
only: a finished scan keeps the key it was sealed with. A scan whose key is not available never
falls back to the server's passphrase. When the server can tell beforehand, the scan is refused
(`409 vault_key_unavailable`); when it shows during the scan, the scan keeps its engine findings and
sends nothing, and a finding review answers `409 review_not_prepared`. Only a server operator is
shown what `vault_key_ref` names; a tenant's own administrator sees that one is set.

**A passphrase of the tenant.** The dashboard asks for it when a scan starts and when somebody opens
a payload, verifies the ledger, downloads the attestation or reviews a finding, and keeps it in the
memory of that browser tab until it is reloaded or the user signs out. Other clients send it,
base64-encoded, in a header:

```bash
curl -s -X POST localhost:8080/api/v1/projects/$PROJECT/scans \
  -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -H "X-CodeKavach-Vault-Passphrase: $(printf %s "$PASSPHRASE" | base64 -w0)" -d '{}'
```

Use HTTPS, as for the password. Without the passphrase the answer is `409 vault_passphrase_required`
and no scan is created; with another one, a payload is not opened (`409 vault_passphrase_wrong`),
while findings, reports and the ledger's metadata stay readable. A new passphrase is a new choice at
the next scan: older scans keep theirs until each is changed as below, and a payload preview passes
over scans that the given one does not open. The passphrase passes through the memory of the operator's server while a
scan runs, so this custody protects what is stored, not against an operator who changes the program.

An administrator of the tenant changes the passphrase of a finished scan with both passphrases:

```bash
curl -s -X POST localhost:8080/api/v1/vault/$SCAN/rotate -H "Authorization: Bearer $TOKEN" \
  -H "X-CodeKavach-Vault-Passphrase: $(printf %s "$OLD" | base64 -w0)" \
  -H "X-CodeKavach-New-Vault-Passphrase: $(printf %s "$NEW" | base64 -w0)"
```

The mappings and the payloads of the scan then open with the new passphrase only. The same request
without the second header, and for the other custodies without either, gives the vault new keys under
the same passphrase or key-management key; do that after rotating the key in the service. Backups
made before keep the old seal.

**A key-management service.** The service speaks the HashiCorp Vault transit API. The operator
configures it once for the server:

```bash
CODEKAVACH_PRIVACY__VAULT__KMS__ENDPOINT=https://kms.example.com
CODEKAVACH_PRIVACY__VAULT__KMS__HOST_ALLOWLIST='["kms.example.com"]'
CODEKAVACH_SERVER_VAULT_KEY_REFS=file:/run/secrets/acme-kms-token
```

The tenant then gets `vault_key_custody: external_kms`, `vault_key_id` (the name of its key) and
`vault_key_ref` (the credential, one the operator listed). When the client withdraws the credential
or the key, nothing sealed with it opens, and a new scan sends nothing to a model.

## Audit log

Every privacy-relevant action is written to an append-only audit log. Each event's hash covers
the previous event's hash, the time, the actor, the action, the resource, the outcome, the detail
and, when it belongs to one, the tenant. Editing, deleting or moving an event to another tenant
breaks the chain, and `GET /api/v1/audit` reports whether the chain is intact.

## Retention

Audit events and report records older than the retention period (365 days by default) are
deleted at every server start and on `POST /api/v1/retention/sweep`. The sweep removes only the
oldest part of the audit chain and records where the remaining part starts, so what is kept still
verifies. Scans and their workspaces are kept until someone deletes them
(`DELETE /api/v1/scans/{id}`).

## How to state privacy to a client

State three things and no more: what the server removes from code before it leaves (see the
privacy levels), what is still disclosed (the sanitised payloads in the ledger, and everything
above to the operator), and what was measured (the leakage evaluation of the scan:
`codekavach eval leakage --scan ID` in the project directory). Do not
describe hosted mode as hiding code from the operator: it does not.

## API and workers in separate processes

By default scans run in the API process. Set `CODEKAVACH_SERVER_JOB_MODE=queue` for the API, and
the API only enqueues each scan in the database's `jobs` table. Run one or more workers with
`codekavach serve --worker --data-dir <the same directory>`: each worker leases a job, runs the
scan, renews its lease while the scan runs, and stops the scan when someone cancels it. When a
worker dies its lease runs out, and the next worker returns the job to the queue and runs the
scan again from the start (up to three attempts). API and workers must share the data directory
and the database.

Set `CODEKAVACH_SERVER_SCAN_ISOLATION=process` for the workers to run each scan in a child
process that first lowers its own limits: memory (4096 MB), processor time (one hour) and open
files (4096), and that the worker stops after two hours of wall-clock time or when the scan is
cancelled. A scan stopped at a limit ends `failed` with a plain reason. Windows has no such
limits, so only the wall clock applies there.

## PostgreSQL

Set `CODEKAVACH_SERVER_DATABASE_URL=postgresql+pg8000://user:password@host/db`. The driver, pg8000,
comes with the server extra. Add `?sslmode=verify-full` when the database is on another machine, and
`&sslrootcert=/path/ca.pem` when its certificate is signed by an authority of your own; `require`
encrypts without checking who answers, and without `sslmode` a server that offers no TLS is accepted.
A `postgresql+psycopg://` URL works too, if you install psycopg yourself. CI runs the authorisation
matrix and the row-level security tests on PostgreSQL 16 with every push. Without the variable the
server uses the SQLite file `server.db` in its data directory. Columns added since an older
release are added to an existing database file at start; every such column is optional.
