# Hosted mode: what the operator can and cannot read

This page is for anyone who runs the CodeKavach server for other teams or clients (a hosted
operator), and for those clients. It states what the operator can read, what it cannot read
without a tenant's key, and how tenants are kept apart.

## Tenants

A server holds one or more tenants (organisations). Every server has the tenant `default`,
created on first start; rows written before tenancy existed belong to it. A server operator creates
more with `POST /api/v1/orgs` and adds members with `PUT /api/v1/orgs/{id}/members/{user_id}`. A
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
| Projects that read a directory of the server, issue sync with the server's GitHub token | no | yes |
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
(`CODEKAVACH_SERVER_ROW_LEVEL_SECURITY=1`): each tenant table then gets a policy on
`current_setting('codekavach.tenant_id', true)`. It is a second layer only; the server never
relies on it alone.

## What the operator can read

Anyone with access to the server's data directory or database can read:

- every database row: users, projects, scans, findings with their triage history, settings and
  the audit log;
- the source of every project (uploaded archives, clones and copies in the scan workspaces);
- each scan's egress ledger, including the sanitised payloads that were sent to a model provider;
- the reports written for each scan.

So the operator can read the client's code. Hosted mode does not hide source from the operator;
it keeps tenants apart from each other and keeps secrets sealed.

## What the operator cannot read without a key

- **Provider API keys** saved through the server (`PUT /api/v1/providers/{id}/key`). Each is
  sealed with AES-256-GCM under its tenant's own data key, and bound to the tenant and provider,
  so a sealed value copied to another tenant's row does not open. The tenant data keys are stored
  only wrapped by the server key, which never enters the database: it comes from
  `CODEKAVACH_SERVER_KEY` (64 hex characters) or from `server.key` in the data directory (created
  on first start, mode 0600). No route ever returns a stored key; `GET /api/v1/providers/keys`
  says only whether one is stored. An operator who holds the server key can open them.

  A saved key is what that tenant's scans, finding reviews and provider tests send, and it wins
  over any key of the server (`provider_key_refs`, `OPENAI_API_KEY` and the like). It is opened for
  one request or scan, held in the memory of the process that runs it (the API, or the worker in
  queue mode), and sent only to the provider it was saved for, at the address the server knows.
  It is never written to the scan's files, a log or an environment variable. After the key is
  deleted, or when the server key changed and it no longer opens, the provider counts as having
  no key for this tenant; in the second case the server's own key is not used instead.
- **Pseudonym mappings** (the vault of each scan), when the tenant's key custody keeps the key
  away from the operator. See below.

## Key custody options

Each tenant records how its vault key is held (`vault_key_custody`) and where (`vault_key_ref`, a
reference such as `env:...`, `file:...` or `keyring:...`, never the key itself):

| Option | Who can decrypt at rest | Trade-off |
|--------|-------------------------|-----------|
| `operator` | The operator. | Simplest; scheduled scans run unattended. |
| `tenant_passphrase` | Nobody at rest: the passphrase is given for a session and kept in memory only for that scan. | Scans cannot run unattended. Recommended for regulated clients. |
| `external_kms` | The holder of the key in the client's key management service, through an audited call. | Needs a key service the server can reach. |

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

Set `CODEKAVACH_SERVER_DATABASE_URL=postgresql+psycopg://user@host/db` and install `psycopg`
yourself (`pip install 'psycopg[binary]>=3.1,<4'`). It is not in the server extra yet: its licence
(LGPL-3.0) needs the project's licence review first. Without the variable the
server uses the SQLite file `server.db` in its data directory. Columns added since an older
release are added to an existing database file at start; every such column is optional.
