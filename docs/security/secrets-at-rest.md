# Secrets at rest

Where each secret of CodeKavach is kept, what encryption covers and what it does not. It is written for whoever runs the server or signs off its use. `tests/security/test_secrets_at_rest.py` gives a server marked secrets, runs scans that send the provider keys, one of them to an endpoint that repeats the key in its refusal, renders every report, and then searches all files, both databases, the log and the API's answers for the marks.

## Where each secret lives

| Secret | Where it is kept | In what form |
|---|---|---|
| Provider key of the operator | An environment variable, a file or the keyring of the operating system, named by a reference such as `env:ANTHROPIC_API_KEY` | As your system keeps it. Configuration holds the reference; a key written into a configuration layer is refused (`CK-CFG-010`) without being repeated. |
| Provider key saved by an organisation on the dashboard | `server.db`, or your PostgreSQL | Sealed with AES-256-GCM under a data key of that organisation, which is sealed under the server key |
| Server key | `CODEKAVACH_SERVER_KEY`, the file `CODEKAVACH_SERVER_KEY_FILE` names, or else `server.key` in the data directory | In the clear: it is the key |
| Vault passphrase of the server | `CODEKAVACH_SERVER_VAULT_PASSPHRASE`, its `_FILE` form, or else `vault.passphrase` in the data directory | In the clear |
| Vault passphrase of an organisation that keeps its own | Nowhere on the server; it comes with a request ([ADR-0018](../adr/0018-vault-key-custody-per-organisation.md)) | |
| Vault data key | The header of each `vault.db` | Sealed under the key made from the passphrase, the keyring's key or your key-management service |
| Key that signs reports | `report-signing.key` in the data directory, or the reference in `reporting.integrity.signing_key_ref` | In the clear; mode 0600 |
| Keys that sign download links (`download.key`) and seal a sign-in under way (`google-sso-state.key`, `oidc-sso-state.key`) | The data directory | In the clear; mode 0600. They protect things that last minutes; deleting one makes the server write another |
| First administrator's password, when the server made it | `initial-admin-password` in the data directory until the password is changed | In the clear; the file is deleted with the change |
| Passwords of people | The server's database | scrypt with a salt of its own; the parameters are in [known limits](../about/known-limits.md) |
| Sessions, personal tokens | The server's database | SHA-256 of a random value of 256 bits; the value itself is shown once or stays in the browser's cookie |
| GitHub token, client secret of a sign-in provider, database password | The environment of the server | As your system keeps it; none is written to the database |

A server that is given no keys keeps its own beside the data, so a copy of the data directory opens everything in it. The server says so at every start. [Keep the keys away from the data](../guide/deploy.md#keep-the-keys-away-from-the-data) shows the settings, and `CODEKAVACH_SERVER_REQUIRE_EXTERNAL_KEYS=1` makes the server refuse to start otherwise.

## What encryption covers

| Encrypted | Not encrypted, and readable by whoever can read the disk |
|---|---|
| The pseudonym vault: original names and values, and the project salt | The scan id, pseudonym, kind and length of each vault record |
| The payloads and answers in the egress ledger, when `privacy.egress.encrypt_at_rest` is on, as it is by default | The ledger's chain: provider, model, times, sizes, hashes |
| Provider keys saved on the dashboard, and the keyed hashes of registered content | Findings, with excerpts of code, in both databases |
| | Uploaded archives and the copy of the code that a scan works on |
| | Rendered reports, the audit trail and the scan log |

The operator of a server can therefore read the code that is reviewed on it. Encryption here protects a stolen vault or ledger, not client code from the machine that analyses it. Put the data directory and the database on an encrypted volume, and read about retention in the [administrator guide](../guide/admin-guide.md#2-users-and-roles).

## Files, backups and memory

**Modes.** The server creates its data directory with mode 0700, and its database and everything in the state directory of a scan with 0600. Windows has no such modes; `codekavach doctor` (`storage:access`) warns there when another account may open the state directory. PostgreSQL is yours to protect.

**Backups.** Back up the data and the keys as two archives and keep them in two places ([commands](../guide/deploy.md#backup-and-upgrade)). An archive of the data without the keys still holds code, findings and reports. A vault that is restored from an older copy can be written to: each write draws a new nonce prefix, so a nonce of the discarded copy does not return except by a chance of 2^-48 for each pair of writes.

**Replacing a key.** `codekavach vault rotate` encrypts the vault of a project on the command line again, under a new key. A provider key is replaced on the dashboard. The server key cannot be replaced: a server that starts with another one opens neither the saved provider keys nor the registered content of before, and saves none for the organisations that had some. If the server key was copied together with the database, replace the provider keys at the provider, and set the operator's keys through the environment.

**Swap and core dumps.** Keys and original code are in the memory of the process while it works. The system can write memory to swap and to a core dump, and CodeKavach does not prevent either. On a server that reviews sensitive code, turn swap off or encrypt it, and forbid core dumps (`ulimits: {core: 0}` in Compose, `LimitCORE=0` in systemd).

**Memory in Python.** Python does not promise to erase a value: strings are copied, and freed memory is not overwritten. The code drops its references early and keeps keys out of log lines and error messages, but a dump of the running process can hold any secret it has used. Whoever can read the memory of the process, or run code as its user, has its secrets.
