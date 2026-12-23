# ADR-0018: An organisation can hold the key of its own vaults

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | server maintainers |
| Issue | #273 (E33-03) |
| Affects | `codekavach.server.vault_access`, `codekavach.server.jobs`, `codekavach.privacy.egress.ledger`, `codekavach.config.keys`, hosted mode; invariant I3 unchanged |

## Context and problem statement

An organisation on a CodeKavach server records a vault key custody: `operator`, `tenant_passphrase` or `external_kms`. The value was stored and shown, and every scan was still sealed with the server's own passphrase. A client who chose `tenant_passphrase` was told that nobody could decrypt the pseudonym mappings at rest, while the operator could. What must the server do so that each option is true, and what must it refuse?

## Decision drivers

- Fail closed: a scan whose key is missing must stop, not fall back to another key.
- A passphrase the client keeps must not reach the disk, the database, a log, a URL or another process's environment.
- A finished scan must stay readable by the party that sealed it, whatever is chosen later.
- The egress path and the vault keep one key story: the ledger's payloads are sealed like the mappings.

## Considered options

1. Remove the two options and the claims. Honest, but regulated clients asked for exactly this, and the vault can already use a passphrase or a key-management service.
2. Keep the passphrase sealed under the server key while a scan is queued. Rejected: whoever holds the server key could read it, which is what the option exists to prevent.
3. Keep a verifier of the passphrase on the organisation, so that a mistyped one is refused before the scan. Rejected: it is one more value to attack offline, and each scan's vault already tells a right passphrase from a wrong one.
4. Take the passphrase with each request, hold it in memory for that request or scan, and refuse what cannot work that way. Chosen.

## Decision outcome

**`operator`** is as before: the server's passphrase, or, when the organisation has a `vault_key_ref`, a passphrase the operator keeps for that organisation alone.

**`tenant_passphrase`.** The request that starts a scan carries the passphrase in the header `X-CodeKavach-Vault-Passphrase` (base64 of its UTF-8 bytes, at least 12 characters). The process that runs the scan holds it under a random `memory:` reference and forgets it when the scan ends. Every request that opens a payload, verifies the stored payloads, builds the attestation or reviews a finding needs it again. Without it the answer is `409 vault_passphrase_required`; with another one, `409 vault_passphrase_wrong`. A scan started without it is not even recorded. A wrong passphrase refuses only what needs the right one: metadata, findings and reports are read as if none had been sent.

**Separate workers cannot have it.** In queue mode the only way from the API to a worker is the database. The server refuses to give an organisation this custody there, and refuses a scan when the mode was changed later.

**`external_kms`.** The operator configures the key-management service once (`privacy.vault.kms.endpoint` and `host_allowlist`). Each organisation names its own key (`vault_key_id`) and credential (`vault_key_ref`, a reference the operator allowed). The ledger learnt to use the service as well; until now only the vault could, and a scan that recorded a payload failed.

**The scan remembers how it was sealed.** `settings.json` in the scan's workspace holds the key source and the references, and for a passphrase the reference `memory:withheld`, which never resolves. Changing the custody of an organisation (a server operator, `PUT /orgs/{id}/vault-key`) affects new scans only.

**A key that is missing.** A scan is refused when the server can tell beforehand that the key is not at hand: a passphrase that was not sent, a key-management service that is not set up, or a `vault_key_ref` of the operator that resolves to nothing. A service that refuses the key is noticed only when the vault opens; that scan keeps its engine findings, prepares nothing and sends nothing.

### Consequences (positive, negative, neutral)

- Positive: each option does what it says, and the tests open the vault with the wrong party's key to show it.
- Negative: with `tenant_passphrase` a scan cannot run unattended, and a lost passphrase cannot be recovered. The passphrase passes through the memory of the operator's server, so an operator who changes the running program could still read it; the option protects data at rest.
- Neutral: findings, reports and the source of a project are not sealed by the vault key and stay readable to the operator. Hosted mode never claimed otherwise.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/integration/server/test_server_vault_custody.py` runs a scan under each custody, tries the server's passphrase and a wrong one, and searches the data directory and the log for the passphrase. `tests/unit/privacy/test_ledger_kms.py` seals and opens a ledger through the key-management service. The authorisation matrix lists the new route as an operator's.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

I3 is unchanged: no mapping leaves the vault, and the server only asks whether a key opens it. I4 holds for the new cases: a missing key, a refused credential or a changed operating mode stops the step that needs the key. I1 is unchanged: the only connection is the one `docs/adr/ADR-0003-exception-kms.md` already grants, now also for the ledger's data key.

## Links

- [Hosted mode](../deployment/hosted-mode.md)
- [ADR-0003 exception: key management](ADR-0003-exception-kms.md)
- [ADR-0014](0014-server-roles-are-held-per-organisation.md)
