# ADR-0045: A change of the vault key is journalled

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | CodeKavach maintainers |
| Issue | #213 (E10-03) |
| Affects | `codekavach.privacy.vault.change`, `.lifecycle`, `.store`, `codekavach.privacy.vault_admin`, `codekavach.privacy.egress.ledger`, `codekavach vault`, `POST /vault/{scan_id}/rotate`; invariant I3 unchanged |

## Context and problem statement

The mapping vault and the egress ledger of a state directory are sealed under one key source, and the master keys may be entries of the operating system's keyring. A rotation therefore changes up to four things in three places: two files and two keyring entries. Renaming one file is atomic; the four changes together are not. A rotation of the vault alone would have left a ledger whose payloads nobody can open, and a process that stops between two of the changes could leave one file under each key.

What makes a change of all of them happen as a whole, whenever the process stops?

## Decision drivers

- After any interruption one key opens both files, and nothing that was readable is lost.
- Finishing or undoing needs no key: the next command may be one that has none.
- A scan, a report or a server that has the vault open must not write under a key that is being replaced.
- The journal says nothing about the content of the vault (I3).

## Considered options

1. Rotate only the vault and leave the ledger under the old key. Two passphrases per project, and the old one cannot be retired.
2. Keep the vault and the ledger in one SQLite file, so that one transaction covers both. The ledger is an append-only chain of lines on purpose, and the keyring is outside the transaction anyway.
3. Write copies beside the originals, decide at one point, then replace. A small journal file says on which side of the decision the change is. Chosen.

## Decision outcome

**Copies, a decision, replacements.** The new master keys are stored under new accounts and both files are written as copies. The journal `vault.db.change`, first written with the state `preparing` before anything else, is replaced atomically by one with the state `committed`. That rename is the decision. Then the copies replace the originals, the old keyring entries are removed and the journal is deleted. Every step after the decision can be repeated.

**Whoever opens next settles it.** Opening the vault or the ledger looks for the journal first. `preparing` is undone: copies and new keyring entries are removed. `committed` is finished. A destruction has the state `destroying` and is always finished. None of it needs a key. When the state directory cannot be written, opening fails with an error instead of reading half a change.

**A lock.** Everybody who has the vault open holds a shared lock on `vault.db.lock`; a change needs it alone and is refused (`vault_in_use`) after a second. On a file system without locks, a writer checks before each write that the vault it opened is still the one on the disk.

**The ledger keeps its data key.** Its payloads are sealed with a data key that is sealed under the master key. The rotation re-seals that key and does not rewrite the payloads, because the chain of the ledger covers their hashes and a rewrite would have to touch every file of the audit record. The vault gets a new data key and new record ciphertexts.

**Destruction shreds first.** The sealed data key in the header is overwritten and synchronised before the key entry and the files are removed, so a destruction that stops early leaves nothing readable.

**The salt of a scan is derived.** `--resume` needs the salt of the first attempt. It is an HMAC of the project salt, which the vault holds sealed, and the scan id. Nothing is stored per scan, a rotation keeps it and a destruction ends it.

## Consequences

- Good: a kill at any step leaves one key that opens both files. `tests/unit/privacy/vault/test_change.py` stops a process at each step, and again while the repair runs.
- Good: a new passphrase replaces the old one for the project.
- Bad: somebody who has both an old copy of the ledger and its old key can still open the payloads in it, and those added later when they get the new files too. The guide says so.
- Bad: two more small files can appear beside the vault.
- Not covered: copies elsewhere. A backup opens with the key it was made under.
