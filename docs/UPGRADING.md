# Upgrading

How to move an installation to a newer version, what happens to its data, and how to go back.

An upgrade keeps everything: projects, scans, findings, vaults and ledgers. The program changes the
databases itself the first time it opens them; there is no separate migration command. That works from
any earlier version. An older version does not open what a newer one has changed, so the way back is
the copy you made before.

## Before you upgrade

1. Read the section of the new version in the [changelog](../CHANGELOG.md).
2. Let running scans finish, then stop the server.
3. **Copy the data.** For Docker that is the volume, with the command under
   [Backup and upgrade](guide/deploy.md#backup-and-upgrade). For the local mode of `setup.sh` it is
   the data directory. For the command line it is the `.codekavach` directory of each project.
4. Keep the passphrase of the vault with the copy, not in it. Without the passphrase the copy cannot
   map old scans back to real names. The same holds for a key in the OS keyring: it is not in the copy.

The copy holds client code. Store it with the classification of that code.

## Upgrade

| Installation | Command |
|---|---|
| `setup.sh` or `setup.ps1` | `git pull`, then the same script again |
| Docker Compose by hand | `git pull && docker compose up -d --build` |
| uv tool or pipx | Install the new wheel over the old one, as in [Installation](reference/installation.md#the-command-line) |
| Air-gapped bundle | Unpack the new bundle and run its `install.sh` or `install.ps1` |
| Helm | `helm upgrade` with the new image tag |

Then check it:

```console
$ codekavach --version
$ codekavach doctor
$ codekavach privacy ledger verify
```

Run the last command in a project that has scans. It must say `chain intact`.

## What happens to the data

| Data | On upgrade |
|---|---|
| Local database, `.codekavach/codekavach.db` | Moved to the newest [revision](reference/database.md) when it is first opened |
| Server database | New tables and columns are added at start-up. A new column is empty for older rows |
| Findings, scans and other stored documents | Converted while they are read; the stored text stays as it was ([model versioning](reference/model-versioning.md)) |
| Vault | Not touched. The same key opens it |
| Egress ledger | Not touched. Entries are never rewritten, because each one contains the hash of the one before. New entries follow the old ones in the same chain, and `verify` covers both. It says so when older entries lack a check that newer ones have |
| Key that signs reports, `report-signing.key` | Not touched. Keep it in your copy: without it the server makes another key, and recipients need the new public key |
| Stage cache | Results of an older version are not reused where the code that made them changed, so the first scan can take longer |
| Settings | A setting that was renamed still works and prints the warning `CK-CFG-006` with its new name |

Changing where the key of a vault comes from is not an upgrade step. A new passphrase does not open an
existing vault.

Findings can differ after an upgrade, because rules and engines changed. The report names the version
that made it.

## Roll back

1. Stop the server.
2. Put the older version back: check out its commit or tag and run the same command as for the upgrade,
   or install the older wheel or bundle.
3. Put the copy of the data back in place of the current data.
4. Run the three checks above.

Scans made after the upgrade are not in the copy. Export their reports first if you need them. Without
the copy the older version stops with the message that the database schema is newer than it supports, and
leaves the file as it is.
