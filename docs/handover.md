# Hand-over

For the team that receives CodeKavach: what is delivered, how to check it, what to set before the first real use, and where the limits are. Installation is in [Installing CodeKavach](guide/install.md), running it in the [Admin guide](guide/admin-guide.md).

## What is delivered

| Item | Where |
|------|-------|
| Source code, MIT licence | The repository: the Python core in `src/codekavach`, the dashboard in `ui/`, the VS Code extension in `extensions/vscode`, the GitHub Action in `action/` |
| Set-up scripts | `setup.sh` (Linux, macOS, WSL) and `setup.ps1` (Windows) |
| Deployment files | `docker-compose.yml`, `.env.example`, and in `deploy/` the image definitions, a Helm chart and the builder of the air-gapped bundle |
| Documentation | `README.md` and `docs/`; `make docs` builds the site for offline reading |
| Sample report | Every format from one scan of the sample project, in [`docs/samples`](samples/README.md) |
| Sample projects | `fixtures/kavachbank`, `fixtures/ledgerly`, `fixtures/shopfront` and `fixtures/polyglot`: synthetic, deliberately vulnerable, with the list of what was planted. Never deploy them |
| Notices | [`NOTICE.md`](../NOTICE.md): the work of others in the product, and its licences |
| Tests and measurements | `tests/`, the evaluation harness `codekavach eval`, and its [published results](research/results/README.md) |

Not delivered:

- **A model key.** Use your own, a model on your own network, or none: the engines work without a model.
- **A published release.** No version has been tagged yet, so there are no files to download and no image to pull: the set-up scripts build from the checkout. [Releasing](process/releasing.md) describes how a maintainer makes one, with or without GitHub Actions, and `make release-dry-run` builds and tries the same files without publishing them. The first stable release also needs two people who sign the [checklist](security/release-signoff.md): that is still open.

## Check what you received

1. **The source.** Compare the commit with the one named in the hand-over message, and check that nothing was changed:

    ```console
    $ git rev-parse HEAD
    $ git status --short          # prints nothing on an unmodified checkout
    ```

2. **The installation.** `./setup.sh --check` ends with `PASS`. It runs `codekavach doctor`, the [offline self-test](guide/selftest.md) and a request to the server.
3. **The air-gapped bundle,** if you use it: its checksum file and `verify_bundle.py`, as in [Installation](guide/install.md#air-gapped-bundle).

The version is printed by `codekavach --version`. Dependencies are pinned with hashes in `uv.lock`, `ui/package-lock.json` and `extensions/vscode/package-lock.json`, and base images by digest.

## Before the first real use

- [ ] `admin` has signed in and chosen a password ([First sign-in](guide/deploy.md#first-sign-in)).
- [ ] You decided who holds the vault passphrase. Set `CODEKAVACH_VAULT_PASSPHRASE` from your secret store before the first start, or back up the one the server generates. Without it, old scans cannot be mapped back to real names.
- [ ] `.env` is not in git, and only the account that runs the server can read it.
- [ ] The dashboard is reachable only from where you intend. It listens on `127.0.0.1` by default and has no TLS of its own: put a reverse proxy with TLS in front before you open it to a network.
- [ ] The [organisation policy](configuration/organisation-policy.md) is in place: the minimum privacy level, `never-send` paths and the providers you allow.
- [ ] Your business terms are listed. A term that is neither listed nor recognised goes out at L1, and a term that nobody listed is not looked for by the zero-leak check.
- [ ] A backup of the data was made and restored once ([Backup and upgrade](guide/deploy.md#backup-and-upgrade)).
- [ ] The first scan of real code ran with **No-send (dry run)** on, and a person read the payloads in **Privacy Inspect** before anything was sent.
- [ ] The people who will use it have read [Known limits](../README.md#known-limits).

## Rotating credentials

| Credential | How |
|------------|-----|
| Model key | Make a new key at the provider, save it under **Admin**, **Provider keys** (or in `.env`, then `docker compose up -d`), test it on **Providers**, and revoke the old one. A key that was ever pasted into a chat, a log or a commit is leaked: revoke it first |
| Password of an administrator | Change it in **Settings**. A lost one: `codekavach admin reset-password`, which prints a temporary password. `CODEKAVACH_ADMIN_PASSWORD` counts at the first start only |
| Vault passphrase | A new one does not open the vaults that exist. Export the reports you need first, and keep the old passphrase for as long as you keep the old scans |
| GitHub token | Make a new fine-grained token, replace it where it is used, then delete the old one |

## Limits to tell your users

- **Disclosure is reduced and measured, not eliminated.** At L2 and L3 the control flow of a slice, the shapes of literals and public library names are visible to the provider ([Whitepaper](guide/whitepaper.md#5-known-limits)).
- **The egress ledger is tamper-evident, not tamper-proof.** Somebody with its key, or an older copy of the whole state directory, passes the check. Keep the head hash printed in each report outside the server.
- **The `mock` provider has no judgement.** It exercises the pipeline without a model; its verdicts say nothing about the code.
- **Detection depends on the engines present.** Opengrep, Bandit and ESLint are optional, and the log of a scan names those that are missing.
- **The VS Code extension** works through the command line and is not on the Marketplace. Its installation in a desktop VS Code was not exercised by the project: try it once before you rely on it.
- What reviews of the product found and did not fix is in [Known limitations](KNOWN-LIMITATIONS.md), each with its severity and reason.

## Support

- **Questions and defects.** Open an issue with the version, the command or page, the error code and the output of `codekavach doctor`. Leave out code of a confidential project, keys, vault files and ledger payloads.
- **Vulnerabilities.** Report them privately, as [`SECURITY.md`](../SECURITY.md) describes. A bypass of a privacy invariant counts as one.
- **Changing the product.** [`CONTRIBUTING.md`](../CONTRIBUTING.md) goes from a clone to a first commit; [`AGENTS.md`](../AGENTS.md) holds the rules that a change must keep.
