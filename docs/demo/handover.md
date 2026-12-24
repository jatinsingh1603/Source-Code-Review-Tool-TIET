# Hand-over checklist

What the Thapar team receives at the end of the demo, how to run it, what to change before anyone else can reach it, and how to rotate every credential.

## What you receive

- [ ] The repository: `https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET` (public). Admin rights on it are transferred or shared by the owner during the call; confirm who has them.
- [ ] The means to build every file yourself: the wheel, the sdist and the `.vsix` ([`install.md`](install.md), paths 3 and 4). No release has been tagged yet, so there are no files to download; [`docs/process/releasing.md`](../process/releasing.md) says how a maintainer makes one.
- [ ] A sample report: [`docs/samples/kavachbank`](../samples/README.md).
- [ ] `docker-compose.yml`, which builds the server image from the checkout, and the Helm chart in `deploy/`. The Images workflow publishes the image to GHCR when a release is tagged.
- [ ] Runbooks: this directory. Start with [`README.md`](README.md); install paths are in [`install.md`](install.md).
- [ ] The sample projects and their ground truth: `fixtures/kavachbank`, `fixtures/demo-ledgerly`, `fixtures/demo-shopfront`. Synthetic and deliberately vulnerable; never deploy them.
- [ ] Documentation: `README.md` (including "Known limits"), `docs/ARCHITECTURE.md`, `docs/PLAN.md`, the ADRs in `docs/adr/`, `AGENTS.md` for contributors.
- [ ] The open issues and the risk log (`docs/status/risk-log.md`): what is not finished.
- [ ] No API key. We do not hand over our model key; you use your own.

## Run it

```console
$ git clone https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET && cd Source-Code-Review-Tool-TIET
$ ./setup.sh                        # Windows: .\setup.ps1; prints the address and the first password
$ ./setup.sh --check
```

For the command line alone: `uv sync --all-extras` and `uv run codekavach scan <path>`. Verify the install with `uv run codekavach demo --out demo-out`; it must print `zero_leak_passed  True`.

## Credentials to change before first real use

| Credential | Where | Default | What to do |
|------------|-------|---------|------------|
| Dashboard admin password | `CODEKAVACH_ADMIN_PASSWORD` in `.env` | none: the server generates one and shows it once | Sign in and choose your own; the server asks for it before anything else works. |
| Vault passphrase | `CODEKAVACH_VAULT_PASSPHRASE` in `.env` | empty: the server generates one and keeps it in its data volume | Set your own long random value before the first start if you want to hold it. It derives the key of the pseudonym vault. See rotation. |
| Model API key | `CODEKAVACH_AGENTROUTER_API_KEY` (or the key of whichever provider you configure) in `.env` | empty | Use your own key. Never commit `.env`. |
| GitHub Action key | Repository secret `CODEKAVACH_AGENTROUTER_API_KEY` | not set | Add it under Settings, Secrets and variables, Actions, if you want a real model in CI. Without it the Action uses the mock provider. |
| Bind address | `CODEKAVACH_BIND` | `127.0.0.1` | Leave it for single-user use. Put a reverse proxy with TLS in front before using `0.0.0.0`. |

## Rotating keys

- **Model key.** Create a new key at the provider, put it in `.env`, run `docker compose up -d` to recreate the container, run a one-file scan with the real provider, then revoke the old key at the provider. If a key was ever pasted into a chat, a log or a commit, treat it as leaked: revoke first, then replace.
- **GitHub secret.** Settings, Secrets and variables, Actions: update `CODEKAVACH_AGENTROUTER_API_KEY`. Secrets are write-only, so re-enter the value; re-run the workflow to confirm.
- **Admin password.** Change it in the dashboard. A lost one: `docker compose exec codekavach codekavach admin reset-password` prints a temporary password, and the next sign-in asks for a new one. `CODEKAVACH_ADMIN_PASSWORD` in `.env` counts at the first start only.
- **Vault passphrase.** Changing it makes existing vaults unreadable, which means old scans can no longer restore real names into findings. Plan it: finish and export the reports you need (they contain the restored names), then change the passphrase, and treat earlier scans as archived. There is no recovery without the old passphrase.
- **GitHub token used by the integrations.** Use a fine-grained token with only the permissions the integration needs, and replace it by creating the new one, updating where it is used, then deleting the old one.

## Before you go live

- [ ] You signed in as `admin` and chose your own password.
- [ ] `.env` is not in git: `git status` shows it untracked or ignored.
- [ ] `git log -p | grep -i "api_key"` shows no real key (a synthetic fixture value is fine).
- [ ] Privacy policy configured: the floor level, `never-send` paths and which providers are approved (`docs/configuration/organisation-policy.md`).
- [ ] The first real scan was done at a conservative level (L3) and the inspection page was read by a person.
- [ ] You know what is not protected: read "Known limits" in the README and tell your users.

## Support after the call

Open issues in the repository; state the CLI version, the command, the error code and, if you can, the output of `codekavach doctor`. Do not paste code from a confidential project, keys or ledger payloads into an issue.
