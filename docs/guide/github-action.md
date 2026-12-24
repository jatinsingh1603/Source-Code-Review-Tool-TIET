# GitHub Action guide

Goal: every pull request in your repository gets a CodeKavach review in your own CI, with your own
key or with no model at all. The action lives in [`action/`](../../action/README.md) of the
CodeKavach repository; its README lists every input, output and permission.

The action installs the CodeKavach command line on the runner and scans the checkout there. Your
code is not sent to us. When you name a hosted model provider, only the sanitised payload of the
chosen [privacy level](../reference/privacy-levels.md) goes to that provider, and the egress ledger
records it.

## Step 1: review without a model

Copy this into `.github/workflows/codekavach.yml` of your repository. It runs the deterministic
engines only, so it needs no key.

```yaml
name: CodeKavach

on:
  pull_request:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read

jobs:
  review:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # upload to code scanning
      actions: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0       # a pull request is compared with its base
          persist-credentials: false
      - uses: jatinsingh1603/Source-Code-Review-Tool-TIET/action@9cca0d82919b29152940e9e9a5b10a7287fdc43a # main, 2026-12-25
        with:
          target: .
          provider: none
          fail-on: high        # the job fails at or above this severity
          # A pull request from a fork gets a read-only token, which cannot upload.
          upload-sarif: ${{ !github.event.pull_request.head.repo.fork }}
```

What you get:

| Where | What |
|-------|------|
| Run page | The job fails when a finding that counts is at or above `fail-on`, or when the change holds a source file that could not be read |
| Job summary | In a pull request the findings it introduced, those it exposed in code it did not touch and those that existed before, each group apart; otherwise all findings. Then the suppressed and known ones with the reason, who approved them and until when. *Limits of this scan* names what was not looked at, such as a changed file that could not be read or a base that was not analysed |
| Security tab, Code scanning | One alert per finding on its file and line, tool *CodeKavach* |

Code scanning is free for public repositories; a private repository needs GitHub's code security
product. Without it, leave `upload-sarif` out and keep the SARIF file as an artifact, as in
[`action/examples/codekavach-pr.yml`](../../action/examples/codekavach-pr.yml).

The action is pinned to a commit, not to `@main`: the job runs whatever the reference points to with
your token and key in its environment. Move the pin only after reviewing the new commit.

### What a pull request is judged by

The action analyses the whole project and its base, and only findings the pull request introduced or
exposed count for `fail-on`. A project with old findings can therefore start with `fail-on: high`
today: the old ones stay listed and do not stop anyone's work. A push to a branch and a scheduled run have
no base, so there every open finding counts; use `fail-on: none` for them if the project still has
old findings.

- The comparison needs the history, hence `fetch-depth: 0`. Without it the action warns and every
  finding counts.
- `base: none` switches the comparison off; `base: origin/release` compares with another ref.
- A pull request cannot suppress its own findings. An entry in `.codekavach/suppressions.yaml`, an
  inline marker or a baseline entry works once it is on the base branch. Until then the finding
  counts and the summary says that the change tries to suppress it. To accept a finding, merge the
  entry in a pull request of its own that somebody reviews.
- A rule can be watched before it blocks: `[[gate.rules]]` with `mode = "monitor"` lists its findings
  in the reports only, `"comment"` shows them at the pull request without failing the job. Rules
  count once they are on the base branch; see [gate rules](../configuration/gate.md).
- The same holds for `codekavach.toml`: what is excluded, which analysers run and what counts follows
  the file on the base branch. Privacy settings of the pull request apply at once.

## Step 2: review with a model and your own key

1. Add the key as a repository secret: **Settings**, **Secrets and variables**, **Actions**,
   **New repository secret**; or run `gh secret set CODEKAVACH_AGENTROUTER_API_KEY` and paste the
   key at the prompt. Keep keys out of files and out of workflow inputs, which are printed in the
   log.
2. Replace the scan step:

```yaml
      - uses: jatinsingh1603/Source-Code-Review-Tool-TIET/action@9cca0d82919b29152940e9e9a5b10a7287fdc43a # main, 2026-12-25
        with:
          target: .
          # A fork gets no secrets: its pull requests use the deterministic engines only.
          provider: ${{ github.event.pull_request.head.repo.fork && 'none' || 'agentrouter' }}
          privacy-level: L3
          fail-on: high
        env:
          CODEKAVACH_AGENTROUTER_API_KEY: ${{ secrets.CODEKAVACH_AGENTROUTER_API_KEY }}
          CODEKAVACH_ACCEPT_EGRESS: "1"   # your recorded consent to send sanitised payloads
```

The key variable of every other provider is in the [provider guide](providers.md). Set the `model`
input to use another model than the provider's preset. Endpoints and credentials come from
environment variables because a project's own `codekavach.toml` may not set them unless the project
is trusted (error `CK-CFG-040`): a pull request must not be able to redirect your payloads.

What leaves the runner at L3 is a minimal slice of code with your identifiers, literals and secrets
replaced. Its control flow and the public library calls in it remain readable. The
[whitepaper](whitepaper.md) says what was measured.

## Step 3: comments on the pull request

Add `comment: "true"` to the scan step, `GITHUB_TOKEN: ${{ github.token }}` to its `env` and
`pull-requests: write` to the permissions of the job. Each finding the pull request introduced or
exposed then becomes a comment on its line, beside one summary comment. The next push updates them
and resolves the threads of findings that are gone. `checks: "true"` with `checks: write` adds a
check run.

Pull requests from forks have a token that can only read, and must keep it. To comment on them too,
use the two workflows
[`codekavach-pr.yml`](../../action/examples/codekavach-pr.yml) and
[`codekavach-publish.yml`](../../action/examples/codekavach-publish.yml): the first scans without
any secret, the second writes and runs nothing from the pull request. A public repository gets
comments only with `CODEKAVACH_INTEGRATIONS__GITHUB__PUBLIC_REPO_ACK: "true"`, because everyone can
read them. [Comments on a pull request](../reference/integrations-github.md#comments-on-a-pull-request)
has the rules.

## Step 4: a weekly scan that opens issues

[`action/examples/codekavach-weekly.yml`](../../action/examples/codekavach-weekly.yml) scans the
default branch every Monday, uploads the findings and opens one issue per finding with
`sync-issues: "true"`. That input is your decision to write: it switches the GitHub integration on
for the job and applies the sync, which otherwise only previews. It needs the `issues: write`
permission and `GITHUB_TOKEN` in the environment of the step, as in the example.

## The vault key

Pseudonyms are kept in an encrypted vault on the runner. A hosted runner has no system keyring, so
the action creates a random passphrase for the job, masks it in the log and forgets it with the
runner. To read the vault or verify the ledger in a later step of the same job, set the key source
yourself at job level; every step then uses the same one:

```yaml
    env:
      CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE: passphrase
      CODEKAVACH_PRIVACY__VAULT__PASSPHRASE: env:CK_VAULT_PASSPHRASE
      CK_VAULT_PASSPHRASE: ${{ secrets.CK_VAULT_PASSPHRASE }}
```

## If something fails

| Symptom | Likely cause | What to do |
|---------|--------------|------------|
| The gate fails | A finding that counts is at or above `fail-on` | Read the job summary, fix the code, or have a suppression with a reason merged to the base first ([user guide](user-guide.md)) |
| "The base of the change is not in this checkout" | `actions/checkout` fetched one commit only | Set `fetch-depth: 0`; until then every finding counts |
| "The checkout holds nothing that its base does not have" | The workflow checked out the base branch, as `pull_request_target` does by default | Check out the pull request; until then every finding counts |
| "The CodeKavach scan is incomplete" | A stage of the scan failed, or an engine that `engines.enabled` names did not run, so its findings are missing; the job fails whatever `fail-on` says | The job summary names the stage; its reason is in the log of the scan step |
| "source file(s) of this change could not be read or parsed" | The change adds or alters a source file that is too large, too deep, too slow to parse, full of syntax errors, binary, in an unknown encoding or a link to a file of another kind, so a flaw in it would go unseen | Make the file readable. When it has to be like that, review it by hand and merge `[scan]` `fail_on_unread = false` to the base first; the pull request itself cannot set it. `fail-on: none` does not fail on it either, unless the base sets `true` |
| "The input ... must be" | An input has a value that does not exist, for example a misspelt `fail-on` | Correct the workflow; the job fails instead of running without a gate |
| "Refusing to run" on `pull_request_target` | That trigger gives untrusted code access to your secrets, so a provider or a provider key is refused | Use `pull_request`, as above |
| "This pull request comes from a fork" | Its token can write nothing | Add the publishing workflow of step 3 |
| "is public: nothing was written" | Findings in a public repository need your acknowledgement | Set the variable of step 3 if everyone may read the findings |
| No alerts in the Security tab | The token lacks `security-events: write`, code scanning is off, or the pull request comes from a fork | Check the permission block and the repository's code security settings |
| "consent" error with a hosted provider | `CODEKAVACH_ACCEPT_EGRESS` is not set | Set it in the workflow once you accept that sanitised payloads are sent to that provider |
