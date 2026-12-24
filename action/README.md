# CodeKavach GitHub Action

Runs the CodeKavach CLI in your own CI, with your own keys, and publishes the results. It is a
composite action: it installs the CLI from this repository and calls `codekavach scan`,
`codekavach findings` and, for what you switch on, `codekavach sync`. Why it is no container action
is recorded in [ADR-0041](../docs/adr/0041-the-action-runs-on-the-runner.md).

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  with:
    fetch-depth: 0        # a pull request is compared with its base, which needs the history
    persist-credentials: false
- uses: jatinsingh1603/Source-Code-Review-Tool-TIET/action@9cca0d82919b29152940e9e9a5b10a7287fdc43a # main, 2026-12-25
  with:
    provider: none        # or agentrouter, openai, anthropic, ...
    privacy-level: L3
    fail-on: high
    upload-sarif: "true"
```

Pin the action to a commit hash, as above, not to `@main`: the job runs whatever that ref points
to with your token and provider key in its environment. Move the pin only after reviewing the new
commit.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `target` | `.` | Directory to scan; a sub-directory of the checkout is allowed |
| `privacy-level` | `L3` | L0 to L4; what may leave your machine to an LLM. L1 sends the code with its own names and every business term that is not listed or recognised, and the job says so before it runs |
| `provider` | `none` | `none` runs deterministic analysis only; otherwise a provider id |
| `model` |  | Model override |
| `fail-on` | `high` | Fail the job at or above this severity. `none` switches this threshold off, not the rules of [`[gate]`](../docs/configuration/gate.md) |
| `base` | `auto` | What the change is compared with, see below: `auto`, `none` or a git ref |
| `config` |  | Configuration file to use instead of the `codekavach.toml` of the target, relative to the checkout or absolute. A file inside the project may not set providers, endpoints or executables; one outside, which an earlier step wrote, is trusted |
| `profile` |  | Profile to apply, for example `ci` or `bank-strict` |
| `engines` |  | Engines to run instead of the configured ones, separated by commas |
| `offline` | `false` | Open no connection outside the runner. It is an error together with an input that sends something to GitHub or with a hosted provider. Installing the action still needs a package index |
| `output-dir` |  | Directory for the report, the SARIF file and the report for a pull request. Empty: the results go to a temporary directory and the report to `output.output_dir` of the configuration |
| `comment` | `false` | Comment on the pull request, see below (needs `pull-requests: write` and `GITHUB_TOKEN` in `env`) |
| `checks` | `false` | Create a check run with annotations (needs `checks: write` and `GITHUB_TOKEN` in `env`) |
| `publish-report` |  | Scan nothing and publish the `pull-request-report` of another run, see "Pull requests from forks" |
| `upload-sarif` | `false` | Upload to code scanning (needs `security-events: write`) |
| `sarif-category` | `codekavach` | Category of the upload; give each scanned directory its own |
| `sync-issues` | `false` | Write one issue per finding (needs `issues: write` and `GITHUB_TOKEN` in `env`) |
| `board` |  | Projects v2 board, by number or address, for the issues of `sync-issues`; the token needs access to it, which `GITHUB_TOKEN` does not have |
| `max-issues` |  | Create or update at most this many issues in one run |
| `python-version` | `3.12` | Python that runs CodeKavach, 3.12 or newer |

Outputs: `scan-id`, `findings-count` (all of them), `counted-findings` (those `fail-on` looks at),
`highest-severity` (of those that count), `unread-files` (source files of the change that could not
be read), `sarif-path`, `report-path` (the HTML report),
`pull-request-report` (the file `publish-report` takes, in a pull request), `complete` (`true` when
every stage and engine of the scan worked) and `outcome`. Code scanning closes the alerts an upload
does not repeat, so `upload-sarif` uploads only a complete scan.

## Pull requests: only the change counts

On a `pull_request` or `merge_group` event the whole `target` is analysed, and so is its base, on the
runner. Every finding gets a state, and the job summary lists the groups apart:

| State | Meaning | Counts for `fail-on` |
|---|---|---|
| introduced | New, in or through the lines of the change | yes |
| exposed | New, in code the change did not touch, for example because it removed a check elsewhere | yes |
| existing | The base has it too | no |
| not compared | An engine could not run on the base | yes |

With a model provider only introduced, exposed and not compared findings are reviewed, so a pull
request sends no payload for old findings.

The history must be there: give `actions/checkout` `fetch-depth: 0`. When the base is not in the
checkout the action warns and every finding counts. The base is the first parent of the merge
commit that GitHub checks out, or the commit where the branch left its base for any other checkout.
Name another one with `base`, or switch the comparison off with `base: none`.

A pull request cannot accept its own findings. Suppressions, inline markers and the baseline take
effect once they are on the base; an entry that the pull request adds or alters has none, and the
summary says "This change tries to suppress" with the number of findings. Under "Suppressed and known findings" it lists
every finding that an entry names, with the reason, who approved it and until when.

A pull request cannot hide a file either. A NUL character in a comment or padding over a size limit
keeps a source file out of the scan; the job then fails and says how many files that concerns. To
accept such a file, review it and merge `fail_on_unread = false` in the `[scan]` table of
`codekavach.toml` to the base branch first: the value in the pull request itself has no effect. With
`fail-on: none` the job does not fail on it, unless the base says `fail_on_unread = true`.

## Gate rules

`[gate]` in the configuration says per rule, flaw type, engine, path, severity, confidence or change
whether a finding is only monitored, commented on or blocks. What a pull request writes into the
`codekavach.toml` of the project cannot make its own gate milder: a milder rule needs to be on the
base, in the file of the input `config` outside the checkout, or in the policy of the organisation.
A monitored finding is in the reports and the job summary, and in no comment, annotation, issue or
code scanning alert. See [Gate rules and team decisions](../docs/configuration/gate.md).

## Comments on the pull request

With `comment: "true"` each finding that the change introduced or exposed becomes a comment on its
line, and one summary comment says how the gate decided, at which privacy level the scan ran and
how many payloads were sent. The next push updates these comments; the thread of a finding that is
gone gets an answer and is resolved. It never suggests or commits a change. What does not fit on a
line of the diff is listed in the summary, and annotated when `checks` is on too. The rules and the
settings (the number of comments, the detail) are in the
[GitHub integration](../docs/reference/integrations-github.md#comments-on-a-pull-request).

A public repository gets nothing until you allow it with
`CODEKAVACH_INTEGRATIONS__GITHUB__PUBLIC_REPO_ACK: "true"` in `env`, because everyone can read the
comments. The job then warns instead of failing.

## When the job fails

The last step of the action lets the job pass only when `outcome` is `passed`:

| `outcome` | Meaning | Job |
|---|---|---|
| `passed` | The scan is complete and nothing that counts fails the gate | passes |
| `failed` | A finding that counts is at or above `fail-on` or blocked by a [gate rule](../docs/configuration/gate.md), the change holds a source file that could not be read, or the scan does not meet what `[gate]` asks of the egress ledger | fails |
| `incomplete` | A stage of the scan failed, or an external engine did not finish or is not installed although `engines.enabled` names it, so something was not looked for; the job summary names it | fails, also with `fail-on: none` |
| empty | The scan or reading its result failed, or an input has a value that does not exist | fails |

## Secrets and consent

Provider keys and `GITHUB_TOKEN` are environment variables, never inputs (inputs show in logs). A
remote provider needs a recorded consent decision: the operator sets `CODEKAVACH_ACCEPT_EGRESS=1`
in the workflow, deliberately. The action does not set it. Requests to the LLM carry only the
sanitised payload of the chosen privacy level; the egress ledger records what was sent.

## Pull requests from forks

The action refuses to run on a `pull_request_target` trigger when a provider is set or a provider
key is in the environment, because that trigger exposes secrets while the scanned code is
untrusted. Use two workflows instead:

1. `examples/codekavach-pr.yml` analyses on `pull_request`, with a read-only token and no provider,
   and keeps the SARIF file and `pull-request-report` as an artifact.
2. `examples/codekavach-publish.yml` runs on `workflow_run` with a token that may write. It checks
   out nothing. It gives the file to `publish-report`, which reads it as untrusted data: limited in
   size, in a fixed form, only for the commit that GitHub names, and with every text escaped.

A pull request can alter its own workflow, and so what the report says. The summary comment says
that, and a check run made this way is `neutral`. The status of the first workflow is the gate.
With `comment` or `checks` in the first workflow, a pull request from your own repository is
commented on directly and one from a fork gets a notice in the log.

## Permissions

| Feature | Permission | If missing |
|---|---|---|
| Scan, job summary | `contents: read` | n/a |
| SARIF upload | `security-events: write` | the upload step fails; the scan result stands |
| Issue sync | `issues: write` | the job fails after the results are published |
| Comments on the pull request | `pull-requests: write` | the job fails after the results are published |
| Check run | `checks: write` | the job goes on; the log says that no check run was made |
| `publish-report` | the two above for what is switched on, and `actions: read` to download the artifact | the job fails |

## Air-gapped runners

Use `provider: none` or a local provider (Ollama) and `offline: "true"`: the scan then opens no
connection outside the runner, and an input that would is an error. The installation step fetches
packages from the package index that `pip` is configured for on the runner.

## Limits

- The action installs CodeKavach with `pip` on every run. The commit you pin fixes the code of
  CodeKavach; its dependencies are the newest versions its `pyproject.toml` allows.
- It is used from this repository by commit hash and is not listed in the GitHub Marketplace.
- It runs in your workflow, once for each event. To scan many repositories without a workflow in
  each, run a server with your own [GitHub App](../docs/deployment/github-app.md).
