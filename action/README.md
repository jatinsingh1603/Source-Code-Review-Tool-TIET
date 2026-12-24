# CodeKavach GitHub Action

Runs the CodeKavach CLI in your own CI, with your own keys, and publishes the results. It is a
composite action: it installs the CLI from this repository and calls `codekavach scan`,
`codekavach findings` and optionally `codekavach sync github`.

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  with:
    fetch-depth: 0        # a pull request is compared with its base, which needs the history
- uses: jatinsingh1603/Source-Code-Review-Tool-TIET/action@858216db1e82dfec32a259b7fb0f81f2788fea23 # main, 2026-12-24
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
| `model` | | Model override |
| `fail-on` | `high` | Fail the job at or above this severity (`none` never fails) |
| `base` | `auto` | What the change is compared with, see below: `auto`, `none` or a git ref |
| `upload-sarif` | `false` | Upload to code scanning (needs `security-events: write`) |
| `sarif-category` | `codekavach` | Category of the upload; give each scanned directory its own |
| `sync-issues` | `false` | Write one issue per finding (needs `issues: write` and `GITHUB_TOKEN` in `env`) |

Outputs: `scan-id`, `findings-count` (all of them), `counted-findings` (those `fail-on` looks at),
`highest-severity` (of those that count), `sarif-path`, `report-path` (the HTML
report), `complete` (`true` when every stage and engine of the scan worked) and `outcome`. Code scanning closes
the alerts an upload does not repeat, so `upload-sarif` uploads only a complete scan.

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

## When the job fails

The last step of the action lets the job pass only when `outcome` is `passed`:

| `outcome` | Meaning | Job |
|---|---|---|
| `passed` | The scan is complete and no finding that counts reaches `fail-on` | passes |
| `failed` | A finding that counts is at or above `fail-on` | fails |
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
untrusted. Use `examples/codekavach-pr.yml`:
analysis on `pull_request` with a read-only token and no provider.

## Permissions

| Feature | Permission | If missing |
|---|---|---|
| Scan, job summary | `contents: read` | n/a |
| SARIF upload | `security-events: write` | the upload step fails; the scan result stands |
| Issue sync | `issues: write` | the job fails after the results are published |

## Air-gapped runners

Use `provider: none` or a local provider (Ollama). Nothing is sent outside the runner. The SARIF
upload and issue sync are the only calls to GitHub and can be left off.

## Limits

- The action installs CodeKavach with `pip` on every run; there is no container variant.
- It is used from this repository by commit hash and is not listed in the GitHub Marketplace.
- It runs in your workflow. There is no GitHub App.
