# CodeKavach GitHub Action

Runs the CodeKavach CLI in your own CI, with your own keys, and publishes the results. It is a
composite action: it installs the CLI from this repository and calls `codekavach scan`,
`codekavach findings` and optionally `codekavach sync github`.

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
- uses: jatinsingh1603/Source-Code-Review-Tool-TIET/action@50d14c5b8ff08817eb53f5eae28c18fa6811ae97 # main, 2026-12-24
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
| `privacy-level` | `L3` | L0 to L4; what may leave your machine to an LLM |
| `provider` | `none` | `none` runs deterministic analysis only; otherwise a provider id |
| `model` | | Model override |
| `fail-on` | `high` | Fail the job at or above this severity (`none` never fails) |
| `upload-sarif` | `false` | Upload to code scanning (needs `security-events: write`) |
| `sarif-category` | `codekavach` | Category of the upload; give each scanned directory its own |
| `sync-issues` | `false` | Write one issue per finding (needs `issues: write` and `GITHUB_TOKEN` in `env`) |

Outputs: `scan-id`, `findings-count`, `highest-severity`, `sarif-path`, `report-path` (the HTML
report), `complete` (`true` when every stage and engine of the scan worked) and `outcome`. Code scanning closes
the alerts an upload does not repeat, so `upload-sarif` uploads only a complete scan.

## When the job fails

The last step of the action lets the job pass only when `outcome` is `passed`:

| `outcome` | Meaning | Job |
|---|---|---|
| `passed` | The scan is complete and no open finding reaches `fail-on` | passes |
| `failed` | An open finding is at or above `fail-on` | fails |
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
