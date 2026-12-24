# Checking an installation: the offline self-test

One command runs the whole product on the bundled sample project and checks the result, without a key and without a connection to a model. Use it after installing or upgrading.

```console
$ codekavach selftest --out selftest-out
```

From a checkout put `uv run` in front. With Docker: `docker compose exec -w /data codekavach codekavach selftest --out /data/selftest-out`. `./setup.sh --check` runs it for you together with `codekavach doctor`.

It scans a copy of the sample bank application KavachBank with the `mock` provider. The mock answers on the machine and opens no connection, so the ledger shows what **would** have been sent to a model, not what was; the summary, the inspection page and the report all say so. `CODEKAVACH_*` settings of your shell are ignored, any provider other than `mock` or `replay` is refused, and your own scans and ledgers are not touched.

A passing run exits 0, and its summary has the line `zero_leak_passed  True`. The command exits non-zero when a listed term occurs in a payload, when the ledger does not verify, or when the scan fails.

## What it writes

| File below `--out` | What it is |
|--------------------|------------|
| `inspect.html` | Original code and the exact payload side by side, with redactions and renames marked |
| `verification.txt` | The ledger chain check, the payload hash check and the zero-leak check, one line each |
| `report.html` | The report: executive summary, risk matrix, findings with evidence, privacy attestation |
| `report.pdf` | The same report as a PDF, when the PDF engine's system libraries are installed; otherwise the summary says why it was skipped |
| `report.*` | The other formats (SARIF, JSON, CSV, Markdown, and Word and Excel where the report extras are installed) |
| `report.manifest.json`, `SHA256SUMS` | The hash of every report file |

`--keep-state` keeps the scan's state directory, so that you can run `codekavach privacy inspect` and `codekavach privacy ledger verify` on it.

## What a passing run shows, and what it does not

1. **The installation works end to end**: engines, privacy layer, ledger and report writers.
2. **Findings name the real files**, although the payloads hold only pseudonyms: the mapping was restored on this machine.
3. **No listed term is in a payload.** The list is the sample's own: its planted secrets and business terms. In your projects, a business term is searched for only when you [list it](../reference/privacy-levels.md).

The zero-leak check is a verbatim search. A paraphrased, split or encoded term would not be found, and at L3 the control flow, the shapes of literals and public library names are still disclosed. The sample is small and its flaws are planted, so the run says nothing about detection quality on your code. See [Known limits](../../README.md#known-limits).

## If it fails

| Message | Cause | What to do |
|---------|-------|------------|
| `error[selftest_verification_failed]` | A listed term occurs in a payload, or the ledger does not verify | Read `verification.txt`: the line that says `FAILED` names the check. Do not send code to a hosted provider from this installation until it is understood, and report it as [`SECURITY.md`](../../SECURITY.md) describes. |
| `error[fixture_not_found]` | The sample project is not where the command looks | Leave `--fixture` out, or give it the path of the sample. |
| `error[scan_failed]` | A stage of the scan failed; the message names it | Run `codekavach doctor`, then the self-test again with `--debug`. |
| `pdf: the PDF engine is not available` | The Pango libraries are missing | Install them ([table](install.md#from-a-checkout-with-uv)). The HTML report is complete without them. |
