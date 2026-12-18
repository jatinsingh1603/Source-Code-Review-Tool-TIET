# Evaluation datasets

Corpora are fetched rather than vendored. Only KavachBank, which this repository wrote, lives in the
checkout; every other corpus is materialised in a cache outside it (`eval.cache_dir`, or `eval` under
the user cache directory) with a `SOURCE.json` and a `LICENCE.txt` beside it, and is never committed.

The table is generated from `codekavach.eval.datasets.registry`. A licence reads `NOASSERTION` until
someone has read the corpus's own licence text and recorded it; nothing here is a guess.

| Dataset | SPDX licence | Mode | May be published | Synthetic | Post-cutoff | Domain-labelled | Contamination notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `kavachbank` | MIT | in_repo | yes | yes | no | yes | Written for this repository; public since the repository is. |
| `owasp-benchmark-python` | NOASSERTION | fetch | no | yes | no | no | Public on GitHub; likely in the training data of current models. |
| `ossf-cve-benchmark` | NOASSERTION | fetch | no | no | no | no | Real CVEs in public projects; fixes are public, so expect leakage. |
| `cvefixes` | NOASSERTION | fetch | no | no | no | no | Mined from public commits; collected_until comes from the extract. |
| `owasp-benchmark-java` | NOASSERTION | fetch | no | yes | no | no | Public since 2015; widely discussed, likely memorised. |
| `juliet-java` | NOASSERTION | fetch | no | yes | no | no | File and function names encode the answer; never show them to a model. |
| `juliet-c-cpp` | NOASSERTION | fetch | no | yes | no | no | File and function names encode the answer; never show them to a model. |
| `juliet-csharp` | NOASSERTION | fetch | no | yes | no | no | File and function names encode the answer; never show them to a model. |
| `cwe-bench-java` | NOASSERTION | fetch | no | no | no | no | Real projects and their public fixes. |
| `reality-check` | NOASSERTION | fetch | no | no | no | no | Homepage not yet recorded; the corpus ships its own truth.sarif. |
| `primevul` | NOASSERTION | fetch | no | no | no | no | Built to reduce label noise and duplication of older function sets. |
| `castle` | NOASSERTION | fetch | no | yes | no | no | Hand-written micro-benchmarks. |
| `eyeballvul` | NOASSERTION | fetch | no | no | yes | no | Revisions are chosen after a stated model cutoff to resist leakage. |
| `secretbench` | NOASSERTION | access_controlled | no | no | no | no | Holds real leaked secrets; never copied into this repository. |
| `vuln-bank` | NOASSERTION | fetch | no | yes | no | yes | Used only for its written business domain (leakage ground truth). |
| `altoroj` | NOASSERTION | fetch | no | yes | no | yes | Used only for its written business domain (leakage ground truth). |

## Using a corpus

```bash
python -m codekavach.eval.datasets list
python -m codekavach.eval.datasets ensure kavachbank
python -m codekavach.eval.datasets truth kavachbank
```

`ensure` never opens a socket. For a `fetch` corpus it uses only archives already placed in
`<cache>/<id>/downloads/`, checks each one against the SHA-256 pinned in the registry before
unpacking it, and unpacks it with the same limits as a scan's archive input (no absolute or `..`
names, no links, bounded size, count, depth and compression ratio). A mismatch leaves the cache as it
was. With nothing placed, it refuses and names the reason: `eval.allow_download` is off,
`eval.offline_only` is on, the registry has no pinned checksum yet, or this version does not
download. An `access_controlled` corpus such as `secretbench` is refused with its data agreement
named.

## What is not built yet

No corpus except KavachBank has a pinned archive checksum, so every `fetch` entry is refused until
one is recorded. The network fetcher, its ADR-0003 exception and the per-corpus adapters other than
the existing KavachBank, codekavach-json, OWASP Benchmark and Juliet layouts are still open in #278.
