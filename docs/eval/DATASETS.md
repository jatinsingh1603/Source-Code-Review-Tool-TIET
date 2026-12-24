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
| `llm-redactor-wl4` | MIT | fetch | no | yes | no | no | Generated samples with made-up names; no detector of this tool was written against them. Python, SQL, Go, GraphQL, Dockerfile, log and readme snippets. |
| `secretbench` | NOASSERTION | access_controlled | no | no | no | no | Holds real leaked secrets; never copied into this repository. |
| `vuln-bank` | NOASSERTION | fetch | no | yes | no | yes | Used only for its written business domain (leakage ground truth). |
| `altoroj` | NOASSERTION | fetch | no | yes | no | yes | Used only for its written business domain (leakage ground truth). |

## Using a corpus

```bash
python -m codekavach.eval.datasets list
python -m codekavach.eval.datasets ensure kavachbank
python -m codekavach.eval.datasets truth kavachbank
```

For a `fetch` corpus `ensure` uses the archives in `<cache>/<id>/downloads/`. A missing archive is
downloaded by `codekavach.eval.datasets.fetch` only when `eval.allow_download` is true,
`eval.offline_only` is false and the archive host is listed in `eval.download_hosts` (the
[ADR-0003 exception for dataset fetch](../adr/ADR-0003-exception-dataset-fetch.md)); with the
defaults nothing is downloaded and no socket is opened. Each archive is checked against the
SHA-256 pinned in the registry before it is unpacked, and it is unpacked with the same limits as a
scan's archive input (no absolute or `..` names, no links, bounded size, count, depth and
compression ratio). A corpus that is one plain file is checked in the same way and copied. A mismatch leaves the cache as it was. A second `ensure` of a materialised
corpus is a cache hit: nothing is downloaded or unpacked. An `access_controlled` corpus such as
`secretbench` is refused with its data agreement named.

Corpora are fetched, never vendored: no benchmark file is added to version control, and the cache
lives in the user cache directory unless `eval.cache_dir` names another place.

## Adapters

`load_ground_truth(dataset_id)` (`codekavach.eval.datasets.truth`) parses a corpus with the adapter
its registry entry names (`codekavach.eval.datasets.adapters`) and caches the result as
`ground-truth.jsonl` beside it. Every adapter returns the same `GroundTruthSet` and yields
`EvalTarget` units, so the runner never special-cases a dataset.

| Adapter | Shape | What it reads |
|---|---|---|
| `kavachbank` | point labels | `ground-truth/manifest.yaml`, `planted_vulnerabilities` only |
| `owasp-benchmark` | per-file labels | `expectedresults-*.csv` and the `BenchmarkTest*` files (Java and Python) |
| `juliet` | good and bad files | the CWE in the file name; the sink after the `POTENTIAL FLAW` comment |
| `ossf-cve-benchmark` | pre-patch and post-patch pairs | `CVEs/*.json`; revisions under `checkouts/<CVE>/pre` and `post` |
| `cvefixes` | function-level pairs | the published `CVEfixes.db` SQLite database |
| `primevul` | function-level pairs | the paired `*.jsonl` files |
| `cwe-bench-java` | project-level CVE | `data/fix_info.csv`; projects under `project-sources/<slug>` |
| `reality-check` | real projects | each project's `truth.sarif` |
| `castle` | per-program labels | the JSON label comment that opens each program |
| `eyeballvul` | revision-level, after a cutoff | `data/revisions/*.json` and `data/vulns/*.json` |
| `llm-redactor` | marked names, no vulnerability | `annotations.jsonl`; used by `codekavach eval redaction` |

The layouts of `ossf-cve-benchmark`, `cvefixes`, `primevul`, `cwe-bench-java`, `castle` and
`eyeballvul` follow the published repositories as documented in each module; check them against a
fetched copy before a published run, because no archive is pinned yet.

## Matching

`codekavach.eval.matching.Matcher` assigns findings to vulnerable items one to one under a
`MatchPolicy` (three lines of tolerance, region overlap, CWE family within two edges of the CWE
Research View in `data/cwe/research-view.yaml`, no pillar or class answer for a base item). The
policy is stored in every `MatchReport`.

## What is not built yet

Of the `fetch` entries only `llm-redactor-wl4` has a pinned checksum; every other one is refused until
one is recorded.
