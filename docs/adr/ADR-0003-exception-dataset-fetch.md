# ADR-0003 exception: evaluation dataset fetch

| | |
|---|---|
| Status | Accepted |
| Date | 2026-12-19 |
| Deciders | CodeKavach maintainers |
| Issue | #278 (E36-01) |
| Affects | `codekavach.eval.datasets.fetch`; `codekavach.eval.datasets.cache`; `pyproject.toml` per-file lint exemption |

This record is an amendment to [ADR-0003](0003-single-egress.md) under its exception procedure. It supersedes nothing.

## Context

Several evaluation benchmarks forbid redistribution, so the repository cannot vendor them: the corpora are fetched into a cache outside the working tree when an evaluation needs them. Fetching an archive is an outbound connection that is not an LLM request.

## Decision

`codekavach.eval.datasets.fetch` may use the standard-library `urllib.request` (the lint ban TID251 is lifted for this one file). It is the only module of the evaluation package that opens a connection.

- **Destination class.** Public benchmark archives only. The hosts are the intersection of the archive URL in the dataset registry and `eval.download_hosts`, which is empty by default. Any other host, any non-HTTPS URL and any redirect to a host outside the list is refused.
- **What crosses the connection.** A GET request for the fixed archive URL of the registry. No repository content, scan payload, vault mapping, ledger entry or project name is ever uploaded; the fetcher only pulls.
- **When.** Only when `codekavach.eval.datasets.cache.ensure` needs an archive that is not in `<cache_dir>/<id>/downloads/`. The exception is inert unless `eval.allow_download` is true and `eval.offline_only` is false; both defaults keep a fresh clone offline. An access-controlled corpus is never downloaded.
- **Integrity.** The response is streamed to a temporary file, capped at the size the registry declares, and its SHA-256 is compared with the pinned checksum before it is moved into place. Archives are unpacked with the ingest extractor's limits (no absolute or `..` names, no links, bounded count, size, depth and compression ratio).

## Consequences

Evaluation runs on a machine with downloads enabled leave a `SOURCE.json` (URL, checksum, time, tool version) and a `LICENCE.txt` beside each corpus, so a reviewer can see under which terms a copy exists. The egress ledger still records every LLM request; this path never carries one.
