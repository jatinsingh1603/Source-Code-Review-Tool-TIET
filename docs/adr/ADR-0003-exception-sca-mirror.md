# ADR-0003 exception: advisory mirror refresh for software composition analysis

| | |
|---|---|
| Status | Accepted |
| Date | 2026-11-13 |
| Deciders | CodeKavach maintainers |
| Issue | #237 (E19-01); #238 (E19-02) adds the online lookup |
| Affects | `codekavach.analysis.sca.mirror`; `codekavach.analysis.sca.online`; `codekavach sca update`; `pyproject.toml` per-file lint exemption |

This record is an amendment to [ADR-0003](0003-single-egress.md) under its exception procedure. It supersedes nothing.

## Context

Matching dependencies against known vulnerabilities needs advisory data. Sending the dependency list of a client to a lookup service would disclose the supplier and architecture of the system, so advisory data comes to the machine instead: a snapshot of the public OSV database, the CISA KEV catalogue and the FIRST EPSS scores, stored under the user data directory. Fetching a snapshot is an outbound connection that is not an LLM request.

## Decision

`codekavach.analysis.sca.mirror` may use the standard-library `urllib.request` (the lint ban TID251 is lifted for this one file). It is the only module outside the egress transport that does.

- **Destination class.** Public vulnerability data only: `osv-vulnerabilities.storage.googleapis.com`, `www.cisa.gov`, `epss.empiricalsecurity.com`. Any other host is refused, and so is any non-HTTPS URL; redirects are followed only to a listed host.
- **What crosses the connection.** A GET request for a fixed snapshot file per ecosystem. No package name, version, project name or path is part of any request, and a test asserts the allow-list.
- **When.** Only when the user runs `codekavach sca update`. A scan never fetches. `--offline`, `CODEKAVACH_OFFLINE`, `sca.offline` and the `airgapped` profile make the command fail before any connection.
- **No LLM path.** The module imports nothing from `codekavach.llm` or the privacy layer, and the `dependencies` and `sbom` artefact keys are raw-data keys that no LLM-category stage may require.

### Optional online advisory lookup (E19-02)

The restricted setting `sca.online_lookup` (default false) adds one more destination: the OSV query API at `api.osv.dev`. It is off by default. The request is built in `codekavach.analysis.sca.online`, but the connection is still opened only in `codekavach.analysis.sca.mirror` (`online_request`), which accepts GET and POST to that one host over HTTPS, follows redirects only within it, and caps time and response size. That host has its own allow-list: the update path cannot reach it, and the lookup cannot reach the snapshot hosts. The input comes only from `online.public_components`, which drops internal components and components with no resolved version, and each package URL is rebuilt from ecosystem, name and version so that qualifiers such as a private registry URL are not sent. Components are sent in batched `querybatch` requests rather than one request per package, then each returned advisory is fetched by its identifier, which is checked against a strict pattern. No internal component name is sent: a unit test (`tests/unit/analysis/sca/test_online.py`) scans every recorded request for one. The public service still learns the set of public packages and versions queried, which can fingerprint a stack, so the setting stays off unless the operator turns it on.

## Consequences

The egress ledger still records every LLM request. This path is visible in the shell history and in the snapshot stamp (`snapshot.json`) written next to the mirror. A scan with no snapshot uses the small seed shipped with the package and says so in the finding text.
