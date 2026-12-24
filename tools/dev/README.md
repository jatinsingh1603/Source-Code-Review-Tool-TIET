# Developer scripts

Stand-alone scripts for contributors. They are not part of the shipped package and use only the standard library unless stated. Every issue that adds a script here appends a row.

| Script | Purpose | Makefile target | Owning issue |
|--------|---------|-----------------|--------------|
| `audit_dependencies.py` | Look up the locked Python and npm packages in the published advisories: OSV-Scanner, pip-audit and `npm audit` online, or OSV-Scanner alone against a dated local copy (`--snapshot`, `--fetch`). An advisory passes only with an unexpired entry in `audit_exceptions.toml`; a scanner that failed or read nothing fails the audit. `osv-scanner.toml` and `pip-audit.txt` pin the tools | `make security`, `make security-offline`, `make security-snapshot`; CI job `security` | #290 (E40-02) |
| `audit_regexes.py` | Find every regular expression the package compiles, flag the shapes that can backtrack (nested repeats, overlapping branches, overlapping optional parts) and time each on adversarial probes built from the pattern, with and after its literal start; a flagged or slow pattern fails unless `regex_allowlist.toml` gives a rationale. Also run by `tests/unit/tools/test_audit_regexes.py` | none | #289 (E40-01) |
| `check_changelog_fragments.py` | Check that the files in `changelog.d/` are named `<issue>.<type>.md` or `+<slug>.<type>.md` with a Keep a Changelog type and are not empty | `make changelog-check` | #33 (E01-22) |
| `check_docs.py` | Check Markdown files offline: relative links (`DOC001`), heading anchors (`DOC002`), stale pending entries (`DOC003`), attribution phrases (`DOC004`), emoji (`DOC005`), local absolute paths (`DOC006`); `--claims` lists lines with claim words for the pre-push review | `make docs-check`, `make claims files="..."` | #34 (E01-23) |
| `check_licences.py` | Classify the licence of every installed distribution against `[tool.codekavach.licences]` in `pyproject.toml`: the runtime closure must be allowed or a recorded exception, dev-only tools (`--include-dev`) fail only when denied; `--format json` for the notices file (E39) | `make licences`; CI job `licences` | #41 (E01-30) |
| `check_no_telemetry.py` | Fail when a package in `uv.lock` matches the telemetry deny list of `[tool.codekavach.telemetry]` in `pyproject.toml` without a complete exception (reason, `verified_by`, `approved_in`) | `make telemetry-check`; CI `lint` job | #42 (E01-31) |
| `check_pins.py` | Check that every action is pinned to a commit, every foreign image to a digest, every runtime requirement to a hash and every npm tool of a workflow to a lock file (`PIN001` to `PIN005`) | `make security`; CI job `security` | #290 (E40-02) |
| `check_package_coverage.py` | Read a Cobertura coverage report (`--xml`) and fail when the line and branch coverage of one package (`--package`, default `codekavach/privacy`) is below `--floor` (default 95); copies of the package outside `src` are not counted | `make cov-privacy` | #256 (E28-01) |
| `check_commit_msg.py` | Check commit messages against the convention of `AGENTS.md` section 5: a message file (the `commit-msg` hook), `--range A..B`, or `--ci` for the commits of a CI event | none; runs as the pre-commit hook `commit-msg-format` and as the CI job `commits` | #30 (E01-19) |
| `forbid_runtime_artefacts.py` | Reject staged paths that are runtime artefacts or local secrets: `.codekavach/` state, vaults, ledgers, scan and report output directories, `.env` files other than `.env.example`, key files outside the fixture directories | none; runs as the pre-commit hook `forbid-runtime-artefacts` | #28 (E01-17) |
| `gen_cwe_catalogue.py` | Write `data/cwe/mitre.json` (every weakness of the CWE List, with MITRE's licence notice) from the XML archives MITRE publishes, downloaded beforehand; reads local files only | none; run when moving to a new CWE release (`data/README.md`); `--check` verifies the file offline and runs in the unit tests | #260 (E29-02) |
| `gen_asvs_table.py` | Write `data/taxonomy/owasp-asvs.yaml` (requirement numbers, section titles and CWE numbers of the ASVS) from the files OWASP publishes, downloaded beforehand; reads local files only | none; run when moving to a new ASVS release; `--check` verifies the file offline and runs in the unit tests | #260 (E29-03) |
| `gen_standard_tables.py` | Write `data/standards/*.yaml` (the OWASP lists, MASVS, SEI CERT, KEV weaknesses and OpenCRE in one row format) from the files their publishers offer, downloaded beforehand; reads local files only and keeps our `derived` numbers | none; run when moving to a new edition; `--check` verifies the tables offline and runs in the unit tests | #260 (E29-04) |
| `importtime_report.py` | Run `python -X importtime` on the CLI start-up path (`--target`, default `codekavach.cli.app`) and print the slowest imports by cumulative time (`--top`, default 20); used when `tests/unit/test_import_budget.py` fails | none | #43 (E01-32) |
| `new_adr.py` | Create the next numbered ADR from the template and register it in `docs/adr/README.md`; `--check` verifies the index against the record files | `make adr title="..."` (added by E01-16) | #20 (E01-09) |
| `release_gate.py` | `record` writes the commit, test counts and run address of a green privacy-suite run; `check` names everything in the commit that is not ready for a tag (version, changelog, sign-off); `ci` reads whether `ci-ok` is green for a commit; `notes` prints the changelog of a version; `tag` refuses a release tag unless the record is for the clean `HEAD` and `check` passes, then creates an annotated tag naming the run | `make privacy-record`, `make release-check`, `make release-tag`; the release and image workflows | #256 (E28-01), #287, #290 |

## Release tools

`tools/release/` builds and describes a release ([releasing](../../docs/process/releasing.md)). Run them as modules, for example `python -m tools.release.notices`.

| Module | Purpose | Makefile target |
|--------|---------|-----------------|
| `prepare` | Set the version in every file and build the changelog from the fragments | `make release-prepare VERSION=X.Y.Z` |
| `build` | Build the wheel and the source archive reproducibly, refuse private data in them, list the digests, compare two builds | `make release-artefacts` |
| `notices` | Write `NOTICE.md` from the lock files, the licences and `third_party.toml`; `--check` compares | `make notices`, `make licences` |
| `sbom` | Write the bill of materials (CycloneDX, SPDX) | `make release-artefacts` |
| `verify` | Check digests, bill of materials, provenance and signature of the files of a release | `make release-artefacts` |
| `tryout` | Install the wheel in a new environment and scan with it | `make release-dry-run` |
| `homebrew` | Write the Homebrew formula | none; the release workflow |
