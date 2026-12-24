# ADR-0033: Release contents, versions and distribution

| | |
|---|---|
| Status | Accepted |
| Date | 2026-12-24 |
| Deciders | Release engineering |
| Issue | #287 |
| Affects | `pyproject.toml` extras, `.github/workflows/release.yml`, `images.yml`, `tools/release/` |

## Context and problem statement

[ADR-0004](0004-changelog-and-versioning.md) decided how versions are numbered and the changelog is written. It left open what a release consists of, where it is published, how somebody who receives it can tell that it is ours, and which optional parts a user may ask for. A security scanner is an attractive carrier for an attack, so its own release must not be the weak point.

## Decision drivers

- A user, or their security team, can check a download without trusting the person who sent it.
- A pushed tag alone must not publish anything.
- A maintainer can do all of it on their own computer, because GitHub Actions may be switched off.
- An installation command keeps working from one version to the next.

## Considered options

1. **GitHub Releases and GHCR only**, with provenance attested by GitHub (chosen).
2. **Also the Python package index.** Nobody has registered the name yet, and that needs a person who will own the account. Until then a package of that name on the index is not ours. Trusted Publishing can be added as one more job; it needs its own record.
3. **Signing with a key of the project.** A key must be kept, rotated and revoked by somebody. The attestation binds the files to the workflow and the commit instead.

## Decision outcome

**Version.** `pyproject.toml` holds it; an installed copy reads its own metadata. Tags are `vX.Y.Z`, and `vX.Y.Z-rc.N` for a candidate, which the Python files write as `X.Y.ZrcN`. npm, Helm and the VS Code marketplace carry `X.Y.Z`. `make release-prepare VERSION=X.Y.Z` changes every file and builds the changelog.

**Contents.** The wheel, the source archive, the VS Code extension, a sample report, a bill of materials as CycloneDX and as SPDX, `NOTICE.md`, a Homebrew formula, `SHA256SUMS` and the attestation. The images go to GHCR from their own workflow, behind the same checks.

**Reproducible.** The two Python archives depend on the commit alone: `SOURCE_DATE_EPOCH` is the time of the commit, and the build backend is pinned with hashes in `tools/release/build-constraints.txt`. The workflow builds them on a second machine and compares.

**Extras.**

| Extra | Contents |
|---|---|
| `server`, `reports` | The dashboard and the REST API; PDF, Word and Excel reports |
| `all` (new) | `server`, `reports`, and what the next three may hold one day |
| `engines` (new), `providers`, `pii` | Empty. Engines are programs of their own, which the operator chooses and installs ([ADR-0002](0002-external-engines-as-subprocesses.md)). Providers are called over HTTPS without an SDK ([ADR-0003](0003-single-egress.md)). The model of the name recogniser is installed by hand |
| `eval` | Empty: the evaluation harness needs no other package |

The empty names stay, so that a command that uses them keeps working. `eval` is not in `all`: it is for measuring the product, not for using it.

Bandit in `engines` was tried and left out. `uv sync --all-extras` would then put it into every development environment, where the recorded results of scans are made without optional engines. An engine that somebody installs into the environment of CodeKavach is found there although it is not on `PATH`.

**Python.** 3.12 and 3.13, the two that CI tests. The package does not refuse a later one, but nothing is promised for it.

**Supply-chain level.** We claim SLSA Build level 2: a hosted platform builds, and the provenance is generated and signed there. We do not claim level 3, because the steps of our own workflow could influence what is attested. A build made with `make release-dry-run` on a maintainer's computer has no provenance and claims no level.

### Consequences (positive, negative, neutral)

- Positive: every file of a release can be traced to a commit, and the Python archives can be built again and compared.
- Negative: `pip install codekavach` does not work without the address or the file of a release.
- Negative: a stable release needs two people who sign [the checklist](../security/release-signoff.md) and an environment that somebody has protected in the repository settings.
- Neutral: `codekavach[engines]` installs no engine; `codekavach doctor` says which are missing and how to install them.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

| Rule | Enforced by |
|---|---|
| Tag, version, changelog and sign-off agree | `tools/dev/release_gate.py check`; `tests/unit/tools/test_release_gate.py` |
| One version in every file | `tests/unit/repo/test_versions_agree.py` |
| No publishing without CI, a second build and an approval | `tests/unit/repo/test_release_workflow.py` |
| The same commit gives the same archives | `tests/integration/test_release_build.py`; the job `verify` of the release workflow |
| No state directory, vault, ledger or key in an archive | `tools/release/build.py`; the same test |
| The bill of materials covers what the package needs | `tools/release/verify.py`; `tests/unit/tools/test_release.py` |

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

I3 strengthened: an archive that holds a vault, a ledger or a state directory is refused when it is built. The others are unchanged: no extra adds a package that opens a connection.

## Implementation notes (optional; the only section that may grow after acceptance)

None yet.

## Links

- [Releasing](../process/releasing.md), [installation](../reference/installation.md), [upgrading](../UPGRADING.md), [dependency policy](../security/dependency-policy.md).
- SLSA specification 1.0, Build track; reproducible-builds.org, `SOURCE_DATE_EPOCH`; Python Packaging User Guide, optional dependencies.
