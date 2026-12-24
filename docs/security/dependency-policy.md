# Dependency policy

What CodeKavach is built from, how each part is pinned, and what happens when an advisory is
published about one of them. `make security` checks all of it, and the `security` job of
`ci.yml` runs the same target.

## What is pinned, and how

| Part | Pinned by | Checked by |
|---|---|---|
| Python packages | `uv.lock`, with the hash of every file | `make lock-check`; `PIN004` on the export |
| npm packages of the dashboard and the VS Code extension | `package-lock.json`, installed with `npm ci` | `PIN005` |
| GitHub Actions | the 40-character commit, with the version in a comment | `PIN001` |
| Base images of the Dockerfiles and the devcontainer | the `sha256` digest | `PIN002` |
| Images of others in the compose files | the `sha256` digest | `PIN003` |
| Tools downloaded in CI (Gitleaks, OSV-Scanner) | version, address and SHA-256 in a file | `tools/install_pinned.py`, before the first run |
| detect-secrets and pip-audit | a requirements file with hashes, each in its own environment | `uv`, at installation |

The codes are those of `tools/dev/check_pins.py`. `uv.lock` is the source of truth for Python.
The hashed export made from it,

```bash
uv export --locked --no-dev --all-extras --no-emit-project --format requirements-txt
```

is what the audit reads, so the audit sees the versions a user installs with every extra.

## Adding a dependency

1. Its licence passes `make licences` ([`CONTRIBUTING.md`](../../CONTRIBUTING.md), section 9).
2. It sends no telemetry (`make telemetry-check`).
3. A runtime dependency gets a row in [`RESOURCE.md`](../../RESOURCE.md).
4. It is classified in `tests/privacy/test_i1_single_egress.py`: a package that can open a
   connection may not be imported outside the one transport
   ([ADR-0003](../adr/0003-single-egress.md)).

## The audit

```bash
make security-tools       # once: OSV-Scanner, checked against its pinned digest
make security             # pins, licences, advisories, workflow files
```

Online, three scanners read the locked versions: OSV-Scanner (all of them), pip-audit (the Python
packages) and `npm audit` (the npm packages). They match versions differently and sometimes
disagree; what any of them reports counts. The names and versions of these public packages are what
is sent; nothing else of the repository is.

Without a connection:

```bash
make security-snapshot    # while connected: fetch the OSV database into build/osv
make security-offline     # any time later, with no connection
```

The offline run prints the date of the copy, which is that of its newest advisory, and refuses a
copy that is older than 30 days. To use a copy on another machine, move `build/osv` and
`build/tools` there.

[zizmor](https://docs.zizmor.sh/) reads the workflow files, the composite action and its examples for injected
expressions, credentials left behind, permissions that are too wide and caches that could carry
something into a release.

A scanner that ends with an error, or that read no package, fails the audit. It is never taken for a
clean result.

## When an advisory is published

The `security` job then fails without any change of ours. In this order:

1. **Update** to the fixed version.
2. **Remove or replace** the package if there is no fix and the defect can be reached.
3. **Accept it for a while**, only when there is no fix and the defect cannot be reached: add an
   entry to `tools/dev/audit_exceptions.toml` with the advisory, the package, the reason, a last day
   and the issue that approved it.

There is no permanent exception. After its last day an entry fails the audit again, and so does one
that no longer matches an advisory. Choose at most 90 days.

If the defect affects people who have installed a release, it is also handled as a vulnerability
of CodeKavach: [`SECURITY.md`](../../SECURITY.md).

## Renewing

Dependabot opens pull requests every Monday for Python, npm, GitHub Actions and images. It proposes a
version seven days after its release, because a package that was taken over is usually withdrawn
within days; security updates are proposed at once.

| Update | Who merges |
|---|---|
| Patch version of a development tool, with every gate green | may be merged automatically |
| Runtime dependency, minor or major version, GitHub Action | a person, after reading the upstream changelog |
| Python version of an image | a person; it is a decision ([ADR-0001](../adr/0001-technology-stack.md)) |

Some pins are renewed by hand, before each release:

- the digests that the images take from `ARG` lines: `deploy/docker/refresh-digests.sh`;
- the images of the compose files, and the pinned tools of the first table;
- the hooks of `.pre-commit-config.yaml`: `make hooks-update`;
- the build backend, `tools/release/build-constraints.txt`, with the command in its first lines.

## Left out on purpose

- **poutine**, a second reader of workflow files. Its findings for workflows like ours (injection,
  `pull_request_target`, unpinned actions) are covered by zizmor, by `check_pins.py` and by the tests
  in `tests/unit/repo/`.
- **ScanCode Toolkit** over the built artefacts. It finds licences by reading file text, which
  matters when code of others is copied into a tree. Python packages are not copied: they are
  installed beside CodeKavach, and `make licences` reads their licences from their metadata.
