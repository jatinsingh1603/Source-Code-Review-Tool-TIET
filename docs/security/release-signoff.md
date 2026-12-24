# Security sign-off of a release

Two people fill this page in for each release from `v1.0.0` on, after the last change and before the
tag. `tools/dev/release_gate.py` reads it: `make release-tag` and the workflows that publish refuse a
tag for which a check is open, a reviewer is missing, or anything but this page changed after the
commit reviewed. The page of an earlier release stays in the Git history, at its tag.

**State: no release has been signed off.** Everything marked `open` below is still to be done by the
people who sign. Nobody may fill in a result or a name for somebody else.

## Release

| Field | Value |
|---|---|
| Tag | open |
| Commit reviewed | open |

`Tag` is the full name, such as `v1.0.0`. `Commit reviewed` is the full hash from `git rev-parse HEAD`.

## Checks

Write `pass` as the result only when the check was done on the commit reviewed. As evidence name the
run, the file or the note that shows it, with its date. A check that does not pass stops the release.

| Check | How | Result | Evidence |
|---|---|---|---|
| Self-scan | CodeKavach scans its own repository (`codekavach scan .`); every finding of severity high or critical is fixed, or triaged with a reason | open | open |
| Threat model | The [threat model](../THREAT_MODEL.md) covers what changed since the last release, and every mitigation it names exists | open | open |
| Dependencies, licences and pins | `make security` passes; each exception was read again and is still right ([dependency policy](dependency-policy.md)) | open | open |
| Secret scan | `make hooks` passes, and the history since the last release was searched for credentials with Gitleaks | open | open |
| Privacy suite | `make privacy` and `make cov-privacy` pass, and the privacy score of the release scan counts no residual term | open | open |
| Air-gapped bundle | `make bundle` was built from this commit, `make bundle-verify` passes, and it was installed on a machine without a network | open | open |
| Artefacts | `make release-dry-run` passes, and the wheel it built was installed and used in a clean environment | open | open |
| Known limits | [Known limitations](../KNOWN-LIMITATIONS.md) and the [limits of the privacy design](../about/known-limits.md) are true for this release, and no open vulnerability is missing from them | open | open |

## Reviewers

Two different people, of whom at least one did not write the changes. Date as `YYYY-MM-DD`.

| Name | Role | Date |
|---|---|---|
| open | open | open |
| open | open | open |
