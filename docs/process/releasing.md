# Releasing

A release is a tag `vX.Y.Z` on `main`. Programs check what they can: `tools/dev/release_gate.py`
whether the commit is ready, and `tools/release/` whether the files are right. The same checks run in
the workflows that publish, because a tag can also be pushed without the helper.
[ADR-0033](../adr/0033-release-contents-versions-and-distribution.md) has the decisions behind this.

**Nothing has been released yet.** The version is a development version, and the
[sign-off](../security/release-signoff.md) is open.

## Before the first release

These need a person with the rights to do them, and are open:

- [ ] A release manager is named, and two reviewers who may sign.
- [ ] In the settings of the repository, the environment `release` exists and requires the approval of
  one of them. Without that rule the workflows publish as soon as their checks pass.
- [ ] GitHub Actions is switched on, or the release is made on a computer (below).
- [ ] The release workflow was started once by hand, which makes a draft. Its steps were run on a
  computer, but the workflow itself has not run on GitHub in its present form.
- [ ] Somebody has decided whether the name `codekavach` is to be registered on the Python package index,
  if only to keep others from using it. Releases do not go there.

## Checklist

1. The pins that Dependabot does not renew are renewed and `make security` passes
   ([dependency policy](../security/dependency-policy.md#renewing)).
2. `make release-prepare VERSION=X.Y.Z` sets the version in every file, moves the fragments of
   `changelog.d/` into a section of `CHANGELOG.md` and deletes them. It needs Helm, for the recorded
   renderings of the chart, and refuses a work tree with changes. Read the diff, edit the section where it reads badly, and commit it to `main`. A candidate
   is `VERSION=X.Y.Z-rc.N`.
3. The full test suite and the two coverage floors pass on that commit: `make cov`, then
   `make cov-privacy` (`codekavach.privacy` at 95 per cent, on top of the repository floor in
   `pyproject.toml`).
4. `make release-dry-run` builds every file of the release, checks them against each other, installs
   the wheel in a new environment and scans with it. The files are in `build/release`.
5. From `v1.0.0` on, two reviewers go through the [sign-off](../security/release-signoff.md) for that
   commit, fill it in and commit it. Nothing else may change after the commit they reviewed; if
   something has to, they review again.
6. `make release-check TAG=vX.Y.Z` names everything that is still missing.
7. The privacy score of the release scan is saved:
   `uv run codekavach privacy score --json > build/privacy-score.json`, with domain terms
   configured so `residual_terms` is checked.
8. The privacy suite is green on the commit to tag, with the run recorded:
   `make privacy-record RUN_URL=<address>`. The address is the CI run when Actions run, or `local gate`
   and the date while they are off. The record (`build/privacy-suite.json`) holds the commit, the test
   counts, the address, the score and the residual-term count.
9. Tag with `make release-tag TAG=vX.Y.Z` and push the tag.
10. Approve the waiting jobs of the release and image workflows, and read the published release.
11. Publish the documentation of the release: run the workflow *Pages* by hand and choose the tag.
    It needs GitHub Pages switched on for the repository and an environment `github-pages` that
    allows the tags `v*`; `make docs` builds the same site into `site/`.
12. Move the published pins of the GitHub Action to the commit of the tag, as below, and set the next
    development version: `make release-prepare VERSION=X.Y.Z PREPARE_ARGS=--development`. Commit both.

## What the workflows do with a tag

| Step | Workflow |
|---|---|
| Refuse a commit whose version, changelog or sign-off does not fit the tag | both |
| Build the files, build the Python archives again on another machine and compare them, try the wheel on Python 3.12 and 3.13 | release |
| Wait for the approval of the environment `release` | both |
| Refuse a commit without a green `ci-ok` | both |
| Attest who built the files, from which commit | both |
| Publish: a GitHub Release with the section of `CHANGELOG.md` as its text; the images to GHCR | release; images |

Started by hand, the release workflow makes a draft that only maintainers see.

## Without GitHub Actions

Steps 1 to 9 need no workflow. The files in `build/release` are then the release, and
`make release-dry-run` on another computer gives the same wheel and source archive. They carry digests
but no attestation, so hand over `SHA256SUMS` by another way than the files, and say in the notes that
there is no provenance. `python -m tools.release.homebrew build/release --tag vX.Y.Z` adds the formula, and
`python tools/dev/release_gate.py notes vX.Y.Z` prints the text of the release. The VS Code extension
is built with `npm ci && npm run package` in `extensions/vscode`, and the images with `make images`.

## Pins of the GitHub Action and the pre-commit hook

`action/README.md`, the workflows in `action/examples/`, the
[GitHub Action guide](../guide/github-action.md) and the Integrations page of the dashboard tell
clients to pin the action to a commit; `.pre-commit-hooks.yaml` and the same page do so for the
pre-commit hook. A client who follows them runs exactly that version, so an
old pin keeps every client on old defects.
All pins name the same commit, followed by the tag it carries (or `main` and the date of the commit
before the first release):

```bash
TAG=vX.Y.Z
SHA=$(git rev-parse "$TAG^{commit}")
git grep -lE '/action@[0-9a-f]{40}|rev: [0-9a-f]{40} #' -- action docs ui/src .pre-commit-hooks.yaml |
  xargs sed -i -E "s/(\/action@|rev: )[0-9a-f]{40} # .*/\1$SHA # $TAG/"
```

A commit cannot name itself, so the pins always move in a later commit. The same applies between
releases when `action/run.sh` or `action/action.yml` changes before the first tag: commit the
change, then move the pins to it. `tests/unit/repo/test_published_action_pin.py` fails when the
pins differ from each other, name a commit that is not in the history, or name one whose action is
not the current one or that of the latest release.

## What the helper refuses

`make release-tag` makes no tag, and says why, when `make release-check` would refuse the commit, when no checked privacy score was recorded or it
counted a residual term, when the record is missing, names another commit,
ran no test or has a failure or an error, when the work tree has changes, when the tag exists or
when the name is not a version. The tag message carries the test count, the commit and the run
address. `tests/unit/tools/test_release_gate.py` proves each refusal.
