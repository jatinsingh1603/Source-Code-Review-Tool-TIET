# Releasing

A release is a tag `vX.Y.Z` on `main`; the release workflow builds the artefacts from it. The
helper `tools/dev/release_gate.py` makes the tag, so the gates below are checked by a program
rather than remembered.

## Checklist

1. `main` is the commit to release and the work tree is clean.
2. The full test suite and the two coverage floors pass: `make cov`, then `make cov-privacy`
   (`codekavach.privacy` at 95 per cent, on top of the repository floor in `pyproject.toml`).
3. The privacy score of the release scan is saved:
   `uv run codekavach privacy score --json > build/privacy-score.json`, with domain terms
   configured so `residual_terms` is checked.
4. The privacy suite is green, with the run recorded: `make privacy-record RUN_URL=<address>`. The
   address is the CI run when Actions run, or `local gate` and the date while they are off. The
   record (`build/privacy-suite.json`) holds the commit, the test counts, the address, the score
   and the residual-term count.
5. `version` in `pyproject.toml` and in `extensions/vscode/package.json` is that of the release
   (`X.Y.Z`, without `.dev0`), and the changelog is built from `changelog.d/`. The wheel, the
   images and the extension carry these versions, not the name of the tag. The helper and both
   workflows refuse a tag that differs. The build arguments, `.env.example`, the Helm
   chart, `uv.lock` and the npm packages carry it too: `tests/unit/repo/test_versions_agree.py`
   names each one that was forgotten. It also keeps the pages for readers from promising downloads
   while the version is a development version.
6. The pins that Dependabot does not renew are renewed and `make security` passes
   ([dependency policy](../security/dependency-policy.md#renewing)).
7. Tag with `make release-tag TAG=vX.Y.Z` and push the tag.
8. Move the published pins of the GitHub Action to the commit of the tag, as below, and push that
   commit to `main`.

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

`make release-tag` makes no tag, and says why, when no checked privacy score was recorded or it
counted a residual term, when the record is missing, names another commit,
ran no test or has a failure or an error, when the work tree has changes, when the tag exists or
when the name is not a version. The tag message carries the test count, the commit and the run
address. `tests/unit/tools/test_release_gate.py` proves each refusal.
