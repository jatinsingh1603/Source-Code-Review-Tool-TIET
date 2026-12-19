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
5. The changelog is built from `changelog.d/`.
6. Tag with `make release-tag TAG=vX.Y.Z` and push the tag.

## What the helper refuses

`make release-tag` makes no tag, and says why, when no checked privacy score was recorded or it
counted a residual term, when the record is missing, names another commit,
ran no test or has a failure or an error, when the work tree has changes, when the tag exists or
when the name is not a version. The tag message carries the test count, the commit and the run
address. `tests/unit/tools/test_release_gate.py` proves each refusal.
