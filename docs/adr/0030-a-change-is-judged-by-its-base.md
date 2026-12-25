# ADR-0030: A change is judged by its base

| | |
|---|---|
| Status | Proposed |
| Date | 2026-12-24 |
| Deciders | engine and CLI maintainers |
| Issue | #240 (E21), #276 (E35) |
| Affects | `codekavach.ingest.diff`, `codekavach.ingest.base_tree`, `codekavach.core.pipeline.second_tree`, `codekavach.analysis.aggregate`, `codekavach scan --diff-since`, `--gate`, the GitHub Action; invariants unchanged |

## Context and problem statement

`--diff-since` read the files a change touched and nothing else. A pull request that removes a sanitiser from `helper.py` opens a hole in `route.py`, which it does not touch, and the scan said nothing. The opposite was wrong as well: every old flaw of a touched file failed the gate of whoever fixed a typing error in it. What does the scan of a change read, and which findings is the change answerable for?

## Decision drivers

- A flaw that a change causes is reported wherever it shows.
- A developer is not stopped by flaws that were there before.
- Nothing is called old on a guess: a gap in the comparison makes the gate stricter.
- A review costs and discloses in proportion to the change.

## Considered options

1. Read the changed files and call a finding new when its line is in the diff. Rejected: it misses the first case, and a moved line looks new.
2. Read everything and compare with a stored baseline or an earlier scan. Rejected as the only way: a pull-request runner has neither. It stays possible, because the base may be the id of an earlier scan.
3. Read everything, run the same deterministic analysers on the base, and compare the results. Chosen.

## Decision outcome

`scan --diff-since BASE` reads the whole tree. The ingest stage publishes what differs (`ingest.change_set`: base commit, changed lines per file, deleted files). After the analysers, the stage `analyse-base` exports the commit into a private directory below the state directory and runs the ingest, parse and analyse stages of the same plan on it. Each finding then has a state:

| State | Meaning | `--gate new` |
|-------|---------|--------------|
| `introduced` | The base does not have it, and the change added or rewrote a line of its location or data flow | counts |
| `exposed` | The base does not have it, and its own lines did not change: something was removed or altered elsewhere | counts |
| `existing` | The base has it too | does not count, is listed |
| `unknown` | The base could not be asked | counts |

- **Same finding.** Engine, rule, file, enclosing symbol and the text of the flagged statement agree. Copies of a statement are counted, not numbered, so a second copy above the first is the new one. A renamed file is looked up under its old name. Code that moved to another file is old when, one for one, its result is gone from the old place and every statement of the data flow reads the same.
- **Gate.** `--gate new` is the default with `--diff-since`, `--gate all` without it. A suppressed finding is counted by neither.
- **Review.** Only findings that count are prepared for a model. An existing one keeps its deterministic result and reads "not reviewed: existed before this change". Discovery, where it is on, looks at the functions the change alters.
- **No base, no pass.** When the base cannot be found, is over the `[ingest]` limits, or its analysis fails, every finding is `unknown` and counts, and the scan says why. The same holds for one analyser or external engine that gives no result for the base. A log imported with `external-sarif` says nothing about the base, so its findings are `unknown`.
- **Ignore rules.** When the change edits `.gitignore` or `.codekavachignore`, the rules of the base decide which of its files are read, and a notice says how many files that concerns.
- **Files that cannot be read.** A change can hide a flaw in a source file that no analysis looks at: a NUL character in a comment makes it binary, padding takes it over a size limit, a deep directory below the depth limit. A changed source file counts as unread when it is larger than the `[ingest]` or `[scan]` limits or than `parsing.max_source_bytes`, has binary content or an unknown encoding, lies in a directory the scan does not enter, or could not be parsed in time. So does a file with so many syntax errors that the grammar does not describe it, one a stage failed on as a whole, a configuration file too large for its checks, a script without an extension that its `#!` line gives away, and a link with the name of a source file that leads to a file read as something else. So does a file whose name cannot be stored (a line break, bytes that are no UTF-8, more than 1024 characters); it is listed under a name with `?` in the place of such characters. One rule or function that took too long does not count: the rest of the file was looked at, and the coverage notes name it. A notice in every output says how many files that concerns. A changed source file below a directory that `scan.exclude` or an ignore file of the base leaves out (`build/`, `vendor/`) is no unread file, because the base decided it; a second notice says how many there are.
- **Failing on them.** `scan.fail_on_unread` makes the gate fail on such a file, whatever `scan.fail_on` says, because an unread file has no severity. Unset, it is on in the GitHub Action (unless its `fail-on` is `none`) and in the check run of `codekavach sync github`, and off on the command line, where a person reads the notice. The value is that of the base, the operator (user file, environment, command line) or the organisation policy (`[lock]`), never that of the change: the `[scan]` section comes from the base ([ADR-0029](0029-a-change-cannot-silence-its-own-findings.md)), and where the base gives no project file a `false` in the project file of the change counts as unset. When the base cannot be found at all, a `scan.fail_on` of the project file that lets more pass than the default (`critical` or `none`) counts as unset too; `--fail-on`, the environment and the user file still set it. The scan since an earlier scan keeps the threshold of the project file, because that scan holds no project file to compare it with. Without a usable base every unread source file counts, as every finding does. The scan records this setting and the severity threshold it applied; the check run and the summary on the pull request use the recorded values and not the project file of the checkout, which is that of the change. The way past the gate is to make the file readable, or to review it and merge the setting to the base first.
- **Two trees.** The comparison is with the tree of the base, not with the merge base. For the pull-request event of GitHub the checked-out merge commit and the head of the target branch are the right pair.
- **Files only.** `--diff-files-only` reads the changed files and nothing else, as `--diff-since` did before. It is faster and blind to what the change does elsewhere; its findings have no state and all count.
- **An earlier scan as the base.** Its stored results are compared. The text of the old files is gone, so moved code counts as new; if that scan ran another version or other settings, a result it lacks is `unknown`.

### Consequences (positive, negative, neutral)

- Positive: a removed guard or sanitiser is found and named, and an old flaw does not stop a pull request.
- Negative: a scan of a change takes longer than before. Results per file are shared between both trees, so a one-file change stays below two and a half times a full scan of the engines alone; external engines without a cache of their own run twice.
- Negative: a second way to reach a statement that was reported already is not a new finding, because a finding is about the statement.
- Neutral: the meaning of `--diff-since` changed. A pipeline that wants the old one sets `--diff-files-only`.

### Compliance: how the decision is enforced (tests, contracts, CI checks)

`tests/integration/change/test_change_scan.py`, `test_unread_files.py` and `test_change_review.py`, `tests/unit/ingest/test_change_set.py`, `tests/unit/analysis/aggregate/test_change.py`, `tests/unit/cli/test_scan_threshold.py`.

## Privacy impact (invariants I1 to I6: strengthened, unchanged, or weakened and why that is acceptable)

Unchanged, and less is sent. The second plan holds no privacy, model, restore or report stage, so nothing of the base is sliced, mapped, sent or written to the ledger. What stays of it are hashes, rule ids and paths in `analysis.base`, which an LLM stage cannot read (I2). Policy, `never_send`, privacy levels and budgets apply to the findings that are reviewed as in any scan. The commit is read with `git ls-tree` and `git cat-file`: no checkout, hook, filter or fetch.
