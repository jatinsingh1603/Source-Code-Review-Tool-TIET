# GitHub issue and board sync

`codekavach sync github` raises a scan's findings as issues in the client's own repository and
places them on the client's Projects v2 board. It can also create a check run and upload the
findings to code scanning. It never modifies code, opens a pull request or merges anything. The
back end is `codekavach.integrations.github.run_github_sync`; the settings are the
`[integrations.github]` table of the [configuration reference](../configuration/reference.md).

## What a run writes

With the default settings a run writes nothing. An operator turns the preview off deliberately,
after reading it: with `--apply` for one run, or with `dry_run = false`. The preview prints every
intended action, the number of content-creating requests a real run would make, and the rendered
body of the first item, so the privacy review of what goes into the repository happens before
anything is written.

| Setting | Default | Option of one run | Effect |
| --- | --- | --- | --- |
| `enabled` | `false` | none | While it is false nothing connects to GitHub: a real run ends with `github_disabled`, a preview is made without reading the repository |
| `dry_run` | `true` | `--dry-run`, `--apply` | Show the writes, or perform them |
| `issue_sync` | `false` | `--issues`, `--no-issues` | One issue per finding, and the board |
| `checks` | `false` | `--checks`, `--no-checks` | A check run on the scanned commit |
| `sarif_upload` | `false` | `--sarif`, `--no-sarif` | An upload to code scanning |

An option wins over its setting. `enabled` has no option on purpose: `--offline` and an
organisation policy (`allow_github = false`) switch the integration off through this key, and no
option of a single run may undo that. In a pipeline set
`CODEKAVACH_INTEGRATIONS__GITHUB__ENABLED=true`. A real run with nothing selected ends with
`nothing_selected`; a preview with nothing selected shows the issues.

The section is restricted: a scanned repository's own `codekavach.toml` cannot set any of it unless
the operator trusts the project. The dashboard has its own request for the issue sync, whose
preview is likewise the default and whose token must be one an administrator allowed.

## Checks and code scanning

`--checks` creates one completed check run named *CodeKavach* on the scanned commit. It fails when
an open finding reaches the threshold the scan ran with (`--fail-on`, else `scan.fail_on`) and carries an annotation for each of the 500 most severe
findings, which GitHub shows on the lines of a pull request. It needs a token with the permission
`checks: write`, which only a GitHub App or the token of a workflow can have; with another token
the part is reported as `skipped` and the rest of the run stands. For the scan of a change
(`--diff-since`) only findings that the change introduced or exposed fail it and are annotated; the
summary counts the ones that existed before, and those that are suppressed or in the baseline.

`--sarif` uploads the open findings to code scanning (permission `security-events: write`). Code
scanning closes the alerts an upload does not repeat, so the scan of a sub-directory gets a
category of its own (`codekavach/services/pay`), a scan narrowed with `--diff-files-only` or
`--subproject` is refused with `scan_narrowed`, and one with a failed stage with `scan_incomplete`.
The check run of a scan with a failed stage fails, whatever the threshold is. It also fails when the scanned change holds a source file that could not be read or parsed, unless the threshold is `none` or the scan ran with `scan.fail_on_unread = false`. Both settings are the ones the scan applied, which for a change are those of its base: a `codekavach.toml` that the change edits does not turn its own check green, here or in the summary on the pull request.

Both are attached to a commit, so the scan must know it. A scan of files with uncommitted changes
is refused (`uncommitted_changes`), as are a scan without a commit (`commit_unknown`) and a SARIF
upload without a branch (`ref_unknown`). `--commit SHA` and `--ref refs/pull/7/merge` name them. All
of this is checked before the first write. A public repository, `detail_level = "minimal"` and the
guard described below apply to both as they do to issues.

The gate of the check run counts every open finding, also one whose text the guard held back.

A [gate rule](../configuration/gate.md) decides for the findings it matches: `block` fails the check
run, `comment` is annotated without failing it, and `monitor` is neither annotated nor uploaded nor
written as an issue (reported as `monitored`). A condition of `[gate]` about the egress ledger that is
not met fails the check run as well.

## Comments on a pull request

`codekavach sync pull-request` reports the scan of a change on its pull request. It writes comments
on lines of the diff, one summary comment and, with `--checks`, a check run. It never suggests a
change, approves, pushes or opens anything.

```console
$ codekavach scan . --diff-since "$BASE_SHA"
$ codekavach sync pull-request . --repo OWNER/NAME --pull 7 --commit "$HEAD_SHA" --apply
```

The scan exits with 1 when its gate fails, so a script must go on after that code to report it. With
`--fail-on none` the scan exits with 0, and the summary and the check run have no threshold either.

`--commit` is the newest commit of the pull request's branch (`github.event.pull_request.head.sha`)
and not the merge commit the workflow checked out. When the pull request has another commit by the
time the command runs, nothing is written and the status is `outdated`: the run for that commit
reports. The switches `enabled` and `dry_run`, the visibility rule, the guard and the escaping
described below hold here too.

- **What gets a comment.** Findings that the change introduced or exposed, the most severe first.
  At most `max_review_comments` (20) are open at a time; the others are rows of the summary
  and annotations of the check run. So are findings on lines the diff does not show, which GitHub
  takes no comment on, and comments GitHub refuses: one refusal loses no other comment.
- **The right line.** A workflow scans the change merged with its base, where a line can have
  another number than in the diff. The text of the line decides, not its number.
- **The next push.** Each comment opens with the marker of its finding, so a second run updates the
  text and posts nothing twice. When the finding is gone, suppressed or part of the base, the thread
  gets one answer that says so and is resolved. When it returns, the thread is opened again. Only
  threads that this token started are touched, also when somebody copies a marker, and a thread
  that a person resolved stays as it is. A scan that left files out, could not read a
  changed source file or had a failed stage settles
  nothing on the grounds that a finding is absent, and the scan of a directory settles only
  threads on files in it.
- **The summary.** One comment for each scanned directory, updated in place: the result of the gate,
  the findings by what the change did, suppressions the change tries to add, the privacy level, how
  many payloads were sent and blocked, and whether the chain of the egress ledger is intact.
- **Detail.** `review_detail = "auto"` writes the title, severity, CWE and rule in a public
  repository, and what `detail_level` says in another. `full` and `minimal` choose for both.
- **Permissions.** `pull-requests: write`, and `checks: write` for the check run. GitHub does not
  let every token resolve a thread; the answer is then written, the thread stays open and the
  output says so.
- **Rate limit.** The run ends with the status `partial`. The same command continues it, because
  every run reads first what is already there.

### Pull requests from a fork

The workflow of a pull request from a fork has no token that may write, and must not have one: it
runs what a stranger sent. The scan and the publishing are therefore two workflows.

1. The first one runs on `pull_request`, scans, and writes the report to a file, which it uploads as
   an artefact: `codekavach sync pull-request ... --export report.json`. It contacts nobody.
2. The second one runs on `workflow_run` from the base branch. It checks out nothing, downloads the
   file and publishes it: `codekavach sync pull-request --from report.json --commit "$HEAD_SHA"
   --apply`, with `HEAD_SHA` from `github.event.workflow_run.head_sha`.

The file is data from a stranger. It is read up to 8 MB, against a closed schema that limits every
text, and refused when it is about another repository or commit; the pull request it names must
have that commit as its newest. All text is escaped as everywhere else. What remains is that a pull
request can alter its own workflow and so the content of the report. The summary says so, and the
check run is `neutral`: do not make it a required check for forks. The file holds hashes of lines
and no code. With `review_detail = "auto"` it leaves out impact and remediation, because
anyone who may read the artefacts of the repository can read it.

## Privacy rules of this path

This is the one outbound path where real identifiers are meant to travel, because the destination
is the client's own repository. The controls are therefore different in kind from the egress guard:

- **Visibility first.** The repository is read before anything else. A public repository gets
  nothing unless `public_repo_ack = true`; the run ends with status `refused` and the skipped
  reason `public_repo_unacknowledged`. The setting sits in the restricted `integrations.**` tree,
  so a scanned repository's own `codekavach.toml` cannot grant it.
- **Minimal detail.** `detail_level = "minimal"` writes the title, severity, CWE, file path and a
  pointer to the internal report, and leaves out the evidence, the impact and the remediation.
  Use it for a public repository and for any repository with a broad read audience.
- **Secrets masked, then re-checked.** Snippets are masked when a finding is read, and every
  rendered title, body and label set passes a guard immediately before it is written: a surviving
  secret pattern (`guard_secret_detected`) aborts that item with a recorded reason. In a public
  repository a confidential term of four characters or more does the same (`guard_protected_term`):
  the terms are those of `privacy.domain_terms`, `privacy.domain_terms_file` and
  `.codekavach-terms.txt`, found with the term search of `codekavach audit --check-terms`. A
  private repository holds the code itself, so there the terms are not checked. Nothing is written
  in a redacted form silently.
- **Inert text.** Every piece of free text is escaped: a title taken from attacker-controlled code
  cannot become a mention, a cross-reference, a link or a remote image. The evidence is an
  indented code block, which has no fence for a snippet line to close.

## Issue lifecycle

Each issue body opens with a hidden marker that carries the finding's stable fingerprint
(`<!-- codekavach-fingerprint: ckfp1:... -->`) and ends with a hash of the rendered content
(`<!-- codekavach-content: ... -->`). Only a marker on the first line is read, so a look-alike
inside the evidence cannot claim an issue. Bodies written before this template carried
`<!-- codekavach:fp=... -->` at the end and are still recognised. An issue whose fingerprint an
older version computed from the scanned directory is taken over, not doubled, when it names the
same file; the next update writes the current fingerprint into it.

| The finding is | The issue is | The sync |
| --- | --- | --- |
| reported | missing | creates it |
| reported | open, same content hash | makes no request |
| reported | open, different content | updates title, body and labels |
| reported | closed | reopens it and comments that it is a regression |
| not reported | open | closes it (with `close_resolved`) and comments naming the scan; not when a stage of the scan failed or the scan or the request covers only part of the findings |
| not reported | closed or missing | makes no request |

Existing issues are found with one paged listing of the tool label (`state=all`), which keeps an
unchanged weekly re-sync of 300 findings within 10 requests. A single issue is looked up by
marker through the search API, with the listing as a fallback.

A run creates or updates at most `max_issues_per_run` issues (or `--max-issues`); the rest are
skipped with `max_issues_reached`. Findings below `min_severity_for_issues` are skipped with
`below_threshold`, and their existing issues stay open, because the finding is still reported.

### Grouping

Findings at or above the floor and below `group_below` share one issue per CWE, with a table of
locations. Its marker is the CWE plus a scan-independent key (`ckgrp1:codekavach:cwe-79`), so the
grouped issue is idempotent too and its table is rewritten on each run.

### Parent issue per audit

With `parent_issue = true` the sync raises one issue per audit carrying the summary table and the
privacy attestation line, and attaches every finding issue to it through the sub-issues endpoint.
Every child also carries the label `codekavach:audit:<scan_id>`. When the endpoint is unavailable,
the parent lists the children by reference instead, after one logged downgrade line.

### Draft security advisories

An ordinary issue in a private repository is readable by everyone with read access; a draft
repository security advisory is not. With `advisory_mode = true`, critical and high findings are
raised as draft advisories and the rest as issues. This needs the "Repository security
advisories: write" permission (or a classic token with `repo`). Without it the sync falls back to
issues and reports `advisory_permission_missing`. Drafts are never published by the tool.

### Resuming

`<state_dir>/github/sync/<scan_id>__<owner>__<name>.json` (mode 0o600) records each processed
marker with its outcome, the last processed marker and the counters. It holds markers, issue
numbers and reason codes only. When GitHub's content-creation limit is reached, the run ends with
status `partial` and a resume token; running the same command again continues. On restart the
sync checks a sample of three issues the state says it wrote and distrusts the whole state if any
of them is missing or carries another marker.

## Labels

| Label | Meaning |
| --- | --- |
| `codekavach` | every issue the tool raised |
| `codekavach:severity:critical` ... `codekavach:severity:info` | severity |
| `codekavach:cwe-89` | each CWE of the finding |
| `codekavach:status:llm-dismissed` | the model triage downgraded the finding |
| `codekavach:audit:<scan_id>` | the audit's parent issue and its children |

Missing labels are created once per run with colours from a fixed table. An existing label of the
same name is left alone, colour included, because it may be the client's own. The prefix is
`labels_prefix`.

## Board field mapping

| Field | Type | Value |
| --- | --- | --- |
| Status | single select | `Todo` for a new or reopened finding, `Done` for a fixed one |
| Severity | single select | the finding's severity, matched case-blind |
| CWE | single select | the first CWE |
| Sprint | iteration | the iteration whose date range contains today (new items only) |

A missing field is created when the token allows it and is otherwise a skipped reason
(`board_field_missing:<name>`). A missing option is reported as `board_option_missing`, never
added to the client's field. When GraphQL is unreachable with the token, items are added through
the Projects REST items surface without field values (`board_rest_fallback`).

## Skipped reasons

`below_threshold`, `max_issues_reached`, `public_repo_unacknowledged`, `guard_secret_detected`,
`guard_protected_term`, `board_field_missing`, `board_option_missing`, `board_no_current_iteration`,
`board_rest_fallback`, `advisory_permission_missing`.

## Other trackers

The core talks to a tracker through `codekavach.integrations.tracker.TrackerAdapter`
(`find_by_marker`, `create_item`, `update_item`, `close_item`, `reopen_item`, `ensure_labels`,
`board_sync`) and `TrackerCapabilities`. GitHub is the delivered implementation. The next
adapters, in order, each to become its own `P3-low` issue; the facts come from `RESOURCE.md`
section 5.3:

- [ ] **GitLab.** Issues REST API plus merge-request Discussions for line-anchored threads;
  authentication by project or personal access token; idempotency handle is the marker in the
  issue description; boards are expressed as label lists; raise security findings with
  `confidential: true`. python-gitlab is LGPL-3.0: a normal dependency is fine, copying its
  source is not.
- [ ] **Jira.** Cloud platform REST API v3 issues; the body is Atlassian Document Format, so it
  needs a second, structured rendering path rather than Markdown; idempotency handle is the
  marker in the description (or an entity property); the board equivalent is the project's
  workflow transitions; rate limiting is cost-based with `Retry-After`.
- [ ] **Azure Boards.** Work Items REST API; field updates are JSON Patch operations; the board
  equivalent is the iteration path; authentication by personal access token or Entra ID.
- [ ] **Bitbucket.** Code Insights reports and annotations, which are per commit rather than per
  issue: up to 10 data fields (6 on Data Center) and at most 1,000 annotations per report, so the
  adapter truncates by severity and links the full report.
