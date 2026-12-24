"""Comments on a pull request: the GitHub side of ``integrations.conversation``.

Owning epic: E34.

``publish`` writes a ``PullReport`` to its pull request: comments on the lines of the diff, one
summary comment that is updated in place, and a check run whose annotations show what no comment
does. Whose comment a marker stands in is asked of GitHub (``viewerDidAuthor``), so nobody can take
over a thread by copying a marker. It writes no suggestion block, commit or review decision.

``run_pull_request`` is the back end of ``codekavach sync pull-request``. For a pull request from a
fork the report comes from a job the change itself may have altered. It is then published as such:
the summary says so and the check run is neutral, because it proves nothing.
"""

import hashlib
import re
from collections.abc import Iterator, Sequence
from functools import partial
from pathlib import Path
from typing import Any, Final, TypedDict

from codekavach.core.coverage import without_rules_sentence
from codekavach.core.log import get_logger
from codekavach.integrations.conversation import BACK, Outcome, Plan, Words, carry_out, plan
from codekavach.integrations.github.checks import create_check_run
from codekavach.integrations.github.findings import normalize_all
from codekavach.integrations.github.issues import guard_content
from codekavach.integrations.github.render import (
    MARKER_PREFIX,
    IssueContent,
    md_code,
    md_text,
    parse_marker,
)
from codekavach.integrations.github.sync import (
    confidential_terms,
    github_token,
    repo_visibility,
)
from codekavach.integrations.github.transport import GitHubClient, GitHubError
from codekavach.integrations.pull_report import (
    PullFinding,
    PullReport,
    ReportRefused,
    build_report,
    dump,
    read_report,
)
from codekavach.integrations.tracker import ReviewComment, ReviewThread

_LOG = get_logger(__name__)
MAX_ROWS: Final = 50
_HUNK: Final = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_SETTLED: Final = re.compile(r"\A<!-- codekavach-settled: ([a-z]+) -->")
_SUMMARY: Final = re.compile(r"\A<!-- codekavach-summary: ([0-9a-f]{16}) -->")

_THREADS: Final = """
query($owner: String!, $name: String!, $pull: Int!, $after: String) {
  repository(owner: $owner, name: $name) { pullRequest(number: $pull) {
    reviewThreads(first: 50, after: $after) {
      pageInfo { hasNextPage endCursor }
      nodes {
        id isResolved path
        first: comments(first: 1) { nodes { fullDatabaseId body viewerDidAuthor } }
        last: comments(last: 20) { nodes { body viewerDidAuthor } }
      }
    }
  } }
}
"""
_COMMENTS: Final = """
query($owner: String!, $name: String!, $pull: Int!, $after: String) {
  repository(owner: $owner, name: $name) { pullRequest(number: $pull) {
    comments(first: 100, after: $after) {
      pageInfo { hasNextPage endCursor }
      nodes { fullDatabaseId body viewerDidAuthor }
    }
  } }
}
"""
_RESOLVE: Final = """
mutation($thread: ID!) { resolveReviewThread(input: {threadId: $thread}) { thread { id } } }
"""
_REOPEN: Final = """
mutation($thread: ID!) { unresolveReviewThread(input: {threadId: $thread}) { thread { id } } }
"""

STATES: Final = (
    ("introduced", "Introduced by this change"),
    ("exposed", "Exposed by this change in code it did not touch"),
    ("unknown", "Not compared with the base (these count)"),
    ("existing", "Existed before this change (these do not count)"),
)
WHY_LISTED: Final = {
    "outside": "not on a line of the diff",
    "limit": "over the limit of comments",
    "refused": "GitHub refused the comment",
    "resolved": "its discussion was resolved",
}
SETTLED_TEXT: Final = {
    "gone": "No longer reported at commit `{sha}`.",
    "existing": "At commit `{sha}` the base has this finding too, so it is not one of this change.",
    "suppressed": "Suppressed at commit `{sha}` by an entry that is in effect.",
    "closed": "Closed in CodeKavach at commit `{sha}`.",
    BACK: "Reported again at commit `{sha}`.",
}
FROM_THE_CHANGE: Final = (
    "The run of the pull request itself made this report, and a pull request can alter that run. "
    "Read it as a hint and not as a check that was passed."
)


class PullResult(TypedDict, total=False):
    """What a run did or would do."""

    repo: str
    pull: int
    commit: str
    dry_run: bool
    status: str  # complete | partial | refused | outdated
    gate: str
    created: int
    updated: int
    settled: int
    reopened: int
    summary: str  # created | updated | unchanged | planned | withheld
    items: list[dict[str, Any]]
    withheld: dict[str, int]
    checks: dict[str, Any]
    notes: list[str]


class GitHubReview:
    """The ``ReviewHost`` for one pull request."""

    def __init__(
        self, client: GitHubClient, repo: str, pull: int, head_sha: str, *, scope: str = ""
    ) -> None:
        self._client = client
        self._repo = repo
        self._pull = pull
        self._head = head_sha
        self._scope = scope
        self._files: dict[str, dict[int, str]] | None = None

    def head(self) -> str:
        """The commit the pull request points to now."""
        data = self._client.request("GET", f"/repos/{self._repo}/pulls/{self._pull}").json()
        return str((data.get("head") or {}).get("sha") or "")

    def _nodes(self, query: str, name: str) -> Iterator[dict[str, Any]]:
        owner, _, repository = self._repo.partition("/")
        after: str | None = None
        while True:
            variables = {"owner": owner, "name": repository, "pull": self._pull, "after": after}
            data = self._client.graphql(query, variables)
            pull = (data.get("repository") or {}).get("pullRequest")
            if pull is None:
                raise GitHubError("GitHub does not show this pull request", status=404)
            page = pull[name]
            yield from page["nodes"]
            if not page["pageInfo"]["hasNextPage"]:
                return
            after = page["pageInfo"]["endCursor"]

    def threads(self) -> list[ReviewThread]:
        """The threads whose first comment this token wrote with a marker."""
        found: list[ReviewThread] = []
        for node in self._nodes(_THREADS, "reviewThreads"):
            first = next(iter(node["first"]["nodes"]), None)
            key = parse_marker(first["body"]) if first and first["viewerDidAuthor"] else None
            if first is None or key is None:
                continue
            said = [c["body"] for c in node["last"]["nodes"] if c["viewerDidAuthor"]]
            last = _SETTLED.match(said[-1]) if said else None
            found.append(
                ReviewThread(
                    key=key,
                    comment=str(first["fullDatabaseId"]),
                    thread=str(node["id"]),
                    path=str(node["path"]),
                    body=str(first["body"]),
                    resolved=bool(node["isResolved"]),
                    settled=last is not None and last.group(1) != BACK,
                )
            )
        return found

    def lines(self, path: str) -> dict[int, str]:
        """The new side of the diff of ``path``: the only lines GitHub takes a comment on."""
        if self._files is None:
            listing = self._client.paginate(f"/repos/{self._repo}/pulls/{self._pull}/files")
            self._files = {
                str(item.get("filename")): new_side(str(item.get("patch") or ""))
                for item in listing
            }
        return self._files.get(path, {})

    def add(self, comments: Sequence[ReviewComment]) -> list[ReviewComment]:
        """One review with every comment; when GitHub refuses it, one by one."""
        count = "One finding" if len(comments) == 1 else f"{len(comments)} findings"
        review = {
            "commit_id": self._head,
            "event": "COMMENT",
            "body": f"{count} of this change. The summary comment has the result of the review.",
            "comments": [_payload(comment) for comment in comments],
        }
        address = f"/repos/{self._repo}/pulls/{self._pull}"
        try:
            self._client.request("POST", f"{address}/reviews", json=review)
        except GitHubError as error:
            if error.status != 422:
                raise
        else:
            return []
        refused: list[ReviewComment] = []
        for comment in comments:
            one = {**_payload(comment), "commit_id": self._head}
            answer = self._client.request("POST", f"{address}/comments", json=one, ok=(422,))
            if answer.status_code == 422:
                refused.append(comment)
        return refused

    def edit(self, thread: ReviewThread, body: str) -> None:
        """Replace the text of the first comment."""
        path = f"/repos/{self._repo}/pulls/comments/{thread.comment}"
        self._client.request("PATCH", path, json={"body": body})

    def reply(self, thread: ReviewThread, body: str) -> None:
        """Answer in the thread."""
        path = f"/repos/{self._repo}/pulls/{self._pull}/comments/{thread.comment}/replies"
        self._client.request("POST", path, json={"body": body})

    def resolve(self, thread: ReviewThread, resolved: bool) -> bool:
        """Resolve or reopen; GitHub lets not every token that may comment do it."""
        try:
            self._client.graphql(_RESOLVE if resolved else _REOPEN, {"thread": thread.thread})
        except GitHubError as error:
            if error.code != "gh_http" or error.status not in (200, 403, 404):
                raise
            return False
        return True

    def summarise(self, body: str) -> str:
        """Create the summary comment, or update the one this token wrote before."""
        for node in self._nodes(_COMMENTS, "comments"):
            found = _SUMMARY.match(node["body"]) if node["viewerDidAuthor"] else None
            if found is None or found.group(1) != scope_id(self._scope):
                continue
            if node["body"] == body:
                return "unchanged"
            path = f"/repos/{self._repo}/issues/comments/{node['fullDatabaseId']}"
            self._client.request("PATCH", path, json={"body": body})
            return "updated"
        path = f"/repos/{self._repo}/issues/{self._pull}/comments"
        self._client.request("POST", path, json={"body": body})
        return "created"


def scope_id(directory: str) -> str:
    """The marker of the summary: each scanned directory of a repository has its own."""
    return hashlib.sha256((directory or ".").encode("utf-8", "surrogateescape")).hexdigest()[:16]


def _payload(comment: ReviewComment) -> dict[str, Any]:
    body = {"path": comment.path, "line": comment.line, "side": "RIGHT", "body": comment.body}
    if comment.start is not None:
        body |= {"start_line": comment.start, "start_side": "RIGHT"}
    return body


def new_side(patch: str) -> dict[int, str]:
    """The lines of the new file that a patch shows, by number."""
    shown: dict[int, str] = {}
    number: int | None = None
    for line in patch.split("\n"):
        if header := _HUNK.match(line):
            number = int(header.group(1))
        elif number is not None and line[:1] in ("+", " "):
            shown[number] = line[1:]
            number += 1
    return shown


def _prose(value: str) -> str:
    return md_text(re.sub(r"\n{3,}", "\n\n", value.strip()))


def _cell(value: str) -> str:
    return md_text(" ".join(value.split()))


def render_comment(finding: PullFinding, detail: str) -> str:
    """The first comment of a thread. ``minimal`` leaves out the impact and the remediation."""
    facts = [*finding.cwe]
    if finding.rule_id:
        facts.append(f"rule `{md_code(finding.rule_id)}`")
    if finding.model_contributed:
        facts.append("reviewed by a model")
    said = [
        f"<!-- {MARKER_PREFIX}: {finding.fingerprint} -->",
        f"**[{finding.severity.upper()}] {_cell(finding.title)}**",
        "",
        " - ".join(facts) if facts else f"Severity {finding.severity}",
    ]
    if finding.change == "exposed":
        said += [
            "",
            "The change did not alter these lines. It removed or altered something they rely on.",
        ]
    if detail == "full":
        if finding.impact:
            said += ["", _prose(finding.impact)]
        if finding.remediation:
            said += ["", "**What to do**", "", _prose(finding.remediation)]
    else:
        said += ["", "The impact and the remediation are in the CodeKavach report of this scan."]
    return "\n".join(said)


def render_settled(reason: str, head_sha: str) -> str:
    """The reply that settles a thread or takes it up again."""
    text = SETTLED_TEXT[reason].format(sha=head_sha[:12])
    return f"<!-- codekavach-settled: {reason} -->\n{text}"


def _gate(report: PullReport) -> tuple[str, str]:
    """The result of the gate: one word and one sentence."""
    if report.failed_stages:
        names = ", ".join(f"`{md_code(name)}`" for name in report.failed_stages[:20])
        return "incomplete", f"The scan is incomplete, so findings may be missing. Failed: {names}."
    unmet = [md_text(text) for text in report.failed_checks]
    if report.unread_files:
        unmet.append(
            f"{report.unread_files} source file(s) of this change could not be read or parsed, so "
            "nothing was looked for in them"
        )
    if unmet:
        return "failed", f"{'; '.join(unmet)}."
    views = [finding.view for finding in report.findings]
    failing = [view for view in views if view.fails(report.fail_on)]
    if any(view.mode for view in failing):
        return "failed", "At least one finding that counts is blocked by a gate rule."
    if report.fail_on == "none":
        return "none", "No severity is set that would fail the check."
    if failing:
        return "failed", f"At least one finding that counts is `{report.fail_on}` or worse."
    return "passed", f"No finding that counts is `{report.fail_on}` or worse."


def render_summary(report: PullReport, planned: Plan, *, trusted: bool) -> str:
    """The one comment about the whole review."""
    word, sentence = _gate(report)
    where = f" of `{md_code(report.directory)}`" if report.directory else ""
    said = [
        f"<!-- codekavach-summary: {scope_id(report.directory or '')} -->",
        "### CodeKavach security review",
        "",
        f"Commit `{report.head_sha[:12]}`{where}. **Gate: {word}.** {sentence}",
        "",
    ]
    if not trusted:
        said += [FROM_THE_CHANGE, ""]
    if report.compared:
        said += ["| Open findings | Number |", "| --- | --- |"]
        said += [f"| {label} | {report.count(state)} |" for state, label in STATES]
    else:
        count = sum(finding.view.is_open for finding in report.findings)
        said.append(
            f"The scan has {count} open finding(s) and was not compared with a base, so it does "
            "not say which of them are of this change. None is commented on."
        )
    if watched := sum(f.view.is_open and f.mode == "monitor" for f in report.findings):
        said += ["", f"{watched} open finding(s) are only monitored and listed in the report."]
    said += ["", *_rows(planned)]
    if report.suppressions_attempted:
        said.append(
            f"- **Suppressions:** {report.suppressions_attempted} finding(s) are named by an entry "
            "that this change adds or that is not allowed. They still count."
        )
    for reason, count in sorted(planned.withheld.items()):
        said.append(f"- {count} finding(s) are not shown here, because their text did not pass the "
                    f"guard for secrets and confidential terms (`{reason}`).")  # fmt: skip
    if uncovered := without_rules_sentence(report.without_rules):
        said.append(f"- **Not covered:** {md_text(uncovered)}")
    said.append(_privacy(report))
    said += ["", f"Scan `{report.scan_id}`. CodeKavach reports findings and does not change code."]
    return "\n".join(said)


def _rows(planned: Plan) -> list[str]:
    if not planned.listed:
        return []
    rows = ["| Severity | Finding without an open comment | Location | Why |"]
    rows.append("| --- | --- | --- | --- |")
    for finding, why in planned.listed[:MAX_ROWS]:
        place = md_code(f"{finding.path}:{finding.start_line}").replace("|", "/")
        title = _cell(finding.title)
        rows.append(f"| {finding.severity} | {title} | `{place}` | {WHY_LISTED[why]} |")
    if len(planned.listed) > MAX_ROWS:
        rows += ["", f"{len(planned.listed) - MAX_ROWS} more are in the report."]
    return [*rows, ""]


def _privacy(report: PullReport) -> str:
    said = f"- **Privacy:** level {report.privacy_level}. "
    if report.ledger == "broken":
        return said + (
            "The egress ledger did not pass its check, so this comment cannot say what was sent to "
            "a model."
        )
    return said + (
        f"{report.payloads_sent} payload(s) sent to a model and {report.payloads_blocked} blocked. "
        "The chain of the egress ledger is intact."
    )


def publish(
    report: PullReport,
    client: GitHubClient | None,
    *,
    dry_run: bool,
    max_comments: int,
    checks: bool = True,
    trusted: bool = True,
    protected: Sequence[str] = (),
    details_url: str | None = None,
) -> PullResult:
    """Write ``report`` to its pull request, or say what would be written.

    Nothing is written when the pull request has a newer commit than the report. A rate limit ends
    the run as ``partial``; the same call continues it, because every step looks first at what is
    there.
    """

    def refuse(finding: PullFinding, body: str) -> str | None:
        text = f"{body}\n{finding.path}"
        return guard_content(IssueContent(finding.fingerprint, "", text, (), ""), protected)

    words = Words(
        comment=lambda finding: render_comment(finding, report.detail),
        settled=lambda reason: render_settled(reason, report.head_sha),
        refuse=refuse,
    )
    result: PullResult = {
        "repo": report.repository, "pull": report.pull, "commit": report.head_sha,
        "dry_run": dry_run, "status": "complete", "gate": _gate(report)[0], "created": 0,
        "updated": 0, "settled": 0, "reopened": 0, "summary": "planned", "items": [],
        "withheld": {}, "checks": {}, "notes": [],
    }  # fmt: skip
    scope = report.directory or ""
    host = (
        GitHubReview(client, report.repository, report.pull, report.head_sha, scope=scope)
        if client is not None
        else None
    )
    if host is not None and host.head() != report.head_sha:
        result["status"] = "outdated"
        result["summary"] = "unchanged"
        result["notes"].append(
            "the pull request has another commit by now, so nothing was written; "
            "the run for that commit reports on it"
        )
        return result
    planned = plan(report, host.threads() if host else (), host, words, max_comments=max_comments)
    result["withheld"] = planned.withheld
    result["items"] = _items(planned)
    if dry_run or host is None or client is None:
        result |= {
            "created": len(planned.new), "updated": len(planned.edits),
            "settled": len(planned.settle), "reopened": len(planned.reopen),
        }  # fmt: skip
        return result
    try:
        done = carry_out(planned, host, words)
        result["items"] = _items(planned) or result["items"]
        _finish(report, client, host, planned, done, result=result, trusted=trusted, checks=checks,
                protected=protected, details_url=details_url)  # fmt: skip
    except GitHubError as error:
        if error.code != "gh_rate_limited":
            raise
        result["status"] = "partial"
        result["notes"].append(
            "GitHub's rate limit was reached: run the same command again to continue"
        )
    return result


def _finish(
    report: PullReport,
    client: GitHubClient,
    host: GitHubReview,
    planned: Plan,
    done: Outcome,
    *,
    result: PullResult,
    trusted: bool,
    checks: bool,
    protected: Sequence[str],
    details_url: str | None,
) -> None:
    """The check run and the summary, which say how the comments went."""
    result |= {
        "created": done.created, "updated": done.updated, "settled": done.settled,
        "reopened": done.reopened,
    }  # fmt: skip
    if done.unresolved:
        result["notes"].append(
            f"{done.unresolved} thread(s) got a reply but could not be resolved or reopened: "
            "GitHub lets this token comment only"
        )
    if checks:
        check = create_check_run(
            client, report.repository, report.head_sha, [f.view for f in report.findings],
            fail_on=report.fail_on, failed_stages=report.failed_stages,
            failed_checks=report.failed_checks,
            annotate=[f.view for f, why in planned.listed if why != "resolved"],
            conclusion=None if trusted else "neutral",
            unread=report.unread_files, without_rules=report.without_rules,
            details_url=details_url,
        )  # fmt: skip
        result["checks"] = check
        if check.get("skipped"):
            result["notes"].append(f"no check run: {check['reason']}")
    body = render_summary(report, planned, trusted=trusted)
    if guard_content(IssueContent("summary", "", body, (), ""), protected) is not None:
        # The rows passed the guard one by one, so it is the name of the directory.
        result["summary"] = "withheld"
        result["notes"].append("the summary did not pass the guard for secrets and terms")
        return
    result["summary"] = host.summarise(body)


def _items(planned: Plan) -> list[dict[str, Any]]:
    def row(action: str, finding: PullFinding, why: str = "") -> dict[str, Any]:
        return {
            "action": action, "severity": finding.severity, "title": md_text(finding.title),
            "path": finding.path, "line": finding.start_line, **({"reason": why} if why else {}),
        }  # fmt: skip

    return [
        *(row("comment", finding) for finding, _ in planned.new),
        *(
            {"action": "update", "path": thread.path, "thread": thread.comment}
            for thread, _ in planned.edits
        ),
        *(
            {"action": "settle", "path": thread.path, "thread": thread.comment, "reason": reason}
            for thread, reason in planned.settle
        ),
        *(row("list", finding, WHY_LISTED[why]) for finding, why in planned.listed),
    ]


def run_pull_request(
    *,
    settings: Any,
    target: Path,
    scan: str,
    repo: str | None,
    pull: int | None,
    commit: str,
    dry_run: bool,
    checks: bool | None = None,
    export: Path | None = None,
    report_file: Path | None = None,
    offline: bool = False,
    client: GitHubClient | None = None,
) -> PullResult:
    """Back end of ``codekavach sync pull-request``.

    With ``export`` the report is written to that file and GitHub is not asked. With
    ``report_file`` the report comes from such a file, else from the stored scan ``scan``.

    Raises:
        UsageError: the integration is off, something is missing or refused, or GitHub failed.
    """
    from codekavach.cli.errors import UsageError  # noqa: PLC0415

    gh = settings.integrations.github
    if not repo:
        raise UsageError("no repository: pass --repo OWNER/NAME", code="repo_missing")
    make = partial(_from_scan, settings, target=target, scan=scan, repo=repo, pull=pull,
                   commit=commit)  # fmt: skip
    api = None
    try:
        if export is not None:
            # The file goes to an artefact, and nobody asked who may read those.
            kept = make(detail="full" if gh.review_detail == "full" else "minimal")
            export.write_text(dump(kept), encoding="utf-8")
            return _nothing_sent(repo, commit, "exported", f"the report is in {export}")
        api = _client(gh, writes=not dry_run, offline=offline, client=client)
        visibility = repo_visibility(api, repo) if api is not None else "private"
        if visibility == "public" and not gh.public_repo_ack:
            return _nothing_sent(
                repo, commit, "refused",
                f"{repo} is public: nothing was written; set integrations.github.public_repo_ack "
                "to comment there",
            )  # fmt: skip
        detail = gh.review_detail
        if detail == "auto":
            detail = "minimal" if visibility == "public" else gh.detail_level
        report = (
            make(detail=detail)
            if report_file is None
            else read_report(report_file, repository=repo, head_sha=commit)
        )
        if detail == "minimal":
            bare = [f.evolve(impact="", remediation="") for f in report.findings]
            report = report.evolve(detail="minimal", findings=bare)
        result = publish(
            report,
            api,
            dry_run=dry_run,
            max_comments=gh.max_review_comments,
            checks=gh.checks if checks is None else checks,
            trusted=report_file is None,
            protected=confidential_terms(settings, target) if visibility == "public" else (),
        )
    except ReportRefused as error:
        raise UsageError(str(error), code="report_refused") from None
    except GitHubError as error:
        raise UsageError(str(error), code="github_error") from None
    except OSError as error:
        raise UsageError(
            f"the report cannot be written: {error.strerror}", code="report_not_written"
        ) from None
    finally:
        if api is not None and client is None:
            api.close()
    if api is None:
        result["notes"].append("GitHub was not read: comments that exist are not known")
    return result


def _nothing_sent(repo: str, commit: str, status: str, note: str) -> PullResult:
    return {
        "repo": repo, "commit": commit, "dry_run": True, "status": status, "items": [],
        "notes": [note],
    }  # fmt: skip


def _client(
    gh: Any, *, writes: bool, offline: bool, client: GitHubClient | None
) -> GitHubClient | None:
    """The client of the run; ``None`` when a preview has to do without GitHub."""
    from codekavach.cli.errors import UsageError  # noqa: PLC0415

    if writes and not gh.enabled:
        raise UsageError(
            "the GitHub integration is switched off, so nothing is written",
            code="github_disabled",
            hint="set integrations.github.enabled = true in your user configuration, or "
            "CODEKAVACH_INTEGRATIONS__GITHUB__ENABLED=true for one run",
        )
    if offline or not gh.enabled:
        return None
    if client is not None:
        return client
    token = github_token(gh)
    if token is None and writes:
        raise UsageError(
            "no GitHub token: set GITHUB_TOKEN or integrations.github.token", code="token_missing"
        )
    return GitHubClient(token, api_url=str(gh.api_url)) if token is not None else None


def _from_scan(
    settings: Any, *, target: Path, scan: str, repo: str, pull: int | None, commit: str, detail: str
) -> PullReport:
    """The report of a stored scan, with paths from the top of the repository."""
    from codekavach.cli.errors import UsageError  # noqa: PLC0415
    from codekavach.config.paths import (  # noqa: PLC0415
        project_root_for,
        repository_root_for,
        subdirectory_of,
    )
    from codekavach.integrations.store import ScanNotFoundError, load_scan  # noqa: PLC0415

    if pull is None:
        raise UsageError("no pull request: pass --pull NUMBER", code="pull_missing")
    top = repository_root_for(target) or project_root_for(target)
    try:
        stored = load_scan(target, settings, scan, paths_from=top)
    except ScanNotFoundError as error:
        raise UsageError(str(error), code="scan_not_found") from None
    scanned = project_root_for(target) / (stored.subdirectory or ".")
    inner = scanned if scanned.resolve().is_relative_to(target.resolve()) else target
    return build_report(
        stored,
        normalize_all(stored.findings),
        settings=settings,
        repository=repo,
        pull=pull,
        head_sha=commit,
        root=top,
        directory=subdirectory_of(inner, top),
        detail="full" if detail == "full" else "minimal",
    )
