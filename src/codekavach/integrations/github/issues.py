"""Issue synchronisation: one issue per finding (or per CWE below the grouping threshold).

Owning epic: E34.

Identity is the hidden fingerprint marker that opens every body (``render.parse_marker``), and a
second marker at the end holds a hash of the rendered content, so an unchanged finding costs no
write. The transitions are: present and no issue, create; present and open with changed content,
update; present and closed, reopen with a regression comment; absent and open (with
``close_resolved``), close with a comment naming the scan; anything else, no request at all.

Before every write the rendered title, body and labels pass ``guard_content``: a residual secret
pattern or a protected term (four characters or more, found with the term-search helper of the
ledger check) aborts that item with a recorded reason instead of writing a redacted version.
"""

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from codekavach.core.log import get_logger
from codekavach.integrations.github.findings import _SECRET, SEVERITIES, FindingView
from codekavach.integrations.github.render import (
    DetailLevel,
    IssueContent,
    Visibility,
    md_code,
    md_text,
    parse_content_hash,
    parse_marker,
    render_group,
    render_issue,
)
from codekavach.integrations.github.transport import GitHubClient, GitHubError
from codekavach.integrations.tracker import TrackerCapabilities, TrackerItem

__all__ = [
    "IssueAction",
    "IssuePlan",
    "adopt_earlier",
    "build_items",
    "ensure_labels",
    "fetch_existing",
    "find_by_marker",
    "guard_content",
    "md_code",
    "md_text",
    "plan_issues",
]

_LOG = get_logger(__name__)
COLOURS: Final = {
    "critical": "b60205",
    "high": "d93f0b",
    "medium": "fbca04",
    "low": "0e8a16",
    "info": "c5def5",
}
TOOL_COLOUR: Final = "5319e7"
OTHER_COLOUR: Final = "ededed"
# What each action costs in content-creating requests (comments count; reads do not).
REQUEST_COST: Final = {"create": 1, "update": 1, "reopen": 2, "close": 2, "skip": 0}


@dataclass
class IssueAction:
    """One planned or performed change."""

    action: str  # create | update | reopen | close | skip
    fingerprint: str
    title: str
    severity: str
    number: int | None = None
    url: str | None = None
    reason: str = ""

    @property
    def key(self) -> str:
        """The marker the action is about (a fingerprint, or a group or audit key)."""
        return self.fingerprint

    def as_dict(self) -> dict[str, Any]:
        """JSON-friendly form."""
        return {k: v for k, v in self.__dict__.items() if v not in (None, "")}


@dataclass
class IssuePlan:
    """The planned actions for a run."""

    actions: list[IssueAction] = field(default_factory=list)

    def count(self, name: str) -> int:
        """How many actions of kind ``name``."""
        return sum(1 for a in self.actions if a.action == name)

    def requests(self) -> int:
        """Content-creating requests the plan would make."""
        return sum(REQUEST_COST[a.action] for a in self.actions)


def _floor(severity: str) -> int:
    return SEVERITIES.index(severity) if severity in SEVERITIES else 0


def build_items(
    findings: Sequence[FindingView],
    *,
    min_severity: str = "medium",
    group_below: str = "low",
    prefix: str = "codekavach",
    scan_id: str = "",
    detail: DetailLevel = "full",
    visibility: Visibility = "private",
    audit: str | None = None,
) -> tuple[list[IssueContent], set[str], list[IssueAction]]:
    """Render what should exist: the items, every key still reported, and the threshold skips.

    A finding below ``min_severity`` gets no issue but still counts as reported, so its old
    issue is not closed. Neither is that of a finding a gate rule only monitors. A finding at or
    above the floor and below ``group_below`` joins the one grouped issue of its first CWE.
    """
    floor, group = _floor(min_severity), _floor(group_below)
    items: list[IssueContent] = []
    reported: set[str] = set()
    skipped: list[IssueAction] = []
    grouped: dict[str, list[FindingView]] = {}
    for finding in sorted(findings, key=lambda f: (-f.rank, f.fingerprint)):
        if not finding.is_open:
            continue
        reported.add(finding.fingerprint)
        if finding.mode == "monitor":
            skipped.append(
                IssueAction(
                    "skip", finding.fingerprint, md_text(finding.title), finding.severity,
                    reason="monitored",
                )
            )  # fmt: skip
        elif finding.rank < floor:
            skipped.append(
                IssueAction(
                    "skip", finding.fingerprint, md_text(finding.title), finding.severity,
                    reason="below_threshold",
                )
            )  # fmt: skip
        elif finding.rank < group:
            grouped.setdefault(finding.cwe[0] if finding.cwe else "CWE-unknown", []).append(finding)
        else:
            items.append(
                render_issue(
                    finding, detail=detail, repo_visibility=visibility, prefix=prefix,
                    scan_id=scan_id, audit=audit,
                )
            )  # fmt: skip
    for cwe, members in sorted(grouped.items()):
        content = render_group(
            cwe, members, prefix=prefix, scan_id=scan_id, detail=detail, audit=audit
        )
        items.append(content)
        reported.add(content.key)
    return items, reported, skipped


def fetch_existing(client: GitHubClient, repo: str, prefix: str) -> dict[str, dict[str, Any]]:
    """Existing CodeKavach issues of ``repo`` by marker, open and closed, from the label listing.

    One paged listing (served from the entity-tag cache on a re-run) replaces one search per
    finding, which is what keeps an unchanged re-sync within its request budget.
    """
    found: dict[str, dict[str, Any]] = {}
    for item in client.paginate(f"/repos/{repo}/issues", state="all", labels=prefix, per_page=100):
        if "pull_request" in item:
            continue
        key = parse_marker(item.get("body") or "")
        if key:
            found.setdefault(key, item)
    return found


def adopt_earlier(
    findings: Sequence[FindingView], existing: dict[str, dict[str, Any]], *, text: str = "body"
) -> None:
    """File each issue an older version wrote for one of ``findings`` under its fingerprint now.

    Older versions computed the fingerprint from the scanned directory, so a scan of another
    directory would open a second issue. An issue is taken over only when it names the finding's
    file, because two files of different directories can share an earlier fingerprint.
    """
    for finding in findings:
        if finding.fingerprint in existing or not finding.path:
            continue
        named = re.compile(rf"(?<![\w./-]){re.escape(md_code(finding.path))}(?![\w/-])")
        for earlier in finding.earlier_fingerprints:
            issue = existing.get(earlier)
            if issue is not None and named.search(str(issue.get(text) or "")):
                existing[finding.fingerprint] = existing.pop(earlier)
                break


def find_by_marker(client: GitHubClient, repo: str, key: str) -> dict[str, Any] | None:
    """One issue by marker: the search API first, then the issue listing as a fallback."""
    query = f'repo:{repo} is:issue in:body "{key}"'
    try:
        result = client.get_json("/search/issues", q=query, per_page=5)
        for item in result.get("items", ()):
            if parse_marker(item.get("body") or "") == key:
                return dict(item)
    except GitHubError as error:
        _LOG.info("github.search_unavailable", extra={"code": error.code})
    for item in client.paginate(f"/repos/{repo}/issues", state="all", per_page=100):
        if "pull_request" not in item and parse_marker(item.get("body") or "") == key:
            return dict(item)
    return None


def plan_issues(
    items: Sequence[IssueContent],
    existing: Mapping[str, Mapping[str, Any]],
    *,
    reported: set[str] | None = None,
    close_resolved: bool = True,
    max_issues: int | None = None,
    skipped: Sequence[IssueAction] = (),
) -> IssuePlan:
    """Decide what to create, update, reopen or close; pure, so a dry run can print it."""
    plan = IssuePlan(actions=list(skipped))
    budget = max_issues if max_issues is not None else 10**9
    still = {i.key for i in items} | (reported or set())
    for item in items:
        issue = existing.get(item.key)
        number = int(issue["number"]) if issue else None
        url = issue.get("html_url") if issue else None
        if issue is not None and issue.get("state") == "open":
            if parse_content_hash(issue.get("body") or "") == item.content_hash:
                continue
            kind, reason = "update", "content_changed"
        elif issue is not None:
            kind, reason = "reopen", "regression"
        else:
            kind, reason = "create", "new_finding"
        if budget <= 0:
            plan.actions.append(
                IssueAction(
                    "skip", item.key, item.title, item.severity, number, url, "max_issues_reached"
                )
            )
            continue
        budget -= 1
        plan.actions.append(
            IssueAction(kind, item.key, item.title, item.severity, number, url, reason)
        )
    if close_resolved:
        for key, issue in existing.items():
            if key not in still and issue.get("state") == "open":
                plan.actions.append(
                    IssueAction(
                        "close", key, str(issue.get("title", "")), "", int(issue["number"]),
                        issue.get("html_url"), "no_longer_reported",
                    )
                )  # fmt: skip
    return plan


def _secret_hits(text: str) -> bool:
    return any(m.group(0) != "[REDACTED]" for m in _SECRET.finditer(text))


def guard_content(content: IssueContent, protected: Sequence[str] = ()) -> str | None:
    """A reason code when the rendered item must not be written, else ``None``.

    ``guard_secret_detected``: a secret pattern survived masking. ``guard_protected_term``: a
    protected value (a detected secret of the scan, a listed term) of four characters or more
    occurs, found with the same helper ``codekavach audit --check-terms`` uses on the ledger.
    """
    text = "\n".join((content.title, content.body, *content.labels))
    if _secret_hits(text):
        return "guard_secret_detected"
    terms = [t for t in dict.fromkeys(protected) if len(t) >= 4]
    if terms:
        from codekavach.cli.term_check import Term, search_payloads  # noqa: PLC0415

        listed = [Term(terms_file="<sync>", line=n, text=t) for n, t in enumerate(terms, 1)]
        if search_payloads(listed, [(content.key, text)], ignore_case=True):
            return "guard_protected_term"
    return None


def wanted_labels(items: Iterable[IssueContent], prefix: str) -> dict[str, str]:
    """Every label the items carry, with its colour from the fixed table."""
    wanted: dict[str, str] = {prefix: TOOL_COLOUR}
    for item in items:
        for label in item.labels:
            severity = label.rsplit(":", 1)[-1]
            colour = COLOURS.get(severity, OTHER_COLOUR) if ":severity:" in label else OTHER_COLOUR
            wanted.setdefault(label, colour)
    return wanted


def ensure_labels(client: GitHubClient, repo: str, labels: Mapping[str, str]) -> None:
    """Create each missing label once; an existing one (422) is left alone, colour included."""
    for name, colour in labels.items():
        try:
            client.request(
                "POST", f"/repos/{repo}/labels", json={"name": name, "color": colour}, ok=(422,)
            )
        except GitHubError as error:
            if error.status not in (403, 404):
                raise


@dataclass
class ApplyResult:
    """What a run wrote."""

    touched: list[dict[str, Any]] = field(default_factory=list)
    guarded: dict[str, str] = field(default_factory=dict)


def apply_plan(
    client: GitHubClient,
    repo: str,
    plan: IssuePlan,
    items: Sequence[IssueContent],
    *,
    scan_id: str = "",
    protected: Sequence[str] = (),
    on_done: Callable[[IssueAction], None] | None = None,
    result: ApplyResult | None = None,
) -> ApplyResult:
    """Perform the plan in order; ``on_done`` sees each finished action (the resumable state).

    Raises:
        GitHubError: a write failed after retries; finished actions were already reported.
    """
    by_key = {i.key: i for i in items}
    result = result if result is not None else ApplyResult()
    scan = f" in scan {scan_id}" if scan_id else ""
    for act in plan.actions:
        item = by_key.get(act.key)
        if act.action != "skip" and item is not None:
            reason = guard_content(item, protected)
            if reason:
                act.action, act.reason = "skip", reason
                result.guarded[act.key] = reason
        if act.action == "create" and item:
            issue = client.request(
                "POST", f"/repos/{repo}/issues",
                json={"title": item.title, "body": item.body, "labels": list(item.labels)},
            ).json()  # fmt: skip
            act.number, act.url = int(issue["number"]), issue.get("html_url")
            result.touched.append(_touched(issue, item, "todo"))
        elif act.action in ("update", "reopen") and item and act.number:
            payload: dict[str, Any] = {
                "title": item.title, "body": item.body, "labels": list(item.labels),
            }  # fmt: skip
            if act.action == "reopen":
                payload["state"] = "open"
            issue = client.request(
                "PATCH", f"/repos/{repo}/issues/{act.number}", json=payload
            ).json()
            if act.action == "reopen":
                client.request(
                    "POST", f"/repos/{repo}/issues/{act.number}/comments",
                    json={"body": f"CodeKavach: the finding was reported again{scan}, so this "
                          "issue is reopened as a regression."},
                )  # fmt: skip
            result.touched.append(_touched(issue, item, "todo"))
        elif act.action == "close" and act.number:
            client.request(
                "POST", f"/repos/{repo}/issues/{act.number}/comments",
                json={"body": f"CodeKavach: the finding is no longer reported{scan}; closing."},
            )  # fmt: skip
            issue = client.request(
                "PATCH", f"/repos/{repo}/issues/{act.number}",
                json={"state": "closed", "state_reason": "completed"},
            ).json()  # fmt: skip
            result.touched.append(
                {"number": act.number, "node_id": issue.get("node_id"), "id": issue.get("id"),
                 "fingerprint": act.key, "severity": act.severity, "cwe": [], "status": "done"}
            )  # fmt: skip
        if on_done:
            on_done(act)
    return result


def _touched(issue: Mapping[str, Any], item: IssueContent, status: str) -> dict[str, Any]:
    return {
        "number": int(issue["number"]),
        "node_id": issue.get("node_id"),
        "id": issue.get("id"),
        "fingerprint": item.key,
        "severity": item.severity,
        "cwe": list(item.cwe),
        "status": status,
    }


def _item(issue: Mapping[str, Any]) -> TrackerItem:
    body = issue.get("body") or ""
    return TrackerItem(
        number=int(issue["number"]),
        key=parse_marker(body),
        state=str(issue.get("state", "open")),
        content_hash=parse_content_hash(body),
        url=issue.get("html_url"),
        node_id=issue.get("node_id"),
        item_id=issue.get("id"),
    )


class GitHubTracker:
    """The ``TrackerAdapter`` for GitHub issues and Projects v2."""

    id = "github"
    capabilities = TrackerCapabilities(
        labels=True, board=True, sub_items=True, confidential_items=True
    )

    def __init__(
        self, client: GitHubClient, repo: str, *, project: tuple[str, int] | None = None
    ) -> None:
        self._client = client
        self._repo = repo
        self._project = project

    def find_by_marker(self, key: str) -> TrackerItem | None:
        """The issue whose marker is ``key``."""
        issue = find_by_marker(self._client, self._repo, key)
        return _item(issue) if issue else None

    def create_item(self, title: str, body: str, labels: Sequence[str]) -> TrackerItem:
        """Create an issue."""
        issue = self._client.request(
            "POST", f"/repos/{self._repo}/issues",
            json={"title": title, "body": body, "labels": list(labels)},
        ).json()  # fmt: skip
        return _item(issue)

    def update_item(self, item: TrackerItem, title: str, body: str, labels: Sequence[str]) -> None:
        """Replace the title, body and labels."""
        self._client.request(
            "PATCH", f"/repos/{self._repo}/issues/{item.number}",
            json={"title": title, "body": body, "labels": list(labels)},
        )  # fmt: skip

    def close_item(self, item: TrackerItem, comment: str) -> None:
        """Comment, then close as completed."""
        self._client.request(
            "POST", f"/repos/{self._repo}/issues/{item.number}/comments", json={"body": comment}
        )
        self._client.request(
            "PATCH", f"/repos/{self._repo}/issues/{item.number}",
            json={"state": "closed", "state_reason": "completed"},
        )  # fmt: skip

    def reopen_item(self, item: TrackerItem, comment: str) -> None:
        """Reopen, then comment."""
        self._client.request(
            "PATCH", f"/repos/{self._repo}/issues/{item.number}", json={"state": "open"}
        )
        self._client.request(
            "POST", f"/repos/{self._repo}/issues/{item.number}/comments", json={"body": comment}
        )

    def ensure_labels(self, labels: Mapping[str, str]) -> None:
        """Create missing labels."""
        ensure_labels(self._client, self._repo, labels)

    def board_sync(self, items: Sequence[Mapping[str, Any]]) -> Mapping[str, Any]:
        """Place the issues on the configured Projects v2 board."""
        from codekavach.integrations.github.projects import sync_board  # noqa: PLC0415

        if self._project is None:
            return {"added": 0, "fields_set": 0, "skipped": ["board_not_configured"]}
        return sync_board(self._client, self._project[0], self._project[1], items)
