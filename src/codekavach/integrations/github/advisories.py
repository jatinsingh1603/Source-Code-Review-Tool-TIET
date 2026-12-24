"""Draft repository security advisories for critical and high findings (``advisory_mode``).

Owning epic: E34.

An ordinary issue in a private repository is readable by everyone with read access; a draft
repository security advisory is readable only by the repository's administrators and the
collaborators added to it. A client with a broad read audience can therefore ask for critical
and high findings as draft advisories and the rest as issues. Creating and listing advisories
needs the "Repository security advisories: write" permission (or a classic token with ``repo``);
without it the sync falls back to issues and logs the reason once. Drafts are never published:
publishing an advisory is the maintainers' decision.
"""

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Final

from codekavach.core.log import get_logger
from codekavach.integrations.github.findings import FindingView
from codekavach.integrations.github.issues import adopt_earlier
from codekavach.integrations.github.render import IssueContent, parse_content_hash, parse_marker
from codekavach.integrations.github.transport import GitHubClient, GitHubError

_LOG = get_logger(__name__)
ADVISORY_SEVERITIES: Final = ("critical", "high")
UNAVAILABLE: Final = "advisory_permission_missing"


@dataclass
class AdvisoryResult:
    """What the advisory pass did, and which items still need an issue."""

    created: int = 0
    updated: int = 0
    fallback: list[IssueContent] = field(default_factory=list)
    reason: str = ""


def _existing(client: GitHubClient, repo: str) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for item in client.paginate(f"/repos/{repo}/security-advisories", state="draft", per_page=100):
        key = parse_marker(item.get("description") or "")
        if key:
            found.setdefault(key, item)
    return found


def _payload(item: IssueContent) -> dict[str, Any]:
    cwe_ids = [c.upper() for c in item.cwe if c.upper().startswith("CWE-")]
    return {
        "summary": item.title[:1024],
        "description": item.body,
        "severity": item.severity if item.severity in ADVISORY_SEVERITIES else "medium",
        "cwe_ids": cwe_ids,
        "vulnerabilities": [{"package": {"ecosystem": "other", "name": "source"}}],
    }


def sync_advisories(
    client: GitHubClient,
    repo: str,
    items: Sequence[IssueContent],
    *,
    dry_run: bool,
    guard: Any = None,
    findings: Sequence[FindingView] = (),
) -> AdvisoryResult:
    """Raise each critical or high item as a draft advisory; return the rest for issues.

    ``guard`` is ``issues.guard_content`` bound to the protected terms; an item it refuses is
    neither written as an advisory nor handed to the issue path. ``findings`` are what the items
    were rendered from, so that an advisory of an older version is recognised.
    """
    result = AdvisoryResult()
    eligible = [i for i in items if i.severity in ADVISORY_SEVERITIES]
    result.fallback = [i for i in items if i.severity not in ADVISORY_SEVERITIES]
    if not eligible:
        return result
    try:
        existing = _existing(client, repo)
        adopt_earlier(findings, existing, text="description")
    except GitHubError as error:
        if error.status not in (403, 404):
            raise
        _LOG.warning("github.advisory_fallback", extra={"reason": UNAVAILABLE})
        result.reason = UNAVAILABLE
        result.fallback = list(items)
        return result
    for item in eligible:
        if guard is not None and guard(item):
            continue
        current = existing.get(item.key)
        if current is not None and parse_content_hash(current.get("description") or "") == (
            item.content_hash
        ):
            continue
        if dry_run:
            result.updated += current is not None
            result.created += current is None
            continue
        if current is None:
            client.request("POST", f"/repos/{repo}/security-advisories", json=_payload(item))
            result.created += 1
        else:
            client.request(
                "PATCH",
                f"/repos/{repo}/security-advisories/{current['ghsa_id']}",
                json={k: v for k, v in _payload(item).items() if k != "vulnerabilities"},
            )
            result.updated += 1
    return result
