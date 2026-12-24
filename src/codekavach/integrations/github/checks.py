"""Check runs with annotations.

Owning epic: E34.

Each feature degrades on its own: a missing permission (403/404) returns a ``skipped`` result with a
reason instead of failing the run.
"""

from collections.abc import Sequence
from typing import Any, Final

from codekavach.core.coverage import without_rules_sentence
from codekavach.integrations.github.findings import SEVERITIES, FindingView
from codekavach.integrations.github.transport import GitHubClient, GitHubError

ANNOTATION_BATCH: Final = 50
MAX_ANNOTATIONS: Final = 500
CHECK_NAME: Final = "CodeKavach"
_LEVEL: Final = {"critical": "failure", "high": "failure", "medium": "warning"}


def _annotation(finding: FindingView) -> dict[str, Any]:
    return {
        "path": finding.path or "unknown",
        "start_line": finding.start_line,
        "end_line": max(finding.start_line, finding.end_line),
        "annotation_level": _LEVEL.get(finding.severity, "notice"),
        "title": f"[{finding.severity.upper()}] {finding.title}"[:255],
        "message": (finding.remediation or finding.description or finding.title)[:60000],
    }


def conclusion_for(
    findings: Sequence[FindingView],
    fail_on: str = "high",
    failed_stages: Sequence[str] = (),
    unread: int = 0,
) -> str:
    """``failure`` when an open finding reaches ``fail_on``, else ``success``.

    A finding that the base of the change already had does not count, as in the gate of a scan.

    ``none`` switches the gate off, as ``scan.fail_on`` does for a scan. A scan with a failed stage
    is a failure whatever the gate says: its findings may be few because it looked for less. So is
    one with ``unread`` source files of the change, which the caller leaves at 0 when the settings
    of the scan do not count them.
    """
    if failed_stages or unread:
        return "failure"
    if fail_on == "none":
        return "success"
    floor = SEVERITIES.index(fail_on)
    return "failure" if any(f.counts and f.rank >= floor for f in findings) else "success"


def create_failed_check(
    client: GitHubClient, repo: str, head_sha: str, summary: str, *, details_url: str | None = None
) -> dict[str, Any]:
    """A check run for a commit whose review did not finish: never a missing or a green one."""
    body = {
        "name": CHECK_NAME, "head_sha": head_sha, "status": "completed", "conclusion": "failure",
        "output": {"title": "The review did not finish", "summary": summary},
        **({"details_url": details_url} if details_url else {}),
    }  # fmt: skip
    run = client.request("POST", f"/repos/{repo}/check-runs", json=body).json()
    return {"skipped": False, "id": run["id"], "annotations": 0}


def create_check_run(
    client: GitHubClient,
    repo: str,
    head_sha: str,
    findings: Sequence[FindingView],
    *,
    fail_on: str = "high",
    failed_stages: Sequence[str] = (),
    annotate: Sequence[FindingView] | None = None,
    conclusion: str | None = None,
    unread: int = 0,
    without_rules: Sequence[tuple[str, int]] = (),
    details_url: str | None = None,
) -> dict[str, Any]:
    """Create a completed check run and attach annotations in batches of 50.

    In the scan of a change only what the change introduced or exposed is annotated; the summary
    counts what existed before and what is suppressed or in the baseline. ``annotate`` names the
    findings to annotate when the others are shown elsewhere, and ``conclusion`` replaces the one
    of the gate. ``details_url`` is where the check's "Details" leads.
    """
    active = sorted((f for f in findings if f.counts), key=lambda f: -f.rank)
    chosen = active if annotate is None else annotate
    annotations = [_annotation(f) for f in chosen[:MAX_ANNOTATIONS]]
    summary = f"{len(active)} open finding(s)."
    if existing := sum(f.is_open for f in findings) - len(active):
        summary += f" {existing} more existed before this change and do not count."
    if settled := sum(f.status == "suppressed" for f in findings):
        summary += f" {settled} suppressed or known from the baseline, listed in the report."
    if failed_stages:
        summary += f" The scan is incomplete: {', '.join(failed_stages)} failed."
    if unread:
        summary += (
            f" {unread} source file(s) of this change could not be read or parsed, so nothing was "
            "looked for in them."
        )
    if uncovered := without_rules_sentence(without_rules):
        summary += f" {uncovered}"
    output = {"title": "CodeKavach security review", "summary": summary}
    body: dict[str, Any] = {
        "name": CHECK_NAME,
        "head_sha": head_sha,
        "status": "completed",
        "conclusion": conclusion or conclusion_for(findings, fail_on, failed_stages, unread),
        "output": {**output, "annotations": annotations[:ANNOTATION_BATCH]},
        **({"details_url": details_url} if details_url else {}),
    }
    try:
        run = client.request("POST", f"/repos/{repo}/check-runs", json=body).json()
        for start in range(ANNOTATION_BATCH, len(annotations), ANNOTATION_BATCH):
            batch = annotations[start : start + ANNOTATION_BATCH]
            client.request(
                "PATCH",
                f"/repos/{repo}/check-runs/{run['id']}",
                json={"output": {**output, "annotations": batch}},
            )
    except GitHubError as error:
        if error.status in (403, 404):
            return {"skipped": True, "reason": "checks need a GitHub App or Actions token"}
        raise
    return {"skipped": False, "id": run["id"], "annotations": len(annotations)}
