"""GitHub sync entry points: ``run_github_sync`` (CLI back end) and ``sync_findings`` (server).

Owning epic: E34.

Both reach ``sync_scan``, which turns findings into idempotent issues (and, optionally, draft
advisories, a parent issue per audit and Projects v2 items) in the client's repository. The order
of a run is fixed so that the privacy checks come before any write:

1. read the repository and refuse a public one unless ``public_repo_ack`` is set;
2. render every item and plan the transitions (a dry run stops here and returns the preview,
   including the first rendered body, so the privacy review happens before anything is written);
3. write item by item, each through the secret and protected-term guard, recording each outcome
   in the resumable state so an interrupted or rate-limited run continues where it stopped.

Outbound GitHub calls are not LLM egress; they honour ``offline`` and are documented in
``docs/reference/cli-network-behaviour.md``.
"""

import datetime as dt
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, TypedDict

from codekavach.core.log import get_logger
from codekavach.integrations.github import issues as issue_sync
from codekavach.integrations.github.advisories import sync_advisories
from codekavach.integrations.github.findings import FindingView, normalize_all, scan_findings
from codekavach.integrations.github.projects import sync_board
from codekavach.integrations.github.render import (
    DetailLevel,
    IssueContent,
    Visibility,
    audit_key,
    parse_marker,
    render_parent,
)
from codekavach.integrations.github.state import SyncState, load_state
from codekavach.integrations.github.transport import DEFAULT_API_URL, GitHubClient, GitHubError

_LOG = get_logger(__name__)
_REF_PREFIXES: Final = ("env:", "file:", "keyring:")
VERIFY_SAMPLE: Final = 3
PUBLIC_REFUSED: Final = "public_repo_unacknowledged"


class SyncReport(TypedDict, total=False):
    """What a run did or would do. ``skipped_reasons`` uses closed-vocabulary codes."""

    repo: str
    dry_run: bool
    status: str  # complete | partial | refused
    created: int
    updated: int
    reopened: int
    closed: int
    skipped: int
    skipped_reasons: dict[str, int]
    items: list[dict[str, Any]]
    board: dict[str, Any] | None
    advisories: dict[str, Any] | None
    parent: dict[str, Any] | None
    rate_limit: dict[str, int]
    resume_token: str | None
    requests_made: int
    preview: dict[str, Any] | None
    notes: list[str]


@dataclass
class SyncOptions:
    """Every knob of one run; defaults match ``[integrations.github]``."""

    prefix: str = "codekavach"
    min_severity: str = "medium"
    group_below: str = "low"
    close_resolved: bool = True
    max_issues: int | None = None
    detail: DetailLevel = "full"
    public_repo_ack: bool = False
    parent_issue: bool = False
    advisory_mode: bool = False
    project_owner: str | None = None
    project_number: int | None = None
    attestation: str = ""
    protected: Sequence[str] = field(default_factory=tuple)
    # False when the scan read only part of the project: an absent finding may still exist there.
    complete: bool = True


def resolve_token(token: str | None) -> str | None:
    """A literal token, or the value behind an ``env:``/``file:``/``keyring:`` reference."""
    if not token:
        return None
    if token.startswith(_REF_PREFIXES):
        from codekavach.config.keys import resolve_secret  # noqa: PLC0415

        return resolve_secret(token).get_secret_value()
    return token


def repo_visibility(client: GitHubClient, repo: str) -> Visibility:
    """``public``, ``private`` or ``internal`` from the repository read."""
    data = client.get_json(f"/repos/{repo}")
    visibility = str(data.get("visibility") or ("private" if data.get("private") else "public"))
    return visibility if visibility in ("public", "private", "internal") else "private"  # type: ignore[return-value]


def _reasons(actions: Iterable[issue_sync.IssueAction]) -> dict[str, int]:
    out: dict[str, int] = {}
    for act in actions:
        if act.action == "skip":
            out[act.reason] = out.get(act.reason, 0) + 1
    return out


def _trust_state(
    client: GitHubClient | None,
    repo: str,
    state: SyncState,
    existing: dict[str, dict[str, Any]],
    items: Sequence[IssueContent],
) -> None:
    """Fold what the state says was written into ``existing`` after checking a sample of three.

    The listing is the truth; the state covers an issue the listing does not show yet. If any
    sampled issue is missing or carries another marker, the whole state is distrusted.
    """
    hashes = {i.key: i.content_hash for i in items}
    written = {**state.created, **state.updated, **state.reopened}
    missing = {k: n for k, n in written.items() if k not in existing and n}
    if not missing:
        return
    if client is not None:
        for key, number in list(missing.items())[:VERIFY_SAMPLE]:
            try:
                issue = client.get_json(f"/repos/{repo}/issues/{number}")
            except GitHubError:
                issue = {}
            if parse_marker(issue.get("body") or "") != key:
                for stale in missing:
                    state.forget(stale)
                return
    for key, number in missing.items():
        existing[key] = {
            "number": number,
            "state": "open",
            "title": "",
            "body": f"<!-- codekavach-content: {hashes.get(key, '')} -->",
        }


def _parent(
    client: GitHubClient,
    repo: str,
    scan_id: str,
    *,
    options: SyncOptions,
    findings: Sequence[FindingView],
    existing: Mapping[str, Mapping[str, Any]],
    children: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    counts: dict[str, int] = {}
    for f in findings:
        if f.is_open:
            counts[f.severity] = counts.get(f.severity, 0) + 1
    content = render_parent(scan_id, counts, prefix=options.prefix, attestation=options.attestation)
    current = existing.get(audit_key(scan_id))
    if current is None:
        parent = client.request(
            "POST", f"/repos/{repo}/issues",
            json={"title": content.title, "body": content.body, "labels": list(content.labels)},
        ).json()  # fmt: skip
    else:
        parent = dict(current)
    attached = 0
    downgraded = False
    for child in children:
        if not child.get("id") or child.get("status") == "done":
            continue
        try:
            client.request(
                "POST", f"/repos/{repo}/issues/{parent['number']}/sub_issues",
                json={"sub_issue_id": child["id"]}, ok=(422,),
            )  # fmt: skip
            attached += 1
        except GitHubError as error:
            if error.status not in (403, 404, 410):
                raise
            downgraded = True
            break
    if downgraded:
        _LOG.warning("github.sub_issues_unavailable", extra={"fallback": "label_and_references"})
        numbers = [int(c["number"]) for c in children if c.get("status") != "done"]
        linked = render_parent(
            scan_id, counts, prefix=options.prefix, attestation=options.attestation,
            children=numbers,
        )  # fmt: skip
        client.request(
            "PATCH", f"/repos/{repo}/issues/{parent['number']}",
            json={"title": linked.title, "body": linked.body},
        )  # fmt: skip
    return {"number": parent["number"], "attached": attached, "downgraded": downgraded}


@dataclass
class _Planned:
    items: list[IssueContent]
    reported: set[str]
    plan: issue_sync.IssuePlan
    existing: dict[str, dict[str, Any]]
    state: SyncState
    advisories: dict[str, Any] | None = None


def _refused(
    repo: str, dry_run: bool, count: int, notes: list[str], client: GitHubClient | None
) -> SyncReport:
    notes.append(
        f"{repo} is public: nothing was written; set integrations.github.public_repo_ack "
        '(and consider detail_level = "minimal") to raise issues there'
    )
    return {
        "repo": repo, "dry_run": dry_run, "status": "refused", "created": 0, "updated": 0,
        "reopened": 0, "closed": 0, "skipped": count, "skipped_reasons": {PUBLIC_REFUSED: count},
        "items": [], "board": None, "advisories": None, "parent": None, "resume_token": None,
        "rate_limit": dict(client.rate_limit) if client else {},
        "requests_made": client.requests_made if client else 0, "preview": None, "notes": notes,
    }  # fmt: skip


def _plan(
    findings: Sequence[FindingView],
    *,
    scan_id: str,
    repo: str,
    client: GitHubClient | None,
    dry_run: bool,
    options: SyncOptions,
    visibility: Visibility,
    state_dir: Path | None,
    notes: list[str],
) -> _Planned:
    audit = scan_id if options.parent_issue else None
    items, reported, skipped = issue_sync.build_items(
        findings, min_severity=options.min_severity, group_below=options.group_below,
        prefix=options.prefix, scan_id=scan_id, detail=options.detail, visibility=visibility,
        audit=audit,
    )  # fmt: skip
    advisories: dict[str, Any] | None = None
    if options.advisory_mode and client is not None:

        def guarded(item: IssueContent) -> str | None:
            return issue_sync.guard_content(item, options.protected)

        outcome = sync_advisories(client, repo, items, dry_run=dry_run, guard=guarded)
        advisories = {"created": outcome.created, "updated": outcome.updated}
        if outcome.reason:
            advisories["fallback"] = outcome.reason
            notes.append("advisory mode needs the repository security advisories permission")
        else:
            reported |= {i.key for i in items} - {i.key for i in outcome.fallback}
        items = list(outcome.fallback)
    existing: dict[str, dict[str, Any]] = {}
    if client is not None:
        existing = issue_sync.fetch_existing(client, repo, options.prefix)
    state = load_state(state_dir, scan_id, repo)
    _trust_state(client, repo, state, existing, items)
    if options.parent_issue:
        reported.add(audit_key(scan_id))
    plan = issue_sync.plan_issues(
        items, existing, reported=reported,
        close_resolved=options.close_resolved and options.complete,
        max_issues=options.max_issues, skipped=skipped,
    )  # fmt: skip
    return _Planned(items, reported, plan, existing, state, advisories)


def _preview(planned: _Planned, options: SyncOptions, scan_id: str) -> dict[str, Any]:
    writes = {a.key for a in planned.plan.actions if a.action in ("create", "update", "reopen")}
    first = next((i for i in planned.items if i.key in writes), None)
    planned_requests = planned.plan.requests()
    if options.parent_issue and audit_key(scan_id) not in planned.existing:
        planned_requests += 1
    return {"requests_planned": planned_requests, "first_body": first.body if first else None}


def _apply(
    client: GitHubClient,
    planned: _Planned,
    findings: Sequence[FindingView],
    *,
    scan_id: str,
    repo: str,
    options: SyncOptions,
    board: bool,
    today: dt.date | None,
    notes: list[str],
) -> tuple[str, dict[str, Any] | None, dict[str, Any] | None]:
    """Write the plan; returns the status, the parent result and the board result."""
    to_write = {a.key for a in planned.plan.actions if a.action != "skip"}
    writing = [i for i in planned.items if i.key in to_write]
    result = issue_sync.ApplyResult()
    state = planned.state
    state.runs += 1

    def done(act: issue_sync.IssueAction) -> None:
        state.record(act.action, act.key, act.number, act.reason)

    try:
        if writing:
            labels = issue_sync.wanted_labels(writing, options.prefix)
            issue_sync.ensure_labels(client, repo, labels)
        issue_sync.apply_plan(
            client, repo, planned.plan, planned.items, scan_id=scan_id,
            protected=options.protected, on_done=done, result=result,
        )  # fmt: skip
    except GitHubError as error:
        if error.code != "gh_rate_limited":
            raise
        notes.append("GitHub's rate limit was reached: run the same command again to resume")
        return "partial", None, None
    parent: dict[str, Any] | None = None
    board_result: dict[str, Any] | None = None
    if options.parent_issue:
        try:
            parent = _parent(
                client, repo, scan_id, options=options, findings=findings,
                existing=planned.existing, children=result.touched,
            )  # fmt: skip
        except GitHubError as error:
            notes.append(f"parent issue skipped: {error.code}")
    if board and options.project_owner and options.project_number and result.touched:
        try:
            board_result = sync_board(
                client, options.project_owner, options.project_number, result.touched, today=today
            )
        except GitHubError as error:
            notes.append(f"project board skipped: {error.code}")
    return "complete", parent, board_result


def sync_scan(
    findings: Sequence[FindingView],
    *,
    scan_id: str,
    repo: str,
    client: GitHubClient | None,
    dry_run: bool,
    options: SyncOptions,
    state_dir: Path | None = None,
    board: bool = True,
    offline: bool = False,
    today: dt.date | None = None,
) -> SyncReport:
    """Plan and (unless ``dry_run``) apply one sync; ``client`` is ``None`` without a token.

    Raises:
        GitHubError: a write failed for a reason other than the rate limit, or a real run has
            no token.
    """
    notes: list[str] = []
    if offline and client is not None:
        notes.append("offline: existing issues were not read")
    elif client is None:
        notes.append("no token: assuming the repository has no CodeKavach issues yet")
    reader = client if client is not None and not offline else None
    visibility: Visibility = repo_visibility(reader, repo) if reader is not None else "private"
    if visibility == "public" and not options.public_repo_ack:
        return _refused(repo, dry_run, len(findings), notes, client)
    if options.close_resolved and not options.complete:
        notes.append("no issue was closed: the scan covers only part of the project")
    planned = _plan(
        findings, scan_id=scan_id, repo=repo, client=reader, dry_run=dry_run, options=options,
        visibility=visibility, state_dir=state_dir, notes=notes,
    )  # fmt: skip
    status, parent, board_result, preview = "complete", None, None, None
    if dry_run:
        preview = _preview(planned, options, scan_id)
    else:
        if client is None:
            raise GitHubError("a real sync needs a token", code="gh_token_missing")
        status, parent, board_result = _apply(
            client, planned, findings, scan_id=scan_id, repo=repo, options=options,
            board=board, today=today, notes=notes,
        )  # fmt: skip
    plan = planned.plan
    return {
        "repo": repo,
        "dry_run": dry_run,
        "status": status,
        "created": plan.count("create"),
        "updated": plan.count("update"),
        "reopened": plan.count("reopen"),
        "closed": plan.count("close"),
        "skipped": plan.count("skip"),
        "skipped_reasons": _reasons(plan.actions),
        "items": [a.as_dict() for a in plan.actions],
        "board": board_result,
        "advisories": planned.advisories,
        "parent": parent,
        "rate_limit": dict(client.rate_limit) if client else {},
        "resume_token": planned.state.resume_token if status == "partial" else None,
        "requests_made": client.requests_made if client else 0,
        "preview": preview,
        "notes": notes,
    }


def sync_findings(
    scan: Any,
    repo: str,
    token: str | None,
    dry_run: bool = True,
    *,
    api_url: str = DEFAULT_API_URL,
    prefix: str = "codekavach",
    min_severity: str = "medium",
    close_resolved: bool = True,
    max_issues: int | None = None,
    project_owner: str | None = None,
    project_number: int | None = None,
    offline: bool = False,
    state_path: Path | None = None,
    client: GitHubClient | None = None,
    options: SyncOptions | None = None,
) -> SyncReport:
    """Create, update and close one issue per finding of ``scan`` in ``repo`` (server path).

    ``scan`` is a scan object with ``findings``, a ``{"findings": [...]}`` mapping or a list.
    ``token`` is a token or a reference (``env:GITHUB_TOKEN``). ``state_path`` is the state
    directory under which the resumable state is kept.

    Raises:
        GitHubError: a GitHub call failed after retries.
    """
    findings = normalize_all(scan_findings(scan))
    opts = options or SyncOptions(
        prefix=prefix, min_severity=min_severity, close_resolved=close_resolved,
        max_issues=max_issues, project_owner=project_owner, project_number=project_number,
    )  # fmt: skip
    owned = client is None
    secret = resolve_token(token) if owned else None
    api = client or GitHubClient(secret, api_url=api_url, offline=offline)
    try:
        return sync_scan(
            findings,
            scan_id=str(
                getattr(scan, "id", "") or (scan.get("id", "") if isinstance(scan, Mapping) else "")
            ),
            repo=repo,
            client=api if (api.has_token or not owned) else None,
            dry_run=dry_run,
            options=opts,
            state_dir=state_path,
            offline=offline,
        )
    finally:
        if owned:
            api.close()


def _project(
    gh: Any, repo: str, project: str | int | None, board: bool
) -> tuple[str | None, int | None]:
    if not board:
        return None, None
    owner = gh.project_owner or repo.split("/", maxsplit=1)[0]
    if project is not None and str(project):
        text = str(project).rstrip("/")
        number = int(text) if text.isdigit() else int(text.rsplit("/", 1)[-1])
        return owner, number
    if gh.project_number:
        return owner, int(gh.project_number)
    return None, None


def run_github_sync(
    scan: Any,
    settings: Any,
    *,
    repo: str | None,
    project: str | int | None,
    issues: bool,
    board: bool,
    dry_run: bool,
    max_issues: int | None = None,
    target: Path | None = None,
    offline: bool = False,
    protected_terms: Callable[[], Iterable[str]] | None = None,
    client: GitHubClient | None = None,
    today: dt.date | None = None,
) -> SyncReport:
    """Back end of ``codekavach sync github`` (the E05-27 seam).

    ``scan`` is a stored scan id, ``latest`` or a scan object. ``protected_terms`` supplies the
    values that must never reach the repository (detected secrets, listed terms); the guard
    checks every rendered item against them before it is written.
    """
    from codekavach.cli.errors import UsageError  # noqa: PLC0415

    gh = settings.integrations.github
    if not repo:
        raise UsageError("no repository: pass --repo OWNER/NAME", code="repo_missing")
    if isinstance(scan, str):
        from codekavach.config.paths import project_root_for, repository_root_for  # noqa: PLC0415
        from codekavach.integrations.store import ScanNotFoundError, load_scan  # noqa: PLC0415

        directory = target or Path.cwd()
        top = repository_root_for(directory) or project_root_for(directory)
        try:
            stored = load_scan(directory, settings, scan, paths_from=top)
        except ScanNotFoundError as error:
            raise UsageError(str(error), code="scan_not_found") from None
        raw, scan_id, state_dir = stored.findings, stored.scan_id, stored.state_dir
        complete = stored.complete
    else:
        raw, scan_id, state_dir = scan_findings(scan), str(getattr(scan, "id", "scan")), None
        complete = True
    owner, number = _project(gh, repo, project, board)
    token = str(gh.token) if gh.token else "env:GITHUB_TOKEN"
    resolved: str | None = None
    if client is None:
        try:
            resolved = resolve_token(token)
        except Exception:  # noqa: BLE001 - a missing token is fine for a dry run
            if not dry_run:
                raise UsageError(
                    "no GitHub token: set GITHUB_TOKEN or integrations.github.token",
                    code="token_missing",
                ) from None
    if not issues:
        return {"repo": repo, "dry_run": dry_run, "status": "complete", "created": 0,
                "updated": 0, "closed": 0, "items": [], "notes": ["--no-issues"]}  # fmt: skip
    level = getattr(settings.privacy, "level", "")
    options = SyncOptions(
        prefix=gh.labels_prefix,
        min_severity=gh.min_severity_for_issues.value,
        group_below=gh.group_below.value,
        close_resolved=gh.close_resolved,
        complete=complete,
        max_issues=max_issues or gh.max_issues_per_run,
        detail=gh.detail_level,
        public_repo_ack=gh.public_repo_ack,
        parent_issue=gh.parent_issue,
        advisory_mode=gh.advisory_mode,
        project_owner=owner,
        project_number=number,
        attestation=(
            f"Prepared by CodeKavach at privacy level {getattr(level, 'value', level)}; the "
            "internal report carries the full privacy attestation."
            if level
            else ""
        ),
        protected=tuple(protected_terms()) if protected_terms else (),
    )
    owned = client is None
    api = client or GitHubClient(resolved, api_url=str(gh.api_url), offline=offline)
    try:
        return sync_scan(
            normalize_all(raw),
            scan_id=scan_id,
            repo=repo,
            client=api if api.has_token or not owned else None,
            dry_run=dry_run,
            options=options,
            state_dir=state_dir,
            board=board,
            offline=offline,
            today=today,
        )
    except GitHubError as error:
        raise UsageError(str(error), code="github_error") from None
    finally:
        if owned:
            api.close()
