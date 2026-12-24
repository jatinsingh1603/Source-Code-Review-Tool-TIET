"""Routes ``/findings``: the paged list, detail, triage (status, assignee, comment), history, views.

Owning epic: E32.

Triage is server state: the finding JSON the pipeline produced is kept as it was, and the status,
assignee and an append-only history of changes and comments are stored beside it. A change marks
the scan's reports stale so the next download re-renders them with the new statuses.

``GET /findings`` is the paged, filtered list across the latest scan of every project (or one
scan); ``/views`` stores a user's named filter sets and counts what each one matches. The detail
adds the derived fields of ``codekavach.server.insights``: baseline state, merged engines, SLA due
date, the model runs and the attack scenario and secure example the LLM tasks wrote.
"""

from collections.abc import Iterable
from datetime import date
from pathlib import Path
from typing import Any, Final

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from codekavach.server import audit
from codekavach.server.accounts import assignable_users
from codekavach.server.auth.dependencies import (
    Principal,
    SessionDep,
    StateDep,
    client_of,
    require,
)
from codekavach.server.db.engine import as_utc
from codekavach.server.db.models import (
    FindingEvent,
    FindingRow,
    Membership,
    Project,
    SavedView,
    ScanRow,
    utcnow,
)
from codekavach.server.db.tenancy import may_see, visible
from codekavach.server.decisions import approval_required, needs_approval, status_for
from codekavach.server.errors import ApiError, not_found
from codekavach.server.finding_query import FindingFilters, latest_scan_ids, list_findings
from codekavach.server.insights import (
    also_reported_by,
    baseline_states,
    consensus,
    exploit_scenario,
    llm_runs,
    merged_engines,
    remediation_example,
    review_level,
    sla,
    sla_policy,
    verdict_word,
)
from codekavach.server.rbac import Permission
from codekavach.server.results import finding_detail
from codekavach.server.routers.scans import scan_frameworks
from codekavach.server.schemas import BulkTriage, FindingPatch, ViewCreate
from codekavach.server.state import ServerState, new_id

router = APIRouter(tags=["findings"])
ReadDep = Depends(require(Permission.read))
TriageDep = Depends(require(Permission.finding_triage))
BUILTIN_VIEWS: Final[tuple[tuple[str, str, dict[str, str]], ...]] = (
    ("all", "All findings", {}),
    ("open", "Open", {"status": "open,confirmed"}),
    ("critical-high", "Critical and high", {"severity": "critical,high",
                                            "status": "open,confirmed"}),
    ("mine", "Assigned to me", {"assignee": "me"}),
    ("llm-confirmed", "Confirmed by the LLM", {"verdict": "vulnerable"}),
    ("new", "New since the baseline", {"baseline_state": "new"}),
    ("change", "Part of the change", {"change": "introduced,exposed,unknown"}),
    ("suppressed", "Suppressed", {"status": "suppressed,accepted_risk,false_positive"}),
)  # fmt: skip


def event_json(event: FindingEvent) -> dict[str, Any]:
    """The JSON of one history entry."""
    return {
        "id": event.id,
        "at": as_utc(event.at),
        "actor": event.actor,
        "action": event.action,
        "from_status": event.from_status,
        "to_status": event.to_status,
        "assignee": event.assignee,
        "comment": event.comment,
        "reason": event.reason,
    }


def _scope(session: Session, scan_id: str | None, project_id: str | None) -> list[str]:
    if scan_id:
        scan = session.get(ScanRow, scan_id)
        if scan is None or not visible(session, scan):
            raise not_found("scan")
        return [scan_id]
    ids = latest_scan_ids(session)
    if project_id:
        rows = session.scalars(select(ScanRow).where(ScanRow.id.in_(ids)))
        ids = [row.id for row in rows if row.project_id == project_id]
    return ids


@router.get("/findings")
def list_all_findings(
    state: StateDep,
    session: SessionDep,
    scan_id: str | None = None,
    project_id: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    cwe: str | None = None,
    q: str | None = None,
    engine: str | None = None,
    path: str | None = None,
    language: str | None = None,
    verdict: str | None = None,
    level: str | None = None,
    owasp: str | None = None,
    assignee: str | None = None,
    baseline_state: str | None = None,
    baseline: str | None = None,
    change: str | None = None,
    view: str | None = None,
    offset: int = 0,
    limit: int = 50,
    principal: Principal = ReadDep,
) -> dict[str, Any]:
    """Findings of one scan, or of the latest scan of every project: ``{items, total, ...}``.

    ``view`` applies a built-in or saved view first; explicit filters override its values.
    ``change`` keeps findings of a diff scan by what the change did: introduced, exposed, existing
    or unknown.
    """
    given = FindingFilters(
        severity=severity, status=status, cwe=cwe, q=q, engine=engine, path=path,
        language=language, verdict=verdict, level=level, owasp=owasp, assignee=assignee,
        baseline_state=baseline_state, change=change,
    )  # fmt: skip
    values = _view_filters(session, principal, view) if view else {}
    values.update(given.as_dict())
    filters = FindingFilters.from_mapping(values)
    page = list_findings(
        session, _scope(session, scan_id, project_id), filters, settings=state.get_settings(),
        offset=offset, limit=limit, baseline=baseline, me=principal.username,
        frameworks_of=lambda scan: scan_frameworks(state, scan),
    )  # fmt: skip
    page["filters"] = filters.as_dict()
    return page


def _view_filters(session: Session, principal: Principal, view: str) -> dict[str, Any]:
    for key, _name, filters in BUILTIN_VIEWS:
        if key == view:
            return dict(filters)
    row = session.get(SavedView, view)
    if row is None or row.user_id != principal.user_id:
        raise not_found("view")
    return dict(row.filters or {})


def finding_json(
    session: Session, state: ServerState, finding_id: str, principal: Principal | None
) -> dict[str, Any]:
    """Everything about one finding: code, taint path, LLM verdict and runs, risk, SLA."""
    row = session.get(FindingRow, finding_id)
    if row is None or not visible(session, row):
        raise not_found("finding")
    scan = session.get(ScanRow, row.scan_id)
    source = Path(scan.workspace) / "src" if scan is not None and scan.workspace else None
    detail = finding_detail(row, source, scan_frameworks(state, scan))
    data = row.data or {}
    detail["verdict"] = verdict_word(data)
    detail["privacy_level"] = review_level(data) or (scan.privacy_level if scan else None)
    detail.update(sla(row, sla_policy(state.get_settings())))
    if scan is not None:
        project = session.get(Project, scan.project_id)
        detail["scan"] = {
            "id": scan.id,
            "project_id": scan.project_id,
            "project_name": project.name if project else None,
            "privacy_level": scan.privacy_level,
            "provider": scan.provider,
            "model": scan.model,
        }
        base_id, states, _fixed = baseline_states(session, scan, None)
        detail["baseline_scan_id"] = base_id
        detail["baseline_state"] = states.get(row.id, "new" if base_id else None)
        detail["engines"] = merged_engines(row, also_reported_by(scan))
    else:
        detail["baseline_scan_id"] = detail["baseline_state"] = None
        detail["engines"] = merged_engines(row, {})
    detail["merged_from"] = len(detail["engines"])
    ledger: list[dict[str, Any]] = []
    if (
        scan is not None
        and principal is not None
        and principal.can(Permission.ledger_read)
        and scan.status == "completed"
    ):
        ledger = _ledger_for(state, session, scan, data)
    runs = llm_runs(data, ledger)
    llm = detail.get("llm")
    if isinstance(llm, dict):
        llm["runs"] = runs
        llm["consensus"] = consensus(data, runs)
        llm["temperature"] = None
        llm["exploit_scenario"] = exploit_scenario(
            llm.get("impact") or (detail.get("impact_detail") or {}).get("narrative")
        )
        llm["remediation_example"] = remediation_example(llm.get("remediation"))
    detail["exploit_scenario"] = exploit_scenario(
        (detail.get("impact_detail") or {}).get("narrative")
    )
    detail["remediation_example"] = remediation_example(detail.get("remediation"))
    detail["remediation_diff"] = None
    history = session.scalars(
        select(FindingEvent).where(FindingEvent.finding_id == finding_id).order_by(FindingEvent.id)
    )
    detail["history"] = [event_json(event) for event in history]
    return detail


def _ledger_for(
    state: ServerState, session: Session, scan: ScanRow, data: dict[str, Any]
) -> list[dict[str, Any]]:
    """Ledger rows (metadata only) of the finding's candidates."""
    from codekavach.server.routers.scans import finding_map, scan_results  # noqa: PLC0415

    candidates = {str(c) for c in (data.get("provenance") or {}).get("candidate_ids") or []}
    if not candidates:
        return []
    try:
        rows = scan_results(state, scan).ledger_rows(finding_map(session, scan.id))
    except ApiError:
        return []
    return [entry for entry in rows if entry.get("candidate_id") in candidates]


@router.get("/findings/{finding_id}")
def get_finding(
    finding_id: str, state: StateDep, session: SessionDep, principal: Principal = ReadDep
) -> dict[str, Any]:
    """Everything about one finding: code, taint path, LLM verdict, risk, compliance."""
    return finding_json(session, state, finding_id, principal)


# Closing a finding this way hides a reported weakness, so the history must say why.
REASONED_STATUSES: Final = frozenset({"false_positive", "accepted_risk"})


def check_decision(
    status: str | None,
    expires: date | None,
    comment: str | None,
    *,
    reason: str | None = None,
    current: str | None = None,
) -> None:
    """Refuse a false positive or accepted risk without its reason, or a risk without its end.

    ``reason`` is one of the closed list, ``comment`` says it in words; either will do.

    ``current`` is the status the finding has now: sending it again decides nothing new, so it
    needs no reason (and leaves the end date of an accepted risk alone).
    """
    said = bool(reason or (comment or "").strip())
    if reason is not None and status != status_for(reason):
        fits = status_for(reason)
        raise ApiError(400, "reason_does_not_fit",
                       f"the reason {reason} goes with the status {fits}")  # fmt: skip
    if status in REASONED_STATUSES and status != current:
        if not said:
            raise ApiError(400, "reason_required", f"the status {status} needs a reason",
                           hint="send it as reason or comment")  # fmt: skip
        if status == "accepted_risk" and expires is None:
            raise ApiError(400, "expiry_required", "accepting a risk needs the day it ends",
                           hint="send it as risk_expires_on, a date after today")  # fmt: skip
    if expires is None:
        return
    if status != "accepted_risk":
        raise ApiError(400, "expiry_without_acceptance",
                       "an expiry date goes only with the status accepted_risk")  # fmt: skip
    if expires <= utcnow().date():
        raise ApiError(400, "expiry_in_the_past", "the expiry date must be in the future")
    if not said:
        raise ApiError(400, "reason_required", "accepting a risk until a date needs a reason")


def _decides(row: FindingRow, status: str | None, expires: date | None) -> bool:
    """Whether giving ``row`` the status until that day changes what was decided about it."""
    if status is None or (status == row.status == "false_positive" and expires is None):
        return False  # a false positive keeps the end that a second person agreed to
    return (row.status, row.risk_expires_on) != (status, expires)


@router.get("/users/assignable")
def list_assignable(session: SessionDep, principal: Principal = TriageDep) -> list[dict[str, Any]]:
    """The people a finding may be assigned to: user name and display name, nothing else."""
    return [
        {"username": user.username, "display_name": user.full_name or user.username}
        for user in assignable_users(session, principal)
    ]


def _check_assignee(
    session: Session, principal: Principal, name: str | None, rows: Iterable[FindingRow]
) -> None:
    """Refuse an assignee who could not act on the findings (empty means nobody)."""
    if not name:
        return
    named = [user for user in assignable_users(session, principal) if user.username == name]
    if not named:
        raise ApiError(400, "unknown_assignee",
                       "the assignee is not an active reviewer of this organisation",
                       hint="GET /users/assignable lists the user names")  # fmt: skip
    role = session.get_one(Membership, (principal.tenant_id, named[0].id)).role
    for scan_id in {row.scan_id for row in rows}:
        project = session.get_one(Project, session.get_one(ScanRow, scan_id).project_id)
        if not may_see(session, project, named[0].id, role):
            raise ApiError(400, "assignee_not_in_project",
                           "the assignee is not a member of this restricted project",
                           hint="an administrator can add them on the project's page")  # fmt: skip


@router.post("/findings/bulk")
def bulk_triage(
    body: BulkTriage,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = TriageDep,
) -> dict[str, Any]:
    """Give up to 200 findings one status, with a reason, or one assignee; all or nothing.

    An identifier that is unknown or belongs to another tenant fails the whole request with 404
    before anything changes, so a partial triage is never left behind.
    """
    if body.status is None and body.assignee is None:
        raise ApiError(400, "empty_patch", "give a status or an assignee")
    if body.status is not None and not (body.reason or body.comment.strip()):
        raise ApiError(400, "reason_required", "a bulk status change needs a reason",
                       hint="send it as reason or comment")  # fmt: skip
    check_decision(body.status, body.risk_expires_on, body.comment, reason=body.reason)
    ids = list(dict.fromkeys(body.ids))
    rows = {
        row.id: row for row in session.scalars(select(FindingRow).where(FindingRow.id.in_(ids)))
    }
    missing = [fid for fid in ids if fid not in rows or not visible(session, rows[fid])]
    if missing:
        raise ApiError(404, "not_found", f"{len(missing)} of the findings were not found")
    _check_assignee(session, principal, body.assignee, rows.values())
    if body.status in REASONED_STATUSES and needs_approval(
        state, [row for row in rows.values() if _decides(row, body.status, body.risk_expires_on)]
    ):
        raise approval_required()
    changed = 0
    touched: set[str] = set()
    now = utcnow()
    for fid in ids:
        row = rows[fid]
        previous = row.status
        # A finding that is accepted already takes the new end date with the new reason.
        decided = _decides(row, body.status, body.risk_expires_on)
        assigned = body.assignee is not None and body.assignee != (row.assignee or "")
        if not decided and not assigned:
            continue
        if decided and body.status is not None:
            row.status = body.status
            row.risk_expires_on = body.risk_expires_on
        if assigned:
            row.assignee = body.assignee or None
        row.updated_at = now
        session.add(FindingEvent(finding_id=fid, actor=principal.username,
                                 action="status" if decided else "assign",
                                 from_status=previous, to_status=row.status,
                                 assignee=row.assignee, comment=body.comment or None,
                                 reason=body.reason if decided else None),
                    )  # fmt: skip
        if row.status != previous:
            # Reports show the status only, so only a status change makes them stale.
            touched.add(row.scan_id)
        changed += 1
    for scan_id in touched:
        scan = session.get(ScanRow, scan_id)
        if scan is not None:
            scan.triage_updated_at = now
    audit.record(state.db, actor=principal.username,
                 action="finding.bulk_status" if body.status is not None else "finding.bulk_assign",
                 resource=f"{len(ids)} findings", client=client_of(request),
                 detail={"to": body.status, "assignee": body.assignee, "changed": changed,
                         "requested": len(ids)})  # fmt: skip
    return {"requested": len(ids), "changed": changed, "status": body.status,
            "assignee": body.assignee}  # fmt: skip


@router.patch("/findings/{finding_id}")
def patch_finding(
    finding_id: str,
    body: FindingPatch,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = TriageDep,
) -> dict[str, Any]:
    """Change the status or assignee of a finding, or comment on it."""
    row = session.get(FindingRow, finding_id)
    if row is None or not visible(session, row):
        raise not_found("finding")
    if body.status is None and body.comment is None and body.assignee is None:
        raise ApiError(400, "empty_patch", "give a status, an assignee or a comment")
    check_decision(body.status, body.risk_expires_on, body.comment, reason=body.reason,
                   current=row.status)  # fmt: skip
    if body.assignee != row.assignee:
        _check_assignee(session, principal, body.assignee, [row])
    expiry = body.risk_expires_on or (row.risk_expires_on if body.status == row.status else None)
    if (
        body.status in REASONED_STATUSES
        and _decides(row, body.status, expiry)
        and needs_approval(state, [row])
    ):
        raise approval_required()
    previous = row.status
    action = "comment"
    if body.status is not None and body.status != row.status:
        row.status = body.status
        action = "status"
    # Repeating a status without a date keeps the end that was agreed.
    if body.status is not None and expiry != row.risk_expires_on:
        row.risk_expires_on = expiry
        action = "status"
    if body.assignee is not None and body.assignee != (row.assignee or ""):
        row.assignee = body.assignee or None
        action = "status" if action == "status" else "assign"
    if action == "comment" and not (body.comment or "").strip():
        # Nothing changed and nothing was said: no history entry, no stale reports.
        return finding_json(session, state, finding_id, principal)
    row.updated_at = utcnow()
    session.add(
        FindingEvent(
            finding_id=finding_id,
            actor=principal.username,
            action=action,
            from_status=previous,
            to_status=row.status,
            assignee=row.assignee,
            comment=body.comment,
            reason=body.reason if action == "status" else None,
        )
    )
    scan = session.get(ScanRow, row.scan_id)
    if scan is not None and row.status != previous:
        # Reports show the status only, so only a status change makes them stale.
        scan.triage_updated_at = utcnow()
    audit.record(state.db, actor=principal.username, action=f"finding.{action}",
                 resource=finding_id, client=client_of(request),
                 detail={"from": previous, "to": row.status})  # fmt: skip
    session.flush()
    return finding_json(session, state, finding_id, principal)


@router.get("/findings/{finding_id}/history", dependencies=[ReadDep])
def finding_history(finding_id: str, session: SessionDep) -> list[dict[str, Any]]:
    """The triage history and comments of a finding, oldest first."""
    found = session.get(FindingRow, finding_id)
    if found is None or not visible(session, found):
        raise not_found("finding")
    events = session.scalars(
        select(FindingEvent).where(FindingEvent.finding_id == finding_id).order_by(FindingEvent.id)
    )
    return [event_json(event) for event in events]


# --- saved views ----------------------------------------------------------------------------


def _count(
    session: Session, state: ServerState, scope: list[str], filters: dict[str, Any], me: str
) -> int:
    page = list_findings(session, scope, FindingFilters.from_mapping(filters),
                         settings=state.get_settings(), limit=1, me=me)  # fmt: skip
    return int(page["total"])


@router.get("/views")
def list_views(
    state: StateDep,
    session: SessionDep,
    scan_id: str | None = None,
    project_id: str | None = None,
    principal: Principal = ReadDep,
) -> list[dict[str, Any]]:
    """The built-in views and the caller's saved views, each with the number it matches."""
    scope = _scope(session, scan_id, project_id)
    views: list[dict[str, Any]] = [
        {"id": key, "name": name, "filters": filters, "builtin": True, "created_at": None}
        for key, name, filters in BUILTIN_VIEWS
    ]
    saved = session.scalars(
        select(SavedView).where(SavedView.user_id == principal.user_id).order_by(
            SavedView.created_at)
    )  # fmt: skip
    views += [
        {"id": row.id, "name": row.name, "filters": dict(row.filters or {}), "builtin": False,
         "created_at": as_utc(row.created_at)}
        for row in saved
    ]  # fmt: skip
    for item in views:
        item["count"] = _count(session, state, scope, item["filters"], principal.username)
    return views


@router.post("/views", status_code=201)
def create_view(
    body: ViewCreate,
    state: StateDep,
    session: SessionDep,
    principal: Principal = ReadDep,
) -> dict[str, Any]:
    """Save a named set of findings filters for the caller."""
    filters = FindingFilters.from_mapping(body.filters).as_dict()
    row = SavedView(id=new_id("view"), user_id=principal.user_id, name=body.name,
                    filters=filters)  # fmt: skip
    session.add(row)
    session.flush()
    return {
        "id": row.id,
        "name": row.name,
        "filters": filters,
        "builtin": False,
        "created_at": as_utc(row.created_at),
        "count": _count(session, state, latest_scan_ids(session), filters, principal.username),
    }


@router.delete("/views/{view_id}")
def delete_view(
    view_id: str, session: SessionDep, principal: Principal = ReadDep
) -> dict[str, Any]:
    """Delete one of the caller's saved views."""
    row = session.get(SavedView, view_id)
    if row is None or row.user_id != principal.user_id:
        raise not_found("view")
    session.delete(row)
    return {"ok": True}
