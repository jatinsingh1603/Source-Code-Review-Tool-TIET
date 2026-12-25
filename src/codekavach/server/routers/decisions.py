"""Routes for the decisions of the team: propose, answer, withdraw, export, and the rule table.

Owning epic: E32 (ADR-0047).

Whoever may triage findings may propose. An answer needs ``finding:approve``, another person than
the author, and somebody who is signed in: a personal API token can be in the hands of a script or
of an assistant, and no model may approve what its own review is measured by.
"""

from collections import Counter
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from codekavach.server import audit, decisions
from codekavach.server.auth.dependencies import (
    Principal,
    SessionDep,
    StateDep,
    client_of,
    require,
)
from codekavach.server.auth.tokens import API_TOKEN_PREFIX
from codekavach.server.db.models import (
    FindingEvent,
    FindingRow,
    Project,
    ScanRow,
    TeamDecisionRow,
    utcnow,
)
from codekavach.server.db.tenancy import visible, where_visible
from codekavach.server.errors import ApiError, not_found
from codekavach.server.insights import whole_project
from codekavach.server.rbac import Permission
from codekavach.server.results import ScanPaths
from codekavach.server.schemas import DecisionAnswer, DecisionBody
from codekavach.server.state import ServerState, new_id

router = APIRouter(tags=["findings"])
ReadDep = Depends(require(Permission.read))
TriageDep = Depends(require(Permission.finding_triage))
ApproveDep = Depends(require(Permission.finding_approve))
StateName = Literal["proposed", "approved", "rejected", "withdrawn", "expired"]


def _decision(session: Session, decision_id: str) -> TeamDecisionRow:
    """The decision, locked until the request ends, so that two people cannot answer it at once."""
    query = select(TeamDecisionRow).where(TeamDecisionRow.id == decision_id).with_for_update()
    row = session.scalars(query).first()
    if row is None or not visible(session, row):
        raise not_found("decision")
    return row


def _event(row: TeamDecisionRow, principal: Principal, action: str, comment: str) -> FindingEvent:
    return FindingEvent(
        finding_id=row.finding_id,
        actor=principal.username,
        action=action,
        comment=f"{decisions.as_scope(row)} ({row.id}). {comment}".strip(),
        reason=row.reason,
    )


def _record(
    state: ServerState, request: Request, principal: Principal, row: TeamDecisionRow, action: str
) -> None:
    audit.record(state.db, actor=principal.username, action=f"decision.{action}",
                 resource=row.id, client=client_of(request),
                 detail={"project": row.project_id, "finding": row.finding_id, "kind": row.kind,
                         "reason": row.reason, "cwe": row.cwe, "author": row.author,
                         "expires": row.expires_on.isoformat()})  # fmt: skip


def _whole_rule(finding: FindingRow) -> str:
    """The full name of the finding's first rule; the column holds the start of a long one."""
    engines = (finding.data.get("provenance") or {}).get("engines") or []
    return str(engines[0].get("rule_id") or "") if engines else finding.rule_id


def _known_file(scan: ScanRow, name: str) -> bool:
    """Whether the scanned code has the file; true when that code is no longer kept."""
    if not scan.workspace:
        return True
    source = ScanPaths(Path(scan.workspace)).source.resolve()
    try:
        path = (source / name).resolve()
        return not source.is_dir() or (path.is_relative_to(source) and path.is_file())
    except (OSError, ValueError):  # a name no file can have: a NUL character, or too long
        return False


@router.post("/findings/{finding_id}/decisions", status_code=201)
def propose(
    finding_id: str,
    body: DecisionBody,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = TriageDep,
) -> dict[str, Any]:
    """Propose a decision about a finding, or about its rule or a function of the project.

    It has no effect until another person approves it.
    """
    finding = session.get(FindingRow, finding_id)
    if finding is None or not visible(session, finding):
        raise not_found("finding")
    scan = session.get_one(ScanRow, finding.scan_id)
    known = [int(number) for number in finding.data.get("cwe") or []]
    cwe = body.cwe or (known[0] if known else None)
    if cwe is None or cwe not in known:
        raise ApiError(400, "flaw_type_unknown", "a decision is about a flaw type of the finding",
                       hint=f"one of {', '.join(map(str, known))}" if known else None)  # fmt: skip
    if decisions.status_for(body.reason) == "accepted_risk" and body.kind in {"sanitiser", "guard"}:
        raise ApiError(400, "reason_does_not_fit",
                       "an accepted risk does not make a function a protection")  # fmt: skip
    if body.function_file is not None and not _known_file(scan, body.function_file):
        raise ApiError(400, "file_unknown", "the scanned code has no such file",
                       hint="give the path from the project root")  # fmt: skip
    row = TeamDecisionRow(
        id=new_id("dec"),
        project_id=scan.project_id,
        tenant_id=scan.tenant_id,
        finding_id=finding.id,
        finding_rule=finding.rule_id,
        kind=body.kind,
        reason=body.reason,
        note=body.note,
        cwe=cwe,
        fingerprint=finding.fingerprint if body.kind == "finding" else None,
        rule=_whole_rule(finding) if body.kind == "rule" else None,
        path=body.path,
        function=body.function,
        function_file=body.function_file,
        state="proposed",
        author_id=principal.user_id,
        author=principal.username,
        expires_on=body.expires_on,
    )
    decisions.check(row)
    session.add(row)
    session.add(_event(row, principal, "proposed", body.note))
    session.flush()
    _record(state, request, principal, row, "propose")
    return decisions.decision_json(row)


@router.get("/decisions", dependencies=[ReadDep])
def list_decisions(
    session: SessionDep,
    project_id: str | None = None,
    finding_id: str | None = None,
    state: StateName | None = None,
) -> list[dict[str, Any]]:
    """The decisions of the organisation's projects, newest first, at most 500."""
    query = where_visible(session, select(TeamDecisionRow), TeamDecisionRow)
    if project_id is not None:
        query = query.where(TeamDecisionRow.project_id == project_id)
    if finding_id is not None:
        query = query.where(TeamDecisionRow.finding_id == finding_id)
    today = utcnow().date()
    if state is not None:
        kept = "approved" if state == "expired" else state
        query = query.where(TeamDecisionRow.state == kept)
    if state == "expired":
        query = query.where(TeamDecisionRow.expires_on < today)
    elif state == "approved":
        query = query.where(TeamDecisionRow.expires_on >= today)
    query = query.order_by(TeamDecisionRow.created_at.desc(), TeamDecisionRow.id).limit(500)
    return [decisions.decision_json(row) for row in session.scalars(query)]


def _answerable(
    state: ServerState, request: Request, principal: Principal, row: TeamDecisionRow
) -> None:
    """Refuse an answer by the author or by an API token, kept in the audit log, and a second."""
    refused = None
    if principal.token.startswith(API_TOKEN_PREFIX):
        refused = ApiError(403, "sign_in_required", "a proposal is answered by a person who is "
                           "signed in, not with an API token")  # fmt: skip
    elif row.author_id == principal.user_id or row.author == principal.username:
        refused = ApiError(403, "self_approval",
                           "another person than its author answers a proposal")  # fmt: skip
    if refused is not None:
        audit.record(state.db, actor=principal.username, action="decision.answer",
                     resource=row.id, outcome="denied", client=client_of(request),
                     detail={"code": refused.code})  # fmt: skip
        raise refused
    if row.state != "proposed":
        raise ApiError(409, "already_decided", f"the decision is {row.state}")


@router.post("/decisions/{decision_id}/approve")
def approve(
    decision_id: str,
    body: DecisionAnswer,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = ApproveDep,
) -> dict[str, Any]:
    """Agree with another person's proposal: it applies from the next scan until it ends.

    One about a single finding also closes that finding at once.
    """
    row = _decision(session, decision_id)
    _answerable(state, request, principal, row)
    row.state, row.decided_by, row.decided_at = "approved", principal.username, utcnow()
    row.answer = body.comment or None
    decisions.check(row)  # time has passed since it was proposed
    session.add(_event(row, principal, "approved", body.comment))
    decisions.dismiss(session, row, actor=principal.username)
    session.flush()
    _record(state, request, principal, row, "approve")
    return decisions.decision_json(row)


@router.post("/decisions/{decision_id}/reject")
def reject(
    decision_id: str,
    body: DecisionAnswer,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = ApproveDep,
) -> dict[str, Any]:
    """Refuse another person's proposal, with the reason."""
    row = _decision(session, decision_id)
    _answerable(state, request, principal, row)
    if not body.comment:
        raise ApiError(400, "reason_required", "say why, as comment")
    row.state, row.decided_by, row.decided_at = "rejected", principal.username, utcnow()
    row.answer = body.comment
    session.add(_event(row, principal, "rejected", body.comment))
    session.flush()
    _record(state, request, principal, row, "reject")
    return decisions.decision_json(row)


@router.post("/decisions/{decision_id}/withdraw")
def withdraw(
    decision_id: str,
    body: DecisionAnswer,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = TriageDep,
) -> dict[str, Any]:
    """End a proposal or an approved decision: its author, or anybody who may approve.

    That only makes findings stricter, so it needs no second person.
    """
    row = _decision(session, decision_id)
    if row.author_id != principal.user_id and not principal.can(Permission.finding_approve):
        raise ApiError(403, "not_the_author", "its author or an approver can withdraw a decision")
    if row.state not in {"proposed", "approved"}:
        raise ApiError(409, "already_decided", f"the decision is {row.state}")
    if row.state == "approved":
        decisions.reopen(session, row, actor=principal.username)
    row.state = "withdrawn"
    session.add(_event(row, principal, "withdrawn", body.comment))
    session.flush()
    _record(state, request, principal, row, "withdraw")
    return decisions.decision_json(row)


def _project(session: Session, project_id: str) -> Project:
    project = session.get(Project, project_id)
    if project is None or not visible(session, project):
        raise not_found("project")
    return project


@router.get("/projects/{project_id}/decisions/export")
def export_decisions(
    project_id: str,
    request: Request,
    state: StateDep,
    session: SessionDep,
    principal: Principal = ReadDep,
) -> dict[str, Any]:
    """The approved decisions of a project as the file ``codekavach scan --decisions`` reads."""
    project = _project(session, project_id)
    file = decisions.export(session, project.id, project.name)
    audit.record(state.db, actor=principal.username, action="decision.export",
                 resource=project_id, client=client_of(request),
                 detail={"decisions": len(file.decisions)})  # fmt: skip
    return file.model_dump(mode="json")


@router.get("/projects/{project_id}/rules", dependencies=[ReadDep])
def rule_table(project_id: str, session: SessionDep) -> dict[str, Any]:
    """Per rule: what its findings of the latest full scan came to, and the decisions about it.

    ``active`` and ``expired`` count approved decisions; ``made_milder`` counts the findings, over
    all scans, that they made one step milder.
    """
    project = _project(session, project_id)
    latest = session.scalars(
        whole_project(select(ScanRow))
        .where(ScanRow.project_id == project.id, ScanRow.status == "completed")
        .order_by(ScanRow.finished_at.desc())
        .limit(1)
    ).first()
    by_status: dict[str, Counter[str]] = {}
    if latest is not None:
        query = select(FindingRow.rule_id, FindingRow.status).where(FindingRow.scan_id == latest.id)
        for rule, status in session.execute(query):
            by_status.setdefault(rule, Counter())[status] += 1
    about: dict[str, Counter[str]] = {}
    today = utcnow().date()
    for row in session.scalars(
        select(TeamDecisionRow).where(TeamDecisionRow.project_id == project.id)
    ):
        ended = row.state == "approved" and row.expires_on < today
        counts = about.setdefault(row.finding_rule, Counter())
        counts["expired" if ended else row.state] += 1
        counts["hits"] += row.hits
    rows = []
    for rule in sorted({*by_status, *about}):
        found, decided = by_status.get(rule, Counter()), about.get(rule, Counter())
        rows.append(
            {
                "rule_id": rule,
                "findings": found.total(),
                "open": found["open"],
                "confirmed": found["confirmed"],
                "false_positive": found["false_positive"],
                "accepted_risk": found["accepted_risk"],
                "suppressed": found["suppressed"],
                "fixed": found["fixed"],
                "proposed": decided["proposed"],
                "active": decided["approved"],
                "expired": decided["expired"],
                "made_milder": decided["hits"],
            }
        )
    return {"scan_id": latest.id if latest is not None else None, "rules": rows}
