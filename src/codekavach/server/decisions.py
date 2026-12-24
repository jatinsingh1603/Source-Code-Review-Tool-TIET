"""Decisions of the team about findings: proposed, answered, handed to scans (ADR-0047).

Owning epic: E32.

A proposal has no effect. Another person with ``finding:approve`` answers it, and only then a scan
of the project gets it, in a file beside the scanned code and never inside it. The pipeline makes a
finding it covers one step milder and says why; it removes none. A decision about one finding also
closes that finding on the server until the decision ends.

What the two people wrote (``note``, ``answer``) is not in the file: a scan needs the scope, and
nothing a reviewer types can then reach a prompt. No code but the two routes of
``codekavach.server.routers.decisions`` creates or approves a decision.
"""

from collections import Counter
from collections.abc import Iterable
from datetime import date, datetime
from typing import TYPE_CHECKING, Any, Final

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from codekavach.core.log import get_logger
from codekavach.core.models.gate import (
    MAX_DECISION_DAYS,
    REASON_LABELS,
    DecisionFile,
    DismissalReason,
    TeamDecision,
)
from codekavach.server.db.engine import as_utc
from codekavach.server.db.models import FindingEvent, FindingRow, ScanRow, TeamDecisionRow, utcnow
from codekavach.server.errors import ApiError

if TYPE_CHECKING:
    from codekavach.core.models import Finding
    from codekavach.server.results import ScanPaths
    from codekavach.server.state import ServerState

_log = get_logger("codekavach.server.decisions")

SOMEBODY: Final = "(somebody else)"  # stands for the approver while there is none; no user name
MAX_EXPORTED: Final = 10_000
DISMISSED: Final = frozenset({"false_positive", "accepted_risk"})


def status_for(reason: str) -> str:
    """The status a finding gets when it is dismissed for ``reason``."""
    return "accepted_risk" if reason == DismissalReason.ACCEPTED_RISK else "false_positive"


def as_decision(row: TeamDecisionRow, *, approver: str | None = None) -> TeamDecision:
    """``row`` as the pipeline reads it.

    Raises:
        ValidationError: its scope or its end is not allowed.
    """
    return TeamDecision.model_validate(
        {
            "id": row.id,
            "kind": row.kind,
            "reason": row.reason,
            "cwe": row.cwe,
            "fingerprint": row.fingerprint,
            "rule": row.rule,
            "path": row.path,
            "function": row.function,
            "function_file": row.function_file,
            "author": row.author,
            "approver": approver or row.decided_by or SOMEBODY,
            "approved_at": as_utc(row.decided_at) or utcnow(),
            "expires": row.expires_on,
        }
    )


def check(row: TeamDecisionRow) -> None:
    """Refuse a proposal that could never be approved, with the reason.

    Raises:
        ApiError: 400 with what is wrong.
    """
    if row.expires_on <= utcnow().date():
        raise ApiError(400, "expiry_in_the_past", "a decision must end after today")
    try:
        as_decision(row)
    except ValidationError as error:
        first = error.errors()[0]
        said = str(first["msg"]).removeprefix("Value error, ")
        where = ".".join(str(part) for part in first["loc"])
        raise ApiError(
            400, "decision_invalid", f"{where}: {said}" if where else said,
            hint=f"a decision lasts at most {MAX_DECISION_DAYS} days",
        ) from None  # fmt: skip


def decision_json(row: TeamDecisionRow) -> dict[str, Any]:
    """The JSON of one decision."""
    ended = row.expires_on < utcnow().date()
    return {
        "id": row.id,
        "project_id": row.project_id,
        "finding_id": row.finding_id,
        "finding_rule": row.finding_rule,
        "kind": row.kind,
        "reason": row.reason,
        "reason_label": REASON_LABELS[DismissalReason(row.reason)],
        "note": row.note,
        "cwe": row.cwe,
        "rule": row.rule,
        "path": row.path,
        "function": row.function,
        "function_file": row.function_file,
        "scope": as_scope(row),
        # An approved decision past its last day has no effect any more.
        "state": "expired" if row.state == "approved" and ended else row.state,
        "author": row.author,
        "created_at": as_utc(row.created_at),
        "decided_by": row.decided_by,
        "decided_at": as_utc(row.decided_at),
        "answer": row.answer,
        "expires_on": row.expires_on.isoformat(),
        "hits": row.hits,
        "last_hit_at": as_utc(row.last_hit_at),
    }


def as_scope(row: TeamDecisionRow) -> str:
    """What ``row`` covers, in the words of the reports."""
    fields = ("kind", "cwe", "rule", "path", "function", "function_file")
    return TeamDecision.model_construct(**{name: getattr(row, name) for name in fields}).scope


def approved(session: Session, project_id: str) -> tuple[TeamDecision, ...]:
    """The approved decisions of a project, also those that ended, so that a scan can say so."""
    query = (
        select(TeamDecisionRow)
        .where(TeamDecisionRow.project_id == project_id, TeamDecisionRow.state == "approved")
        .order_by(TeamDecisionRow.expires_on.desc(), TeamDecisionRow.id)
        .limit(MAX_EXPORTED)
    )
    found: list[TeamDecision] = []
    for row in session.scalars(query):
        try:
            found.append(as_decision(row))
        except ValidationError:  # without it the finding keeps its mode
            _log.warning("team_decision_not_usable", decision_id=row.id)
    return tuple(found)


def export(session: Session, project_id: str, name: str) -> DecisionFile:
    """The file that ``codekavach scan --decisions`` reads."""
    decisions = approved(session, project_id)
    return DecisionFile(project=name[:200], exported_at=utcnow(), decisions=decisions)


def for_scan(state: "ServerState", project_id: str, paths: "ScanPaths") -> dict[str, Any]:
    """The configuration of one scan: the project's decisions, written beside its code."""
    with state.db.transaction() as session:
        file = export(session, project_id, "")
    paths.decisions_json.write_text(file.model_dump_json(), encoding="utf-8")
    return {"decisions_file": str(paths.decisions_json.resolve())}


def count_hits(session: Session, project_id: str, findings: "Iterable[Finding]") -> int:
    """Add the findings each decision made milder to its count; returns how many there are."""
    hits = Counter(
        finding.gate.decision.id
        for finding in findings
        if finding.gate and finding.gate.decision and finding.gate.decision.effect == "lowered"
    )
    rows = select(TeamDecisionRow).where(
        TeamDecisionRow.project_id == project_id, TeamDecisionRow.id.in_(hits)
    )
    for row in session.scalars(rows):
        row.hits += hits[row.id]
        row.last_hit_at = utcnow()
    return hits.total()


# --- dismissals that need a second person ---------------------------------------------------------


def approval_floor(state: "ServerState") -> str | None:
    """The lowest severity whose dismissal needs approval, by the policy of the organisation.

    Raises:
        ApiError: 409 when there is a policy and it cannot be used: nobody knows what it asks for.
    """
    from codekavach.config.errors import ConfigError  # noqa: PLC0415
    from codekavach.config.orgpolicy.discovery import discover_org_policies  # noqa: PLC0415
    from codekavach.server.results import SEVERITY_RANK, scan_env  # noqa: PLC0415

    env = scan_env(state.config.home_dir, state.passphrase_env)
    try:
        # No scanned code may bring the policy, and all of it lies below this directory.
        policies = discover_org_policies(env, project_root=state.config.scans_dir)
    except ConfigError:
        raise ApiError(
            409, "policy_unusable",
            "the policy of the organisation cannot be used, so no finding can be dismissed",
            hint="the operator can check it with codekavach config validate",
        ) from None  # fmt: skip
    asked = [
        str(floor.value)
        for item in policies
        if (floor := item.policy.findings.approve_dismissals_from) is not None
    ]
    return min(asked, key=lambda name: SEVERITY_RANK[name], default=None)


def needs_approval(state: "ServerState", rows: Iterable[FindingRow]) -> bool:
    """Whether the policy wants a second person to agree before one of ``rows`` is dismissed."""
    from codekavach.server.results import SEVERITY_RANK  # noqa: PLC0415

    floor = approval_floor(state)
    return floor is not None and any(row.severity_rank >= SEVERITY_RANK[floor] for row in rows)


def approval_required() -> ApiError:
    """The refusal of a dismissal that one person cannot decide."""
    return ApiError(
        409,
        "approval_required",
        "the policy of the organisation wants a second person to approve this dismissal",
        hint="propose it with POST /findings/{id}/decisions; an auditor or administrator answers",
    )


def dismiss(session: Session, row: TeamDecisionRow, *, actor: str) -> int:
    """Close the finding of an approved decision about one finding, until the decision ends.

    The scans since the proposal may have found it again; those copies are closed as well, because
    the next scan takes the status over from the latest one. Returns how many were closed.
    """
    first = session.get(FindingRow, row.finding_id)
    if row.kind != "finding" or first is None:
        return 0
    seen = session.get_one(ScanRow, first.scan_id).created_at
    copies = [
        finding
        for finding, scanned in _copies(session, row)
        if finding.id == first.id or (scanned >= seen and finding.status != "suppressed")
    ]
    for finding in copies:
        _set_status(session, finding, status_for(row.reason), row, actor, row.expires_on)
    return len(copies)


def reopen(session: Session, row: TeamDecisionRow, *, actor: str) -> int:
    """Open every finding again that an approved decision about one finding keeps closed.

    Later scans took the status and its end over. A finding that a person dismissed with another
    end stays as it is. Returns how many were opened.
    """
    if row.kind != "finding":
        return 0
    closed = [
        finding
        for finding, _ in _copies(session, row)
        if finding.status == status_for(row.reason) and finding.risk_expires_on == row.expires_on
    ]
    for finding in closed:
        _set_status(session, finding, "open", row, actor, None)
    return len(closed)


def _copies(session: Session, row: TeamDecisionRow) -> list[tuple[FindingRow, datetime]]:
    """The finding of ``row`` in every scan of its project, with the time of the scan."""
    query = (
        select(FindingRow, ScanRow.created_at)
        .join(ScanRow, ScanRow.id == FindingRow.scan_id)
        .where(ScanRow.project_id == row.project_id, FindingRow.fingerprint == row.fingerprint)
    )
    return [(finding, scanned) for finding, scanned in session.execute(query)]


def _set_status(  # noqa: PLR0917 - the parts of one history entry
    session: Session,
    finding: FindingRow,
    status: str,
    row: TeamDecisionRow,
    actor: str,
    until: date | None,
) -> None:
    before = finding.status
    finding.status, finding.risk_expires_on, finding.updated_at = status, until, utcnow()
    said = f"{REASON_LABELS[DismissalReason(row.reason)]}. {row.note}".strip()
    session.add(
        FindingEvent(
            finding_id=finding.id,
            actor=actor,
            action="status",
            from_status=before,
            to_status=status,
            assignee=finding.assignee,
            comment=f"{said} Proposed by {row.author}, approved by {row.decided_by} ({row.id})."
            if status in DISMISSED
            else f"The decision {row.id} was withdrawn.",
            reason=row.reason if status in DISMISSED else None,
        )
    )
    scan = session.get(ScanRow, finding.scan_id)
    if scan is not None and before != status:
        scan.triage_updated_at = utcnow()
