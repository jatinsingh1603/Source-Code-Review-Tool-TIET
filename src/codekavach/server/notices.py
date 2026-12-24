"""What the bell tells an organisation about its scans, beyond that they ended.

Owning epic: E32.

A notice is one row per scan and event, written where the fact arises: when a scan stores its
result, and when somebody verifies a ledger and it does not hold. It keeps a figure and no text, so
it carries nothing from the code. Whether a person sees it depends on three things: the
organisation they act in, the role they have there (what concerns the ledger is for those who may
read the ledger) and the switch in their settings.
"""

from typing import Any, Final

from sqlalchemy import select
from sqlalchemy.orm import Session

from codekavach.server.db.engine import as_utc
from codekavach.server.db.models import FindingRow, NoticeRow, ScanRow, utcnow
from codekavach.server.db.tenancy import where_visible
from codekavach.server.insights import baseline_states
from codekavach.server.rbac import Permission

SCAN_COMPLETED: Final = "scan_completed"
SCAN_FAILED: Final = "scan_failed"
FINDING_ASSIGNED: Final = "finding_assigned"
CRITICAL_FINDING: Final = "critical_finding"
PRIVACY_BLOCKED: Final = "privacy_blocked"
EXPOSURE_BUDGET: Final = "exposure_budget"
LEDGER_BROKEN: Final = "ledger_verification_failed"
EVENTS: Final[dict[str, Permission]] = {
    SCAN_COMPLETED: Permission.read,
    SCAN_FAILED: Permission.read,
    FINDING_ASSIGNED: Permission.finding_triage,
    CRITICAL_FINDING: Permission.read,
    PRIVACY_BLOCKED: Permission.ledger_read,
    EXPOSURE_BUDGET: Permission.ledger_read,
    LEDGER_BROKEN: Permission.ledger_read,
}
"""Each event of the bell and the permission without which it is neither shown nor offered."""
EXPOSURE_WARNING_PCT: Final = 80.0
"""Share of the exposure budget of a scan from which it is worth a notice."""


def _plural(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def _title(event: str, count: int, project: str) -> str:
    if event == CRITICAL_FINDING:
        kind = "new Critical or High finding"
        return f"{_plural(count, kind, kind + 's')}: {project}"
    if event == PRIVACY_BLOCKED:
        asked = _plural(count, "model request was", "model requests were")
        return f"{asked} stopped by the privacy checks: {project}"
    if event == EXPOSURE_BUDGET:
        return f"A scan used {count}% of its exposure budget: {project}"
    return f"The egress ledger failed verification: {project}"


def _link(event: str, scan_id: str) -> str:
    if event == CRITICAL_FINDING:
        return f"/findings?scan={scan_id}&view=crit"
    if event == EXPOSURE_BUDGET:
        return f"/privacy?scan={scan_id}"
    return f"/privacy/ledger?scan={scan_id}"


def record(session: Session, scan: ScanRow, event: str, count: int = 1) -> None:
    """Write the notice, or renew the one there is, so that it is unread again."""
    found = session.scalars(
        select(NoticeRow).where(NoticeRow.scan_id == scan.id, NoticeRow.event == event)
    ).first()
    if found is None:
        found = NoticeRow(scan_id=scan.id, tenant_id=scan.tenant_id, event=event)
        session.add(found)
    found.count, found.at = count, utcnow()


def record_scan(
    session: Session, scan: ScanRow, *, budget_pct: float | None, privacy_failures: int
) -> None:
    """The notices of a scan whose findings and privacy figures are stored in ``scan``.

    ``budget_pct`` is the share of the repository one scan may disclose, and ``privacy_failures``
    how many candidates a privacy step refused before a request existed; what the egress guard
    refused is in the figures of the scan.
    """
    severe = new_severe(session, scan)
    if severe:
        record(session, scan, CRITICAL_FINDING, severe)
    privacy = scan.privacy or {}
    stopped = int(privacy.get("blocked") or 0) + privacy_failures
    if stopped:
        record(session, scan, PRIVACY_BLOCKED, stopped)
    disclosed = (privacy.get("disclosure") or {}).get("repository_fraction_pct")
    if budget_pct and disclosed is not None:
        used = 100.0 * float(disclosed) / float(budget_pct)
        if used >= EXPOSURE_WARNING_PCT:
            record(session, scan, EXPOSURE_BUDGET, int(used))
    if privacy.get("chain_ok") is False:
        record(session, scan, LEDGER_BROKEN)


def new_severe(session: Session, scan: ScanRow) -> int:
    """How many undecided Critical and High findings the previous scan did not have."""
    severe = set(
        session.scalars(
            select(FindingRow.id).where(
                FindingRow.scan_id == scan.id,
                FindingRow.severity.in_(("critical", "high")),
                FindingRow.status.in_(("open", "confirmed")),
            )
        )
    )
    if not severe:
        return 0
    base, states, _fixed = baseline_states(session, scan, None)
    if base is None and not states:
        return len(severe)
    return sum(states.get(item, "new") == "new" for item in severe)


def listed(
    session: Session, events: set[str], names: dict[str, str], limit: int
) -> list[dict[str, Any]]:
    """The newest notices of ``events`` that the request may see, as items of the feed."""
    query: Any = (
        select(NoticeRow, ScanRow.project_id)
        .join(ScanRow, ScanRow.id == NoticeRow.scan_id)
        .where(NoticeRow.event.in_(events & set(EVENTS)))
    )
    rows = session.execute(
        where_visible(session, query, NoticeRow).order_by(NoticeRow.at.desc()).limit(limit)
    )
    return [
        {
            "id": f"notice:{row.id}",
            "event": row.event,
            "at": as_utc(row.at),
            "title": _title(row.event, row.count, names.get(project_id, project_id)),
            "link": _link(row.event, row.scan_id),
        }
        for row, project_id in rows
    ]
