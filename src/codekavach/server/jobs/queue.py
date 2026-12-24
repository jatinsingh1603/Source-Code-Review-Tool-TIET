"""A job queue in the server database, with leases, so workers can run in other processes.

Owning epic: E32.

``enqueue`` adds a job; ``lease`` hands the oldest queued job of the wanted kinds (highest
priority first) to one worker for ``lease_seconds``. On PostgreSQL the candidate is taken with
``SELECT ... FOR UPDATE SKIP LOCKED``; on SQLite a conditional ``UPDATE ... WHERE status =
'queued'`` decides, so two workers never hold the same job. A worker renews its lease while it
works and calls ``finish`` at the end. ``reap_expired_leases`` returns the jobs of a worker that
died to the queue (or fails them once ``max_attempts`` is spent), so a second worker can complete
them.
"""

import secrets
from datetime import datetime, timedelta
from typing import Any, Final

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from codekavach.server.db.models import JobRow, utcnow

DEFAULT_LEASE_SECONDS: Final = 120
FINAL: Final = frozenset({"completed", "failed", "cancelled"})


def enqueue(
    session: Session,
    kind: str,
    payload: dict[str, Any] | None = None,
    *,
    tenant: str | None = None,
    priority: int = 0,
    scan_id: str | None = None,
    max_attempts: int = 3,
    job_id: str | None = None,
) -> JobRow:
    """A new queued job; with ``job_id``, a second one of that name is an ``IntegrityError``."""
    job = JobRow(
        id=job_id or f"job_{secrets.token_hex(10)}",
        tenant_id=tenant,
        kind=kind,
        status="queued",
        payload=dict(payload or {}),
        scan_id=scan_id,
        priority=priority,
        attempts=0,
        max_attempts=max_attempts,
        cancel_requested=False,
    )
    session.add(job)
    session.flush()
    return job


def lease(
    session: Session,
    worker_id: str,
    kinds: tuple[str, ...],
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
    now: datetime | None = None,
) -> JobRow | None:
    """The next queued job of ``kinds``, now held by ``worker_id``; ``None`` when there is none."""
    moment = now or utcnow()
    query = (
        select(JobRow.id)
        .where(JobRow.status == "queued", JobRow.kind.in_(kinds))
        .order_by(JobRow.priority.desc(), JobRow.created_at, JobRow.id)
        .limit(5)
    )
    if session.get_bind().dialect.name == "postgresql":
        query = query.with_for_update(skip_locked=True)
    for job_id in list(session.scalars(query)):
        taken = session.execute(
            update(JobRow)
            .where(JobRow.id == job_id, JobRow.status == "queued")
            .values(
                status="running",
                lease_owner=worker_id,
                lease_expires_at=moment + timedelta(seconds=lease_seconds),
                attempts=JobRow.attempts + 1,
                started_at=moment,
            )
        )
        if getattr(taken, "rowcount", 0) == 1:
            session.flush()
            job = session.get(JobRow, job_id)
            if job is not None:
                session.refresh(job)
            return job
    return None


def renew(
    session: Session,
    job_id: str,
    worker_id: str,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
    now: datetime | None = None,
) -> bool:
    """Extend the lease; ``False`` when the job is no longer held by ``worker_id``."""
    moment = now or utcnow()
    result = session.execute(
        update(JobRow)
        .where(JobRow.id == job_id, JobRow.lease_owner == worker_id, JobRow.status == "running")
        .values(lease_expires_at=moment + timedelta(seconds=lease_seconds))
    )
    return getattr(result, "rowcount", 0) == 1


def finish(
    session: Session, job_id: str, worker_id: str, status: str, error_code: str | None = None
) -> bool:
    """Record the end of a job held by ``worker_id``; ``False`` if another worker holds it now."""
    if status not in FINAL:
        raise ValueError(f"a job ends as one of {', '.join(sorted(FINAL))}")
    result = session.execute(
        update(JobRow)
        .where(JobRow.id == job_id, JobRow.lease_owner == worker_id)
        .values(
            status=status,
            error_code=error_code,
            finished_at=utcnow(),
            lease_owner=None,
            lease_expires_at=None,
        )
    )
    return getattr(result, "rowcount", 0) == 1


def request_cancel(session: Session, job_id: str) -> str:
    """Ask a job to stop: a queued job ends ``cancelled`` at once, a running one is flagged."""
    job = session.get(JobRow, job_id)
    if job is None or job.status in FINAL:
        return job.status if job is not None else "unknown"
    if job.status == "queued":
        job.status, job.finished_at = "cancelled", utcnow()
        return "cancelled"
    job.cancel_requested = True
    return "cancelling"


def reap_expired_leases(session: Session, now: datetime | None = None) -> list[str]:
    """Jobs whose worker stopped renewing: back to ``queued``, or ``failed`` after the last try."""
    moment = now or utcnow()
    expired = session.scalars(
        select(JobRow).where(JobRow.status == "running", JobRow.lease_expires_at < moment)
    ).all()
    reaped = []
    for job in expired:
        job.lease_owner, job.lease_expires_at = None, None
        if job.cancel_requested:
            job.status, job.finished_at = "cancelled", moment
        elif (job.attempts or 0) >= (job.max_attempts or 1):
            job.status, job.error_code, job.finished_at = "failed", "lease_expired", moment
        else:
            job.status = "queued"
        reaped.append(job.id)
    return reaped


def job_for_scan(session: Session, scan_id: str) -> JobRow | None:
    """The newest job of a scan."""
    return session.scalars(
        select(JobRow).where(JobRow.scan_id == scan_id).order_by(JobRow.created_at.desc()).limit(1)
    ).first()
