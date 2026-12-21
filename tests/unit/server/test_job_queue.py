"""The leased job queue: one holder per job, renewals, cancels and reaping of dead workers."""

from datetime import timedelta
from pathlib import Path

import pytest

from codekavach.server.db.engine import Database
from codekavach.server.db.models import JobRow, utcnow
from codekavach.server.jobs import queue


@pytest.fixture
def db(tmp_path: Path) -> Database:
    return Database(tmp_path / "server.db")


def test_a_job_is_leased_once_in_priority_order(db: Database) -> None:
    with db.transaction() as session:
        low = queue.enqueue(session, "scan", scan_id="s1").id
        high = queue.enqueue(session, "scan", scan_id="s2", priority=5).id
        queue.enqueue(session, "report")
    with db.transaction() as session:
        first = queue.lease(session, "w1", ("scan",))
        assert first is not None and first.id == high and first.attempts == 1
    with db.transaction() as session:
        second = queue.lease(session, "w2", ("scan",))
        assert second is not None and second.id == low and second.lease_owner == "w2"
    with db.transaction() as session:
        assert queue.lease(session, "w3", ("scan",)) is None  # the report job is another kind


def test_renew_finish_and_a_lost_lease(db: Database) -> None:
    with db.transaction() as session:
        job_id = queue.enqueue(session, "scan").id
        assert queue.lease(session, "w1", ("scan",)) is not None
    with db.transaction() as session:
        assert queue.renew(session, job_id, "w1") is True
        assert queue.renew(session, job_id, "w2") is False
        assert queue.finish(session, job_id, "w2", "completed") is False
        assert queue.finish(session, job_id, "w1", "completed") is True
    with db.transaction() as session:
        job = session.get(JobRow, job_id)
        assert job is not None and job.status == "completed" and job.lease_owner is None
        with pytest.raises(ValueError, match="ends as"):
            queue.finish(session, job_id, "w1", "running")


def test_a_dead_workers_job_returns_to_the_queue_then_fails(db: Database) -> None:
    with db.transaction() as session:
        job_id = queue.enqueue(session, "scan", max_attempts=2).id
    later = utcnow() + timedelta(minutes=10)
    for attempt in (1, 2):
        with db.transaction() as session:
            job = queue.lease(session, f"w{attempt}", ("scan",), lease_seconds=5)
            assert job is not None and job.attempts == attempt
        with db.transaction() as session:
            assert queue.reap_expired_leases(session, now=later) == [job_id]
    with db.transaction() as session:
        job = session.get(JobRow, job_id)
        assert job is not None and job.status == "failed" and job.error_code == "lease_expired"


def test_cancel_ends_a_queued_job_and_flags_a_running_one(db: Database) -> None:
    with db.transaction() as session:
        waiting = queue.enqueue(session, "scan").id
        running = queue.enqueue(session, "scan").id
    with db.transaction() as session:
        held = queue.lease(session, "w1", ("scan",))
        assert held is not None and held.id == waiting
    with db.transaction() as session:
        assert queue.request_cancel(session, running) == "cancelled"
        assert queue.request_cancel(session, waiting) == "cancelling"
        assert queue.request_cancel(session, "job_unknown") == "unknown"
    with db.transaction() as session:
        flagged = session.get(JobRow, waiting)
        assert flagged is not None and flagged.cancel_requested is True
        assert queue.reap_expired_leases(session, now=utcnow() + timedelta(hours=1)) == [waiting]
        assert flagged.status == "cancelled"
