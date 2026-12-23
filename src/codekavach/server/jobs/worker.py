"""Queue mode: the API enqueues scans and separate worker processes run them.

Owning epic: E32.

With ``ServerConfig.job_mode = "queue"`` (``CODEKAVACH_SERVER_JOB_MODE=queue``) the API process
uses ``QueueRunner``: starting a scan enqueues a ``scan`` job, cancelling it asks the job to stop,
and nothing runs in the API process. ``codekavach serve --worker`` runs ``run_worker``, which
leases jobs, runs each scan with the same code the in-process runner uses, renews its lease while
the scan runs, stops the scan when a cancel is requested, and records how the job ended. A worker
that dies stops renewing; ``reap_expired_leases`` (run by every worker between jobs) puts its job
back in the queue, and the next worker runs the scan again from the start, replacing its findings.
With ``scan_isolation = "process"`` each scan runs in a child process with resource limits
(``jobs.isolation``). Both processes share the data directory, so the scan's events and
workspace are where the API looks for them.
"""

import os
import platform
import threading
import time
from typing import TYPE_CHECKING, Final

from codekavach.core.log import get_logger
from codekavach.core.pipeline.cancel import CancellationToken
from codekavach.server.db.models import JobRow, ScanRow, utcnow
from codekavach.server.jobs import queue
from codekavach.server.jobs.isolation import Limits, run_isolated
from codekavach.server.jobs.scan import ScanJob, execute_scan

if TYPE_CHECKING:
    from codekavach.server.state import ServerState

_log = get_logger("codekavach.server.jobs.worker")

KINDS: Final = ("scan",)
POLL_SECONDS: Final = 1.0


class QueueRunner:
    """The API side of queue mode: the interface of ``JobRunner``, backed by the jobs table."""

    def __init__(self, state: "ServerState") -> None:
        self._state = state

    def submit(self, scan_id: str, vault_passphrase: str | None = None) -> None:
        """Enqueue the scan ``scan_id`` for a worker.

        Raises:
            ValueError: a passphrase was given. The only way to a worker is the database, where it
                must never be (``server.vault_access`` refuses such a scan before this).
        """
        if vault_passphrase is not None:
            raise ValueError("a vault passphrase cannot be passed to another process")
        with self._state.db.transaction() as session:
            row = session.get(ScanRow, scan_id)
            queue.enqueue(session, "scan", {}, tenant=row.tenant_id if row else None,
                          scan_id=scan_id)  # fmt: skip

    def cancel(self, scan_id: str, reason: str = "cancelled") -> bool:
        """Ask the scan's job to stop; ``False`` when it has none that is still active."""
        with self._state.db.transaction() as session:
            job = queue.job_for_scan(session, scan_id)
            if job is None or job.status in queue.FINAL:
                return False
            outcome = queue.request_cancel(session, job.id)
            if outcome == "cancelled":
                row = session.get(ScanRow, scan_id)
                if row is not None:
                    row.status, row.finished_at = "cancelled", utcnow()
        if outcome == "cancelled":
            self._state.hub.log(scan_id).append("done", {"status": "cancelled", "error": None})
        _log.info("queue_cancel", scan_id=scan_id, outcome=outcome, reason=reason)
        return True

    def active(self) -> list[str]:
        """Scans whose job is queued or running in any worker."""
        from sqlalchemy import select  # noqa: PLC0415

        with self._state.db.transaction() as session:
            rows = session.scalars(
                select(JobRow.scan_id).where(JobRow.status.in_(("queued", "running")))
            )
            return [scan_id for scan_id in rows if scan_id]

    def wait(self, scan_id: str, timeout: float | None = None) -> None:
        """Block until the scan's job has ended (tests)."""
        deadline = None if timeout is None else time.monotonic() + timeout
        while deadline is None or time.monotonic() < deadline:
            with self._state.db.transaction() as session:
                job = queue.job_for_scan(session, scan_id)
                if job is None or job.status in queue.FINAL:
                    return
            time.sleep(0.1)

    def recover(self) -> int:
        """Return the jobs of dead workers to the queue; queued scans stay queued."""
        with self._state.db.transaction() as session:
            return len(queue.reap_expired_leases(session))

    def shutdown(self, timeout: float = 0.0) -> None:
        """Nothing runs in the API process in queue mode."""


def _watch(  # noqa: PLR0917 - a thread target takes positional arguments
    state: "ServerState",
    job_id: str,
    worker_id: str,
    token: CancellationToken,
    done: threading.Event,
    lease_seconds: int,
) -> None:
    """Renew the lease and pass a cancel request on to the running scan, until ``done``."""
    while not done.wait(max(1.0, lease_seconds / 4)):
        with state.db.transaction() as session:
            held = queue.renew(session, job_id, worker_id, lease_seconds)
            job = session.get(JobRow, job_id)
            wanted = bool(job is not None and job.cancel_requested)
        if wanted or not held:
            token.cancel("cancelled" if wanted else "lease_lost")
            return


def run_one(
    state: "ServerState", worker_id: str, lease_seconds: int = queue.DEFAULT_LEASE_SECONDS
) -> bool:
    """Lease and run one job; ``False`` when the queue had none."""
    with state.db.transaction() as session:
        queue.reap_expired_leases(session)
        job = queue.lease(session, worker_id, KINDS, lease_seconds)
        if job is None:
            return False
        job_id, scan_id = job.id, job.scan_id
    token = CancellationToken()
    done = threading.Event()
    watcher = threading.Thread(
        target=_watch,
        name="codekavach-lease",
        daemon=True,
        args=(state, job_id, worker_id, token, done, lease_seconds),
    )
    watcher.start()
    status, error_code = "failed", None
    try:
        if scan_id:
            with state.db.transaction() as session:
                row = session.get(ScanRow, scan_id)
                if row is not None and row.status in {"running", "failed"}:
                    row.status = "queued"  # a retried job starts the scan again
            if state.config.scan_isolation == "process":
                run_isolated(
                    state, scan_id, should_stop=lambda: token.is_cancelled,
                    limits=Limits.of(state.config),
                )  # fmt: skip
            else:
                execute_scan(ScanJob(scan_id=scan_id, state=state, token=token))
            with state.db.transaction() as session:
                row = session.get(ScanRow, scan_id)
                final = row.status if row is not None else "failed"
            status = final if final in queue.FINAL else "failed"
        else:
            error_code = "no_scan"
    except Exception as error:  # noqa: BLE001 - recorded on the job, the worker carries on
        error_code = type(error).__name__[:48]
        _log.warning("worker_job_failed", job_id=job_id, error_type=error_code)
    finally:
        done.set()
        watcher.join(timeout=5)
        with state.db.transaction() as session:
            queue.finish(session, job_id, worker_id, status, error_code)
    return True


def run_worker(state: "ServerState", *, worker_id: str | None = None,
               stop: threading.Event | None = None, once: bool = False) -> int:  # fmt: skip
    """Run jobs until ``stop`` is set (or, with ``once``, until the queue is empty)."""
    name = worker_id or f"{platform.node()}:{os.getpid()}"
    halt = stop or threading.Event()
    ran = 0
    while not halt.is_set():
        if run_one(state, name):
            ran += 1
            continue
        if once:
            break
        halt.wait(POLL_SECONDS)
    return ran
