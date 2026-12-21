"""Run one scan in a child process with resource limits (queue workers).

Owning epic: E32.

With ``ServerConfig.scan_isolation = "process"`` (``CODEKAVACH_SERVER_SCAN_ISOLATION=process``) a
queue worker runs each scan in a fresh child process (``spawn``, so nothing of the worker's state
is shared) instead of a thread. Before it opens anything, the child lowers its own POSIX limits:
address space (``scan_memory_mb``), processor time (``scan_cpu_seconds``) and open files
(``scan_open_files``); on Windows, which has no such limits, only the wall clock below applies.
The parent waits at most ``scan_wall_clock_seconds`` and stops the child when the job is
cancelled; a child that was stopped, or that died (out of memory, a crash), leaves its scan
marked ``cancelled`` or ``failed`` with a plain reason, never ``running``.
"""

import multiprocessing
import os
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from codekavach.core.log import get_logger
from codekavach.server.db.models import ScanRow, utcnow

if TYPE_CHECKING:
    from codekavach.server.config import ServerConfig
    from codekavach.server.state import ServerState

_log = get_logger("codekavach.server.jobs.isolation")

GRACE_SECONDS: Final = 5.0
POLL_SECONDS: Final = 0.5
TIME_LIMIT_MESSAGE: Final = "The scan stopped at the server's time limit for one scan."
CRASH_MESSAGE: Final = (
    "The scan's process ended unexpectedly, for example because it reached the server's memory "
    "or processor limit for one scan."
)


@dataclass(frozen=True)
class Limits:
    """Resource limits of one scan process; 0 means no limit."""

    memory_mb: int = 0
    cpu_seconds: int = 0
    open_files: int = 0
    wall_clock_seconds: int = 0

    @classmethod
    def of(cls, config: "ServerConfig") -> "Limits":
        """The limits configured for the server."""
        return cls(
            memory_mb=config.scan_memory_mb,
            cpu_seconds=config.scan_cpu_seconds,
            open_files=config.scan_open_files,
            wall_clock_seconds=config.scan_wall_clock_seconds,
        )


def apply_limits(limits: Limits) -> list[str]:
    """Lower this process's POSIX limits; returns the names applied (none on Windows)."""
    if os.name == "nt":
        return []
    import resource  # noqa: PLC0415 - POSIX only

    applied = []
    wanted = (
        (resource.RLIMIT_AS, limits.memory_mb * 1024 * 1024, "address_space"),
        (resource.RLIMIT_CPU, limits.cpu_seconds, "cpu"),
        (resource.RLIMIT_NOFILE, limits.open_files, "open_files"),
    )
    for which, value, name in wanted:
        if value <= 0:
            continue
        _soft, hard = resource.getrlimit(which)
        ceiling = value if hard == resource.RLIM_INFINITY else min(value, hard)
        resource.setrlimit(which, (ceiling, hard))
        applied.append(name)
    return applied


def _child(config: "ServerConfig", scan_id: str, limits: Limits) -> None:
    """The child process: lower the limits, open the server state, run the scan."""
    apply_limits(limits)
    from codekavach.core.pipeline.cancel import CancellationToken  # noqa: PLC0415
    from codekavach.server.jobs.scan import ScanJob, execute_scan  # noqa: PLC0415
    from codekavach.server.state import ServerState  # noqa: PLC0415

    state = ServerState(config)
    try:
        execute_scan(ScanJob(scan_id=scan_id, state=state, token=CancellationToken()))
    finally:
        state.db.dispose()


def run_isolated(
    state: "ServerState", scan_id: str, *, should_stop: Callable[[], bool], limits: Limits
) -> str:
    """Run ``scan_id`` in a child process; returns ``completed``, ``cancelled`` or ``failed``."""
    context = multiprocessing.get_context("spawn")
    process = context.Process(
        target=_child, args=(state.config, scan_id, limits), name=f"codekavach-scan-{scan_id}"
    )
    process.start()
    started = time.monotonic()
    reason: str | None = None
    while process.is_alive():
        process.join(POLL_SECONDS)
        if not process.is_alive():
            break
        if should_stop():
            reason = "cancelled"
        elif limits.wall_clock_seconds and time.monotonic() - started > limits.wall_clock_seconds:
            reason = "time_limit"
        if reason:
            process.terminate()
            process.join(GRACE_SECONDS)
            if process.is_alive():
                process.kill()
                process.join()
            break
    with state.db.transaction() as session:
        row = session.get(ScanRow, scan_id)
        if row is None:
            return "failed"
        if row.status in {"completed", "failed", "cancelled"} and reason is None:
            return str(row.status)
        if reason == "cancelled":
            row.status, row.error = "cancelled", None
        else:
            row.status = "failed"
            row.error = TIME_LIMIT_MESSAGE if reason == "time_limit" else CRASH_MESSAGE
        row.finished_at = utcnow()
        final = str(row.status)
    _log.info("isolated_scan_stopped", scan_id=scan_id, reason=reason or "process_ended",
              exit_code=process.exitcode)  # fmt: skip
    state.hub.log(scan_id).append("done", {"status": final, "error": reason or "process_ended"})
    return final
