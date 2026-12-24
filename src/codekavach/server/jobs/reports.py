"""Report rendering away from the request path: one render per file, a bounded number at a time.

Owning epic: E32.

The PDF of a large scan takes tens of seconds and the integrity manifest needs every format, so a
request must not be the thing that renders them. ``ReportRunner.start`` queues a render and hands
back a ``ReportTask``; the request waits a little for it and otherwise answers with the task's
progress. Requests for a render that is already queued or running get the same task, whoever sends
them, so repeating a request never adds work.

Two threads do the work: one takes the formats that are slow to render, the other everything else.
A CSV export therefore never waits for somebody's PDF, and any number of requests for PDFs keeps
at most one processor busy. One person can have ``MAX_PER_OWNER`` renders under way or waiting, so
nobody fills the queue that everybody shares.
"""

import contextvars
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import CancelledError, Future, ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Final

from codekavach.core.log import get_logger

_log = get_logger("codekavach.server.jobs.reports")

SLOW_FORMATS: Final = frozenset({"pdf", "docx", "manifest"})
"""Formats that can take longer than a request should; the manifest renders all the others."""


MAX_PER_OWNER: Final = 4
"""Renders one person can have under way: the dashboard asks for one at a time."""


class TooManyRendersError(RuntimeError):
    """The caller has as many renders under way as one person may."""


class ReportTask:
    """One render: what it is doing now, and how it ended.

    ``error`` is the type name of what went wrong. The exception itself is not kept: its traceback
    holds the settings of the scan, which may carry the passphrase of the vault.
    """

    def __init__(self, fmt: str, owner: str = "") -> None:
        self.format = fmt
        self.owner = owner
        self.current: str | None = None
        self.rendered = 0
        self.total = 1
        self.error: str | None = None
        self.path: Path | None = None
        self.created = time.monotonic()
        self.future: Future[None] | None = None

    def step(self, fmt: str, rendered: int, total: int) -> None:
        """Record that ``fmt`` is being rendered after ``rendered`` of ``total`` formats."""
        self.current, self.rendered, self.total = fmt, rendered, total

    @property
    def finished(self) -> bool:
        """Whether the render has ended, well or not."""
        return self.path is not None or self.error is not None

    def progress(self) -> dict[str, Any]:
        """What a client can show while it waits."""
        return {
            "format": self.format,
            "state": "queued" if self.current is None else "rendering",
            "rendering": self.current,
            "rendered": self.rendered,
            "total": self.total,
            "elapsed_seconds": round(time.monotonic() - self.created, 1),
        }


Work = Callable[[ReportTask], Path]


class ReportRunner:
    """Renders reports on two threads, one of them for the slow formats."""

    def __init__(self) -> None:
        self._slow = ThreadPoolExecutor(1, thread_name_prefix="codekavach-report-slow")
        self._quick = ThreadPoolExecutor(1, thread_name_prefix="codekavach-report")
        self._lock = threading.Lock()
        self._tasks: dict[Path, ReportTask] = {}
        self._writers: dict[Path, tuple[threading.Lock, int]] = {}

    def start(self, target: Path, fmt: str, work: Work, owner: str = "") -> ReportTask:
        """The task that writes ``target``: the one under way, or a new one that runs ``work``.

        Only a new one counts for ``owner``; waiting for somebody else's render is free.

        A failed task is handed out once more, so the client that asks again learns why; the
        request after that starts a new render.

        Raises:
            TooManyRendersError: ``owner`` has ``MAX_PER_OWNER`` unfinished renders already.
        """
        with self._lock:
            task = self._tasks.get(target)
            if task is not None:
                if task.finished:
                    del self._tasks[target]
                return task
            under_way = [t for t in self._tasks.values() if t.owner == owner and not t.finished]
            if owner and len(under_way) >= MAX_PER_OWNER:
                raise TooManyRendersError
            task = self._tasks[target] = ReportTask(fmt, owner)
            pool = self._slow if fmt in SLOW_FORMATS else self._quick
            context = contextvars.copy_context()
            task.future = pool.submit(context.run, self._run, target, task, work)
            return task

    def _run(self, target: Path, task: ReportTask, work: Work) -> None:
        task.step(task.format, 0, 1)
        try:
            path = work(task)
        except Exception as error:  # noqa: BLE001 - the request reports it
            _log.warning(
                "server_report_failed", format=task.format, error_type=type(error).__name__
            )
            task.error = type(error).__name__
            return
        with self._lock:
            task.path = path
            self._tasks.pop(target, None)

    def wait(self, target: Path, task: ReportTask, seconds: float) -> bool:
        """Wait up to ``seconds`` for ``task``; whether it has finished."""
        if task.future is not None and not task.finished:
            try:
                task.future.result(timeout=seconds)
            except (FutureTimeoutError, CancelledError):  # cancelled: the server is stopping
                return False
        with self._lock:
            if self._tasks.get(target) is task and task.finished:
                del self._tasks[target]
        return task.finished

    @contextmanager
    def writing(self, target: Path) -> Iterator[None]:
        """Hold ``target``: a manifest and a download never render the same file twice."""
        with self._lock:
            lock, users = self._writers.get(target, (threading.Lock(), 0))
            self._writers[target] = (lock, users + 1)
        try:
            with lock:
                yield
        finally:
            with self._lock:
                lock, users = self._writers.pop(target)
                if users > 1:
                    self._writers[target] = (lock, users - 1)

    def shutdown(self) -> None:
        """Start no further render. One that is running is left to end with the process."""
        for pool in (self._slow, self._quick):
            pool.shutdown(wait=False, cancel_futures=True)
