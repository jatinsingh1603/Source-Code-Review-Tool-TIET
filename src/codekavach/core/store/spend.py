"""Money spent on model requests today, shared by every scan of one state directory (E22-03).

Owning epic: E22. It lives here because ``codekavach.llm`` reads no files (invariant I2); the file
holds a date and a number only.
"""

import json
import math
import os
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from codekavach.core.store.layout import atomic_write_bytes

SPEND_FILE: Final = "llm-spend.json"
_LOCK_ATTEMPTS: Final = 200
_LOCK_PAUSE: Final = 0.02
_LOCK_STALE_SECONDS: Final = 30.0


class DailySpend:
    """The estimated cost of the current UTC day, shared by every scan of one state directory.

    A limit that cannot be read is treated as reached: ``total`` returns infinity when the file
    is damaged or its lock cannot be taken, so a fault stops requests instead of allowing them.
    """

    def __init__(
        self, state_dir: Path, *, now: Callable[[], datetime] = lambda: datetime.now(UTC)
    ) -> None:
        self._path = state_dir / SPEND_FILE
        self._now = now

    @contextmanager
    def _locked(self) -> Iterator[None]:
        lock = self._path.with_suffix(".lock")
        lock.parent.mkdir(parents=True, exist_ok=True)
        for _ in range(_LOCK_ATTEMPTS):
            try:
                handle = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except (FileExistsError, PermissionError):
                try:
                    if time.time() - lock.stat().st_mtime > _LOCK_STALE_SECONDS:
                        lock.unlink(missing_ok=True)  # left behind by a process that died
                except OSError:
                    pass
                time.sleep(_LOCK_PAUSE)
                continue
            os.close(handle)
            try:
                yield
            finally:
                lock.unlink(missing_ok=True)
            return
        raise TimeoutError("the daily spend file is locked")

    def _read(self) -> float:
        try:
            document = json.loads(self._path.read_text("utf-8"))
        except FileNotFoundError:
            return 0.0
        if document["date"] != self._now().date().isoformat():
            return 0.0
        return float(document["cost_usd"])

    def total(self) -> float:
        """What has been spent today."""
        try:
            with self._locked():
                return self._read()
        except (OSError, ValueError, KeyError, TypeError):
            return math.inf

    def _write(self, cost: float) -> None:
        document = {"date": self._now().date().isoformat(), "cost_usd": max(0.0, cost)}
        atomic_write_bytes(self._path, json.dumps(document).encode())

    def reserve(self, cost: float, limit: float | None) -> bool:
        """Count ``cost`` before it is spent; ``False`` when it would pass ``limit``.

        The check and the write happen under one lock, so two scans of the same day cannot both
        take the last of the budget. A scan that dies leaves its reservation counted for the day.
        """
        try:
            with self._locked():
                spent = self._read()
                if limit is not None and spent + cost > limit:
                    return False
                self._write(spent + cost)
                return True
        except (OSError, ValueError, KeyError, TypeError):
            return limit is None

    def add(self, cost: float) -> None:
        """Correct today's figure by ``cost``, which is negative when less was used than reserved.

        A fault leaves the file for ``total`` to report.
        """
        try:
            with self._locked():
                self._write(self._read() + cost)
        except (OSError, ValueError, KeyError, TypeError):
            return
