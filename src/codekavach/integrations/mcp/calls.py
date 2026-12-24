"""Tool calls of the MCP server that can be cancelled while their child process runs.

Owning epic: E35. Decision: ADR-0044.

The server reads its input on one thread and runs tool calls on another, one after the other, so
that a cancellation is read while a scan runs. A cancelled call ends its child process with
everything it started and gives no answer.
"""

import contextlib
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Iterator, Sequence
from contextvars import ContextVar
from typing import Any, Final

STOP_GRACE_SECONDS: Final = 10.0
_POLL_SECONDS: Final = 0.05


class CallCancelledError(Exception):
    """The client cancelled the call; nothing is answered."""


class Call:
    """One tool call: whether it was cancelled, and the child process that works on it."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._process: subprocess.Popen[str] | None = None
        self._cancelled = False

    @property
    def cancelled(self) -> bool:
        """Whether the client no longer waits for the answer."""
        return self._cancelled

    def cancel(self) -> None:
        """Stop the child process, or keep the next one from starting."""
        with self._lock:
            self._cancelled = True
            process = self._process
        if process is not None:
            end_process_tree(process)

    def start(self, command: Sequence[str], cwd: str) -> "subprocess.Popen[str]":
        """Start ``command`` for this call.

        Raises:
            CallCancelledError: the call was cancelled before.
        """
        with self._lock:
            if self._cancelled:
                raise CallCancelledError
            self._process = subprocess.Popen(
                command,
                cwd=cwd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                # a group of its own, so that it ends with everything it started
                start_new_session=sys.platform != "win32",
            )
            return self._process

    def finished(self) -> None:
        """The child ended by itself."""
        with self._lock:
            self._process = None


_current: ContextVar[Call | None] = ContextVar("codekavach_mcp_call", default=None)


@contextlib.contextmanager
def running(call: Call) -> Iterator[None]:
    """Child processes started in the block belong to ``call``."""
    token = _current.set(call)
    try:
        yield
    finally:
        _current.reset(token)


def end_process_tree(process: "subprocess.Popen[Any]") -> None:
    """End ``process`` and everything it started, first by asking."""
    if sys.platform == "win32":
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(process.pid)],  # noqa: S607
                capture_output=True,
                check=False,
                timeout=30,
            )
        with contextlib.suppress(OSError):
            process.kill()
        return
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(process.pid, signal.SIGTERM)
        deadline = time.monotonic() + STOP_GRACE_SECONDS
        # The leader may be gone while a scan it started still closes its records.
        while time.monotonic() < deadline:
            process.poll()
            os.killpg(process.pid, 0)
            time.sleep(_POLL_SECONDS)
        os.killpg(process.pid, signal.SIGKILL)


def run_child(command: Sequence[str], cwd: str, timeout: float) -> str:
    """The standard output of ``command``, which belongs to the call that is running.

    Raises:
        CallCancelledError: the call was cancelled while it ran.
        TimeoutError: it ran longer than ``timeout`` seconds and was ended.
    """
    call = _current.get() or Call()
    process = call.start(command, cwd)
    try:
        output, _ = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        end_process_tree(process)
        process.communicate()
        raise TimeoutError from None
    finally:
        call.finished()
    if call.cancelled:
        raise CallCancelledError
    return output


__all__ = ["Call", "CallCancelledError", "end_process_tree", "run_child", "running"]
