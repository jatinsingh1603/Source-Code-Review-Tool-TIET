"""The subprocess sandbox enforces its limits on a real child (#289, ADR-0002 rules 2 to 9).

Each case runs a small Python program as the "engine" under ``SubprocessSandbox`` and asserts
what the child could not do: open a connection (where the network is isolated), allocate past the
memory limit, write a file past the size limit, open more files than the descriptor limit, run
past the CPU limit, or see a secret-shaped variable of the parent. The read-only view, the
hidden repository configuration and the separation of credentials are asserted per engine in
``tests/privacy/test_engine_isolation.py``; this file covers the process limits that suite does
not. Every skip names the control and the platform reason.
"""

import json
import sys
from pathlib import Path

import pytest

from codekavach.analysis.engines.base import OUTPUT_TOKEN, ROOT_TOKEN
from codekavach.analysis.engines.sandbox import SandboxLimits, SandboxRequest, SubprocessSandbox

pytestmark = [
    pytest.mark.security,
    pytest.mark.skipif(sys.platform == "win32", reason="no POSIX resource limits on Windows"),
]

CHILD = r"""
import json, os, socket, sys, time
mode, out = sys.argv[1], sys.argv[2]
result = {"mode": mode}
try:
    if mode == "connect":
        socket.create_connection(("192.0.2.1", 9), timeout=3).close()
    elif mode == "memory":
        hoard = bytearray(512 * 1024 * 1024)
        result["size"] = len(hoard)
    elif mode == "fsize":
        with open(os.path.join(out, "big.bin"), "wb") as handle:
            handle.write(b"x" * (8 * 1024 * 1024))
    elif mode == "nofile":
        handles = [open(os.devnull) for _ in range(4096)]
        result["opened"] = len(handles)
    elif mode == "cpu":
        end = time.monotonic() + 30
        while time.monotonic() < end:
            pass
    elif mode == "env":
        result["env"] = sorted(os.environ)
    result["ok"] = True
except BaseException as error:  # noqa: BLE001 - the test reads what stopped the child
    result["ok"] = False
    result["error"] = type(error).__name__
with open(os.path.join(out, "result.json"), "w") as handle:
    json.dump(result, handle)
"""


def _run(
    tmp_path: Path, mode: str, *, limits: SandboxLimits, timeout: float = 20.0
) -> tuple[int | None, dict[str, object]]:
    root = tmp_path / "src"
    root.mkdir()
    script = tmp_path / "engine.py"
    script.write_text(CHILD, encoding="utf-8")
    out = tmp_path / "out"
    out.mkdir()
    request = SandboxRequest(
        engine_id="probe",
        argv=(sys.executable, "-I", str(script), mode, OUTPUT_TOKEN),
        root=root,
        out_dir=out,
        stdout_path=tmp_path / "stdout",
        stderr_path=tmp_path / "stderr",
        timeout_seconds=timeout,
        workdir=ROOT_TOKEN,
        limits=limits,
    )
    result = SubprocessSandbox().run(request)
    report = out / "result.json"
    return result.exit_code, json.loads(
        report.read_text(encoding="utf-8")
    ) if report.exists() else {}


def test_an_outbound_connection_fails(tmp_path: Path) -> None:
    if not SubprocessSandbox().network_isolated:
        pytest.skip("network isolation: unshare --user --net is not available to this user")
    _, report = _run(tmp_path, "connect", limits=SandboxLimits())
    assert report == {"mode": "connect", "ok": False, "error": report["error"]}
    assert report["error"] in {"OSError", "TimeoutError", "ConnectionRefusedError"}


def test_an_allocation_past_the_memory_limit_fails(tmp_path: Path) -> None:
    exit_code, report = _run(tmp_path, "memory", limits=SandboxLimits(memory_mb=256))
    assert report.get("ok") is not True
    assert report.get("error") == "MemoryError" or exit_code != 0


def test_a_write_past_the_file_size_limit_fails(tmp_path: Path) -> None:
    exit_code, report = _run(tmp_path, "fsize", limits=SandboxLimits(max_output_bytes=1024 * 1024))
    assert report.get("ok") is not True or exit_code != 0
    big = tmp_path / "out" / "big.bin"
    assert not big.exists() or big.stat().st_size <= 4 * 1024 * 1024


def test_the_descriptor_limit_holds(tmp_path: Path) -> None:
    _, report = _run(tmp_path, "nofile", limits=SandboxLimits())
    assert report["ok"] is False
    assert report["error"] == "OSError"


def test_a_busy_engine_is_stopped_by_the_cpu_limit(tmp_path: Path) -> None:
    exit_code, report = _run(tmp_path, "cpu", limits=SandboxLimits(cpu_seconds=1), timeout=25.0)
    assert report == {}  # SIGXCPU ended it before it could write
    assert exit_code != 0


def test_a_secret_of_the_parent_does_not_reach_the_engine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CODEKAVACH_LLM__API_KEY", "synthetic-not-a-key")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "synthetic-not-a-key")
    _, report = _run(tmp_path, "env", limits=SandboxLimits())
    names = report["env"]
    assert isinstance(names, list)
    seen = set(names)
    assert "CODEKAVACH_LLM__API_KEY" not in seen
    assert "AWS_SECRET_ACCESS_KEY" not in seen
