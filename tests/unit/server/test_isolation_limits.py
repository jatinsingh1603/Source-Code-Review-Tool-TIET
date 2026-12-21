"""The resource limits a scan process sets on itself."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from codekavach.server.config import ServerConfig
from codekavach.server.jobs.isolation import Limits, apply_limits


def test_limits_come_from_the_config(tmp_path: Path) -> None:
    config = ServerConfig(data_dir=tmp_path, scan_memory_mb=512, scan_cpu_seconds=60)
    limits = Limits.of(config)
    assert (limits.memory_mb, limits.cpu_seconds) == (512, 60)
    with pytest.raises(ValueError, match="thread or process"):
        ServerConfig(data_dir=tmp_path, scan_isolation="container")


@pytest.mark.skipif(os.name == "nt", reason="POSIX resource limits")
def test_a_child_cannot_take_more_memory_than_its_limit() -> None:
    code = (
        "from codekavach.server.jobs.isolation import Limits, apply_limits\n"
        "print(apply_limits(Limits(memory_mb=256, open_files=64)))\n"
        "try:\n    block = bytearray(512 * 1024 * 1024)\n"
        "except MemoryError:\n    print('refused')\n"
    )
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert "address_space" in out.stdout and "open_files" in out.stdout
    assert "refused" in out.stdout


def test_no_limit_means_nothing_is_changed() -> None:
    assert apply_limits(Limits()) == []
