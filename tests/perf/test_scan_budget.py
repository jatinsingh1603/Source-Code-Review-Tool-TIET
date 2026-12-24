"""What one whole scan of the sample project costs.

The counts say why it is cheap: the installed distributions are read once per process, and a rule
file once, however many stages ask for the plugins and the rules. The budget covers everything
between the start of the program and its end, imports, key derivation and reports included.
"""

import collections
import importlib.metadata
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from codekavach.analysis.rules import loader
from codekavach.core.plugins import discovery
from tests.integration.test_privacy_pipeline import (
    ENV,
    PASSPHRASE_VARIABLE,
    copy_fixture,
    scan,
)
from tests.support.perf import assert_within_budget, timed

pytestmark = pytest.mark.perf
PASSPHRASE = "synthetic passphrase for tests only"
SCAN_SECONDS = 20.0
THRESHOLD_EXCEEDED = 1


def test_a_scan_reads_the_plugins_and_each_rule_file_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(PASSPHRASE_VARIABLE, PASSPHRASE)
    root = copy_fixture(tmp_path)
    discoveries: list[object] = []
    installed = importlib.metadata.entry_points

    def entry_points(**selected: Any) -> object:
        discoveries.append(selected)
        return installed(**selected)

    read: collections.Counter[str] = collections.Counter()
    read_text = loader.read_text

    def counted(path: Path, **limits: int) -> str:
        read[str(path)] += 1
        return read_text(path, **limits)

    monkeypatch.setattr(importlib.metadata, "entry_points", entry_points)
    monkeypatch.setattr(loader, "read_text", counted)
    monkeypatch.setattr(loader, "_packs", {})
    discovery._installed.cache_clear()
    scan(root)
    assert len(discoveries) == 1
    rules = [count for path, count in read.items() if "/packs/" in path]
    assert len(rules) > 100 and max(rules) == 1


def test_a_scan_of_the_sample_project_stays_within_its_budget(tmp_path: Path) -> None:
    root = copy_fixture(tmp_path)
    command = [sys.executable, "-m", "codekavach", "scan", str(root), "--provider", "mock"]
    environment = {
        **os.environ,
        **ENV,
        PASSPHRASE_VARIABLE: PASSPHRASE,
        "CODEKAVACH_HOME": str(tmp_path / "home"),
    }
    done, seconds = timed(
        lambda: subprocess.run(
            command, cwd=root, env=environment, capture_output=True, text=True, check=False
        )
    )
    assert done.returncode == THRESHOLD_EXCEEDED, done.stderr[-2000:]
    assert re.search(r"payloads recorded: [1-9]", done.stderr + done.stdout)
    assert_within_budget(seconds, SCAN_SECONDS, label="scan of the sample project")
