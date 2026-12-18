"""The per-package coverage floor (E28-01): codekavach.privacy at 95 per cent."""

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[3]


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / "dev" / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


check = _load("check_package_coverage")

REPORT = """<?xml version="1.0" ?>
<coverage><packages><package name="p"><classes>
<class filename="codekavach/privacy/a.py"><lines>
<line number="1" hits="1"/>
<line number="2" hits="1" branch="true" condition-coverage="50% (1/2)"/>
<line number="3" hits="0"/>
</lines></class>
<class filename="/tmp/copy/codekavach/privacy/a.py"><lines>
<line number="1" hits="0"/></lines></class>
<class filename="codekavach/llm/b.py"><lines><line number="1" hits="0"/></lines></class>
</classes></package></packages></coverage>
"""


def _report(tmp_path: Path) -> Path:
    path = tmp_path / "coverage.xml"
    path.write_text(REPORT, encoding="utf-8")
    return path


def test_only_the_package_counts_lines_and_branches(tmp_path: Path) -> None:
    found = check.package_coverage(_report(tmp_path), "codekavach/privacy")
    assert (found.files, found.lines, found.lines_hit, found.branches, found.branches_hit) == (
        1,
        3,
        2,
        2,
        1,
    )
    assert found.percent == pytest.approx(60.0)


def test_below_the_floor_fails_and_above_passes(tmp_path: Path) -> None:
    report = str(_report(tmp_path))
    assert check.main(["--xml", report, "--floor", "95"]) == 1
    assert check.main(["--xml", report, "--floor", "50"]) == 0


def test_a_missing_report_or_package_is_an_error_not_a_pass(tmp_path: Path) -> None:
    assert check.main(["--xml", str(tmp_path / "none.xml")]) == 2
    assert check.main(["--xml", str(_report(tmp_path)), "--package", "codekavach/vault"]) == 2


def test_the_repository_floor_is_unchanged() -> None:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "fail_under = 85" in text
