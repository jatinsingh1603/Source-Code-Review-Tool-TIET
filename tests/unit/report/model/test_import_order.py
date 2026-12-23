"""The report packages use each other, so each must be importable first."""

import subprocess
import sys

import pytest


@pytest.mark.parametrize("first", ["report.narrative", "report.model", "report.narrative.llm"])
def test_the_package_can_be_the_first_one_imported(first: str) -> None:
    code = (
        f"import codekavach.{first}\n"
        "from codekavach.report.model import build_report_document\n"
        "assert callable(build_report_document)\n"
    )
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr[-500:]
