"""Flows through Java, Go, PHP and C# projects, from fixtures marked where they end (E17-02).

Each folder of ``tests/fixtures/taint/<language>`` is a small project. A line that ends in
``taint: <source>.<sink>`` must have exactly that candidate, and a line without one must have none,
so every fixture holds the vulnerable form and the safe one next to it.
"""

import re
from pathlib import Path

import pytest

from tests.support.taint_project import found, scan

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "taint"
MARK = re.compile(r"(?://|#) taint: ([\w.]+)\s*$")
CASES = sorted(f"{case.parent.name}/{case.name}" for case in FIXTURES.glob("*/*") if case.is_dir())


def project(case: str) -> dict[str, str]:
    root = FIXTURES / case
    return {
        path.relative_to(root).as_posix(): path.read_text(encoding="utf-8")
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def expected(files: dict[str, str]) -> list[tuple[str, str, int]]:
    return sorted(
        (f"taint.{mark[1]}", name, number)
        for name, code in files.items()
        for number, line in enumerate(code.splitlines(), start=1)
        if (mark := MARK.search(line)) is not None
    )


@pytest.mark.parametrize("case", CASES)
def test_the_marked_lines_and_no_others_have_a_flow(case: str, tmp_path: Path) -> None:
    files = project(case)
    wanted = expected(files)
    assert wanted, "a fixture marks at least one flow"
    seen = found(scan(tmp_path, files))
    assert ([w for w in wanted if w not in seen], [s for s in seen if s not in wanted]) == ([], [])
    assert seen == wanted  # and none of them twice
