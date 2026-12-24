"""The server review names every item of the standard once, and tests that exist (#290).

Whether a judgement is right is for its reader. This keeps the page from leaving an item out, from
naming a test that is gone, and from listing a failure that its first table does not explain.
"""

import re
from collections import Counter
from pathlib import Path
from typing import Final

ROOT: Final = Path(__file__).resolve().parents[3]
PAGE: Final = ROOT / "docs" / "security" / "server-review.md"
RESULTS: Final = {"Pass", "Fail", "Not assessed", "Not applicable"}
# ASVS 5.0.0: how many items of level 1 or 2 each section has; they are numbered from 1.
SECTIONS: Final = {
    "1.1": 2, "1.2": 9, "1.3": 11, "1.4": 3, "1.5": 2, "2.1": 3, "2.2": 3, "2.3": 4, "2.4": 1,
    "3.2": 2, "3.3": 4, "3.4": 6, "3.5": 5, "3.7": 2, "4.1": 3, "4.2": 1, "4.3": 2, "4.4": 4,
    "5.1": 1, "5.2": 3, "5.3": 2, "5.4": 3, "6.1": 3, "6.2": 12, "6.3": 4, "6.4": 4, "6.5": 5,
    "6.6": 3, "6.8": 4, "7.1": 3, "7.2": 4, "7.3": 2, "7.4": 5, "7.5": 2, "7.6": 2, "8.1": 2,
    "8.2": 3, "8.3": 1, "8.4": 1, "9.1": 3, "9.2": 4, "10.1": 2, "10.2": 2, "10.3": 4, "10.4": 11,
    "10.5": 5, "10.6": 2, "10.7": 3, "11.1": 2, "11.2": 3, "11.3": 3, "11.4": 4, "11.5": 1,
    "11.6": 1, "12.1": 3, "12.2": 2, "12.3": 4, "13.1": 1, "13.2": 5, "13.3": 2, "13.4": 5,
    "14.1": 2, "14.2": 4, "14.3": 3, "15.1": 3, "15.2": 3, "15.3": 7, "16.1": 1, "16.2": 5,
    "16.3": 4, "16.4": 3, "16.5": 3, "17.1": 1, "17.2": 4, "17.3": 2,
}  # fmt: skip
ITEMS: Final = {f"{key}.{n}" for key, count in SECTIONS.items() for n in range(1, count + 1)}


def _rows(text: str) -> list[list[str]]:
    lines = [line for line in text.splitlines() if re.match(r"\| \d", line)]
    return [[cell.strip() for cell in line.strip("|").split("|")] for line in lines]


def _tables() -> tuple[list[list[str]], list[list[str]]]:
    open_items, results = PAGE.read_text(encoding="utf-8").split("## Encoding", 1)
    return _rows(open_items), _rows(results)


def test_every_item_has_one_result() -> None:
    _open, rows = _tables()
    seen = Counter(item for row in rows for item in row[0].split(", "))
    assert len(ITEMS) == 253
    assert set(seen) == ITEMS
    assert [item for item, times in seen.items() if times > 1] == []
    assert {row[2] for row in rows} == RESULTS
    assert [row[0] for row in rows if row[2] == "Pass" and not row[3]] == []


def test_every_failure_is_explained_at_the_top() -> None:
    explained, rows = _tables()
    failed = {item for row in rows if row[2] == "Fail" for item in row[0].split(", ")}
    assert failed == {item for row in explained for item in row[0].split(", ")}


def test_every_named_test_exists() -> None:
    text = PAGE.read_text(encoding="utf-8")
    files: dict[str, str] = {}
    for path in (ROOT / "tests").rglob("test_*.py"):  # some names occur twice
        files[path.name] = files.get(path.name, "") + path.read_text(encoding="utf-8")
    named = re.findall(r"`(test_\w+\.py)(?:::(test_\w+))?`", text)
    assert len(named) > 50
    for file, test in named:
        assert file in files, file
        assert not test or f"def {test}(" in files[file], test
    for named_path in re.findall(r"`((?:ui/)?tests/[\w./-]+)`", text):
        assert (ROOT / named_path).is_file(), named_path
