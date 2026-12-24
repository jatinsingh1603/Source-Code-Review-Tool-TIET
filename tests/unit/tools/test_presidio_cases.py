"""``tools/presidio_cases.py``: the tables of a test file become labelled cases, by parsing only."""

import json
from pathlib import Path

import pytest
from tools import presidio_cases as tool

SOURCE = """
import something_that_does_not_exist
raise SystemExit("this file must never run")

@pytest.mark.parametrize(
    "text, expected_len, expected_positions",
    [
        ("id 12", 1, ((3, 5),)),
        ("none", 0, ()),
        ("bare 12", 1, (5, 7)),
        (make_text(), 1, ((0, 2),)),
    ],
)
def test_a(): ...

@pytest.mark.parametrize("value, valid", [("12", True)])
def test_b(): ...
"""


def test_the_literal_rows_are_read_and_the_others_are_counted() -> None:
    rows, skipped = tool.rows_of(SOURCE)
    assert [(row.text, row.positions) for row in rows] == [
        ("id 12", ((3, 5),)),
        ("none", ()),
        ("bare 12", ((5, 7),)),
    ]
    assert skipped == 1


def test_a_label_is_in_bytes_and_moves_with_the_field_name() -> None:
    case = tool.case_of(tool.Row("\u00e9 12", ((2, 4),)), "uan", "uan: ")
    (label,) = case["labels"]
    assert case["text"].encode()[label["start_byte"] : label["end_byte"]] == b"12"


def test_an_archive_becomes_two_corpora(tmp_path: Path) -> None:
    tests = tmp_path / "src" / "presidio-analyzer" / "tests"
    tests.mkdir(parents=True)
    for name in tool.RECOGNISERS:
        (tests / f"test_{name}_recognizer.py").write_text(SOURCE, encoding="utf-8")
    used, skipped = tool.convert(tmp_path / "src", tmp_path / "out")
    assert (used, skipped) == (3 * len(tool.RECOGNISERS), len(tool.RECOGNISERS))
    for corpus in ("as-written", "named"):
        lines = (tmp_path / "out" / corpus / "cases.jsonl").read_text("utf-8").splitlines()
        assert len(lines) == used and all(json.loads(line)["path"] for line in lines)


def test_an_archive_without_the_tables_is_refused(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        tool.convert(tmp_path, tmp_path / "out")
