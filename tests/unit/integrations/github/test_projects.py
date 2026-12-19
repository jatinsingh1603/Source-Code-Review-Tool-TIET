"""Projects v2: field and option resolution, iteration choice, missing fields (E34-02)."""

import datetime as dt
from typing import Any

import pytest
from tests.support.github_fake import FakeGitHub

from codekavach.integrations.github.projects import current_iteration, load_board, sync_board

ITERATIONS = [
    {"id": "it1", "startDate": "2026-12-01", "duration": 14},
    {"id": "it2", "startDate": "2026-12-15", "duration": 14},
]


def select(name: str, *options: str) -> dict[str, Any]:
    return {
        "id": f"F_{name}",
        "name": name,
        "dataType": "SINGLE_SELECT",
        "options": [{"id": f"O_{name}_{o}", "name": o} for o in options],
    }


def full_board() -> list[dict[str, Any]]:
    return [
        select("Status", "Todo", "In Progress", "Done"),
        select("Severity", "Critical", "High", "Medium", "Low", "Info"),
        select("CWE", "CWE-89"),
        {"id": "F_Sprint", "name": "Sprint", "dataType": "ITERATION",
         "configuration": {"iterations": ITERATIONS}},
    ]  # fmt: skip


@pytest.mark.parametrize(
    ("today", "expected"),
    [
        (dt.date(2026, 12, 1), "it1"),
        (dt.date(2026, 12, 14), "it1"),
        (dt.date(2026, 12, 15), "it2"),  # the boundary day belongs to the next iteration
        (dt.date(2026, 12, 29), None),
        (dt.date(2026, 11, 30), None),
    ],
)
def test_the_current_iteration_at_its_boundaries(today: dt.date, expected: str | None) -> None:
    assert current_iteration(ITERATIONS, today) == expected


def test_fields_and_options_resolve_case_blind() -> None:
    fake = FakeGitHub(board_fields=full_board())
    board = load_board(fake.client(), "o", 1)
    assert board.option("severity", "HIGH") == ("F_Severity", "O_Severity_High")
    assert board.option("severity", "unknown") is None


def test_a_new_item_gets_status_severity_cwe_and_the_sprint() -> None:
    fake = FakeGitHub(board_fields=full_board())
    item = {"node_id": "I_1", "severity": "high", "cwe": ["CWE-89"], "status": "todo"}
    result = sync_board(fake.client(), "o", 1, [item], today=dt.date(2026, 12, 19))
    values = fake.board_items["I_1"]["values"]
    assert values == {
        "F_Status": "O_Status_Todo", "F_Severity": "O_Severity_High",
        "F_CWE": "O_CWE_CWE-89", "F_Sprint": "it2",
    }  # fmt: skip
    assert result == {"added": 1, "fields_set": 4, "skipped": []}


def test_a_fixed_item_moves_to_done_and_keeps_its_sprint() -> None:
    fake = FakeGitHub(board_fields=full_board())
    item = {"node_id": "I_1", "severity": "high", "cwe": [], "status": "done"}
    sync_board(fake.client(), "o", 1, [item], today=dt.date(2026, 12, 19))
    assert fake.board_items["I_1"]["values"] == {
        "F_Status": "O_Status_Done", "F_Severity": "O_Severity_High",
    }  # fmt: skip


def test_missing_fields_are_created_when_the_token_allows() -> None:
    fake = FakeGitHub(board_fields=[])
    item = {"node_id": "I_1", "severity": "medium", "cwe": ["CWE-22"], "status": "todo"}
    result = sync_board(fake.client(), "o", 1, [item], today=dt.date(2026, 12, 19))
    names = {f["name"] for f in fake.board_fields}
    assert names == {"Status", "Severity", "CWE", "Sprint"}
    assert "board_no_current_iteration" in result["skipped"]
    assert fake.board_items["I_1"]["values"]["F_CWE"] == "O_CWE_CWE-22"


def test_missing_fields_are_skipped_reasons_when_the_token_cannot() -> None:
    fake = FakeGitHub(board_fields=[], can_create_fields=False)
    item = {"node_id": "I_1", "severity": "medium", "cwe": [], "status": "todo"}
    result = sync_board(fake.client(), "o", 1, [item], today=dt.date(2026, 12, 19))
    assert result["added"] == 1 and result["fields_set"] == 0
    assert set(result["skipped"]) == {
        "board_field_missing:Status", "board_field_missing:Severity",
        "board_field_missing:CWE", "board_field_missing:Sprint",
    }  # fmt: skip


def test_a_missing_option_is_reported_not_created() -> None:
    fake = FakeGitHub(board_fields=full_board())
    item = {"node_id": "I_1", "severity": "high", "cwe": ["CWE-1"], "status": "todo"}
    result = sync_board(fake.client(), "o", 1, [item], today=dt.date(2026, 12, 19))
    assert "board_option_missing:CWE:CWE-1" in result["skipped"]
