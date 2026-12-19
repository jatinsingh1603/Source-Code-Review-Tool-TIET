"""The resumable sync state: location, permissions, resume and counters (E34-02)."""

import json
import os
import stat
from pathlib import Path

import pytest

from codekavach.core.store.layout import StateLayoutError
from codekavach.integrations.github.state import load_state, state_path

SCAN = "scan_01J0000000000000000000000A"


def test_the_state_lives_under_github_sync_with_mode_0600(tmp_path: Path) -> None:
    state = load_state(tmp_path, SCAN, "o/r")
    state.record("create", "k1", 7)
    path = state_path(tmp_path, SCAN, "o/r")
    assert path == tmp_path / "github" / "sync" / f"{SCAN}__o__r.json"
    assert path.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    stored = json.loads(path.read_text(encoding="utf-8"))
    assert stored["created"] == {"k1": 7} and stored["last_processed"] == "k1"


def test_a_resumed_state_carries_every_outcome_and_the_counters(tmp_path: Path) -> None:
    first = load_state(tmp_path, SCAN, "o/r")
    first.record("create", "a", 1)
    first.record("reopen", "b", 2)
    first.record("close", "c", 3)
    first.record("skip", "d", reason="guard_secret_detected")
    resumed = load_state(tmp_path, SCAN, "o/r")
    assert resumed.counters() == {
        "created": 1, "updated": 0, "reopened": 1, "closed": 1, "skipped": 1,
    }  # fmt: skip
    assert resumed.skipped == {"d": "guard_secret_detected"}
    assert resumed.resume_token == f"{SCAN}@o/r"
    resumed.record("create", "d", 4)
    assert "d" not in resumed.skipped


def test_a_state_of_another_scan_or_a_broken_file_starts_fresh(tmp_path: Path) -> None:
    path = state_path(tmp_path, SCAN, "o/r")
    path.parent.mkdir(parents=True)
    path.write_text("{not json", encoding="utf-8")
    assert load_state(tmp_path, SCAN, "o/r").created == {}
    path.write_text(json.dumps({"scan_id": "other", "repo": "o/r", "created": {"x": 1}}))
    assert load_state(tmp_path, SCAN, "o/r").created == {}


def test_a_hostile_repository_name_cannot_leave_the_state_directory(tmp_path: Path) -> None:
    path = state_path(tmp_path, SCAN, "../../etc/passwd")
    assert path.is_relative_to(tmp_path)
    with pytest.raises(StateLayoutError):
        from codekavach.core.store.layout import StateLayout  # noqa: PLC0415

        StateLayout(tmp_path).contain(tmp_path / ".." / "x")


def test_forget_drops_a_marker_from_every_table(tmp_path: Path) -> None:
    state = load_state(tmp_path, SCAN, "o/r")
    state.record("create", "k", 1)
    state.forget("k")
    assert state.counters()["created"] == 0
