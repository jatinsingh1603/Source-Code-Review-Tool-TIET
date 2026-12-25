"""Refusals a client can repeat at will do not fill the audit log, and none goes unmentioned."""

import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from sqlalchemy import select

from codekavach.server import audit
from codekavach.server.audit import LISTED_PER_WINDOW, REPEATED_ACTION, WINDOW_SECONDS, Repeats
from codekavach.server.db.engine import Database
from codekavach.server.db.models import AuditEvent


def _item(actor: str = "eve", action: str = "GET /x", outcome: str = "denied",
          client: str = "10.0.0.1", tenant: str | None = "t1") -> dict[str, Any]:  # fmt: skip
    return {"at": datetime(2026, 1, 1, tzinfo=UTC), "actor": actor, "action": action,
            "resource": "settings:write", "outcome": outcome, "client": client, "detail": {},
            "tenant_id": tenant}  # fmt: skip


def test_the_same_refusal_is_listed_once_a_minute_and_the_rest_are_counted() -> None:
    now = [0.0]
    repeats = Repeats(lambda: now[0])
    assert [repeats.admit(_item()) for _ in range(5)] == [True] + [False] * 4
    assert repeats.ended() == []
    now[0] = WINDOW_SECONDS
    (summary,) = repeats.ended()
    assert (summary["action"], summary["actor"], summary["outcome"]) == (
        REPEATED_ACTION, "eve", "denied",
    )  # fmt: skip
    assert summary["detail"] == {"events": 4, "seconds": 60}
    assert summary["tenant_id"] == "t1"
    assert repeats.admit(_item())  # a new minute


def test_different_refusals_of_one_caller_are_listed_up_to_a_number() -> None:
    repeats = Repeats(lambda: 0.0)
    made = [repeats.admit(_item(action=f"GET /projects/{index}")) for index in range(500)]
    assert made.count(True) == LISTED_PER_WINDOW
    assert repeats.admit(_item(actor="somebody else"))
    assert repeats.admit(_item(tenant="t2"))


def test_failed_sign_ins_are_counted_by_address_whatever_name_is_typed() -> None:
    repeats = Repeats(lambda: 0.0)
    made = [
        repeats.admit(_item(actor=f"name{index}", action="auth.login", outcome="failed"))
        for index in range(100)
    ]
    assert made.count(True) == LISTED_PER_WINDOW
    (summary,) = repeats.ended(everything=True)
    assert summary["actor"] == "several" and summary["detail"]["events"] == 80


def test_what_somebody_was_allowed_to_do_and_a_failed_job_are_always_listed() -> None:
    repeats = Repeats(lambda: 0.0)
    assert all(repeats.admit(_item(outcome="allowed")) for _ in range(100))
    assert all(repeats.admit(_item(action="scan.run", outcome="failed")) for _ in range(100))


def test_closing_writes_the_count_and_the_chain_holds(tmp_path: Path) -> None:
    db = Database(tmp_path / "server.db")
    for _ in range(300):
        audit.record(db, actor="eve", action="PUT /settings", outcome="denied", client="c")
    audit.close(db)
    with db.transaction() as session:
        rows = session.scalars(select(AuditEvent).order_by(AuditEvent.id)).all()
        assert [row.action for row in rows] == ["PUT /settings", REPEATED_ACTION]
        assert rows[1].detail["events"] == 299
        assert audit.verify_audit_chain(session) == (True, 2)
    db.dispose()


def test_a_long_or_odd_value_is_cut_to_its_column_and_kept_in_the_detail(tmp_path: Path) -> None:
    db = Database(tmp_path / "server.db")
    path = f"DELETE /api/v1/projects/{'p' * 70_000}"
    audit.record(db, actor="a\0b", action=path, outcome="denied", client="c", detail={"k": 1})
    audit.close(db)
    with db.transaction() as session:
        row = session.scalars(select(AuditEvent)).one()
        assert (row.actor, row.action) == ("a\N{REPLACEMENT CHARACTER}b", path[:64])
        assert row.detail == {"k": 1, "in_full": {"action": path[: audit.IN_FULL]}}
        assert audit.verify_audit_chain(session) == (True, 1)
    db.dispose()


def test_two_processes_append_to_one_chain(tmp_path: Path) -> None:
    """The API and a worker write to the same log, each with a writer of its own."""
    writers = [Database(tmp_path / "server.db") for _ in range(2)]

    def write(db: Database, name: str) -> None:
        for index in range(60):
            audit.record(db, actor=name, action=f"act{index}")
        audit.close(db)

    threads = [
        threading.Thread(target=write, args=(db, f"process{number}"))
        for number, db in enumerate(writers)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    with writers[0].transaction() as session:
        assert audit.verify_audit_chain(session) == (True, 120)
    for db in writers:
        db.dispose()
