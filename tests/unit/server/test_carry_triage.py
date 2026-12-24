"""A re-scan keeps the reviewer's triage of unchanged findings (fixed ones open again)."""

from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select

from codekavach.server.db.engine import Database
from codekavach.server.db.models import FindingEvent, FindingRow, Project, ScanRow, utcnow
from codekavach.server.insights import carry_triage


def _finding(scan: str, fp: str, status: str = "open", assignee: str | None = None) -> FindingRow:
    return FindingRow(id=f"{scan}-{fp}", scan_id=scan, title=fp, severity="high",
                      fingerprint=fp, status=status, assignee=assignee)  # fmt: skip


def test_the_latest_word_counts_also_when_it_was_given_on_a_diff_scan(tmp_path: Path) -> None:
    db = Database(tmp_path / "server.db")
    start = utcnow()

    def scan(name: str, minute: int, base: str | None = None) -> ScanRow:
        at = start + timedelta(minutes=minute)
        return ScanRow(id=name, project_id="prj_a", status="completed", base_scan_id=base,
                       started_at=at, finished_at=at + timedelta(seconds=5))  # fmt: skip

    def finding(of: str, fp: str, status: str, minute: int) -> FindingRow:
        row = _finding(of, fp, status)
        row.updated_at = start + timedelta(minutes=minute)
        return row

    with db.transaction() as session:
        session.add(Project(id="prj_a", name="A", source_type="sample"))
        session.flush()
        session.add_all([scan("scn_full01", 0), scan("scn_diff02", 1, "scn_full01"),
                         scan("scn_full03", 9)])  # fmt: skip
        session.flush()
        session.add_all([
            finding("scn_full01", "decided-on-diff", "open", 0),
            finding("scn_diff02", "decided-on-diff", "false_positive", 5),
            finding("scn_full01", "decided-on-full", "confirmed", 6),
            finding("scn_diff02", "decided-on-full", "open", 1),
            finding("scn_full01", "taken-back", "open", 7),
            finding("scn_diff02", "taken-back", "false_positive", 5),
            finding("scn_diff02", "only-on-diff", "false_positive", 5),
            *[_finding("scn_full03", fp) for fp in (
                "decided-on-diff", "decided-on-full", "taken-back", "only-on-diff")],
        ])  # fmt: skip
        session.flush()
        last = session.get(ScanRow, "scn_full03")
        assert last is not None
        assert carry_triage(session, last) == 3
        rows = session.scalars(select(FindingRow).where(FindingRow.scan_id == "scn_full03"))
        assert {row.fingerprint: row.status for row in rows} == {
            "decided-on-diff": "false_positive",
            "decided-on-full": "confirmed",
            "taken-back": "open",
            "only-on-diff": "false_positive",
        }
    db.dispose()


@pytest.mark.parametrize("main_scanned_at", [None, 0, 3])
def test_a_decision_on_a_pull_request_lasts_whatever_main_does(
    tmp_path: Path, main_scanned_at: int | None
) -> None:
    db = Database(tmp_path / "server.db")
    start = utcnow()

    def scan(name: str, minute: int, branch: str, base: str | None = None) -> ScanRow:
        at = start + timedelta(minutes=minute)
        return ScanRow(id=name, project_id="prj_a", status="completed", base_ref=base,
                       git_branch=branch, started_at=at,
                       finished_at=at + timedelta(seconds=5))  # fmt: skip

    with db.transaction() as session:
        session.add(Project(id="prj_a", name="A", source_type="sample"))
        session.flush()
        session.add_all([scan("scn_first1", 1, "pull/7", "c1"), scan("scn_other1", 1, "pull/8",
                         "c1"), scan("scn_again1", 9, "pull/7", "c2")])  # fmt: skip
        if main_scanned_at is not None:
            session.add(scan("scn_main01", main_scanned_at, "main"))
        session.flush()
        session.add_all([
            _finding("scn_first1", "one", "false_positive"), _finding("scn_again1", "one"),
            _finding("scn_other1", "two", "false_positive"), _finding("scn_again1", "two"),
        ])  # fmt: skip
        session.flush()
        last = session.get_one(ScanRow, "scn_again1")
        assert carry_triage(session, last) == 1
        rows = session.scalars(select(FindingRow).where(FindingRow.scan_id == "scn_again1"))
        assert {row.fingerprint: row.status for row in rows} == {
            "one": "false_positive",
            "two": "open",
        }
    db.dispose()


def test_carry_triage_keeps_decisions_and_reopens_fixed(tmp_path: Path) -> None:
    db = Database(tmp_path / "server.db")
    start = utcnow()
    with db.transaction() as session:
        session.add(Project(id="prj_a", name="A", source_type="sample"))
        session.add(
            ScanRow(
                id="scn_aaaaaa1",
                project_id="prj_a",
                status="completed",
                started_at=start,
                finished_at=start + timedelta(seconds=5),
            )
        )
        session.add(ScanRow(id="scn_bbbbbb2", project_id="prj_a", status="running",
                            started_at=start + timedelta(seconds=10)))  # fmt: skip
        session.flush()
        session.add_all([
            _finding("scn_aaaaaa1", "fp1", "confirmed", "asha"),
            _finding("scn_aaaaaa1", "fp2", "false_positive"),
            _finding("scn_aaaaaa1", "fp3", "fixed"),
            _finding("scn_aaaaaa1", "fp4", "accepted_risk"),
            _finding("scn_bbbbbb2", "fp1"),
            _finding("scn_bbbbbb2", "fp2"),
            _finding("scn_bbbbbb2", "fp3"),
            _finding("scn_bbbbbb2", "fp5"),
        ])  # fmt: skip
        session.flush()
        scan = session.get(ScanRow, "scn_bbbbbb2")
        assert scan is not None
        assert carry_triage(session, scan) == 2
    with db.transaction() as session:
        rows = {r.fingerprint: r for r in session.scalars(
            select(FindingRow).where(FindingRow.scan_id == "scn_bbbbbb2"))}  # fmt: skip
        assert rows["fp1"].status == "confirmed"
        assert rows["fp1"].assignee == "asha"
        assert rows["fp2"].status == "false_positive"
        assert rows["fp3"].status == "open"
        assert rows["fp5"].status == "open"
        events = list(session.scalars(select(FindingEvent)))
        assert {e.finding_id for e in events} == {"scn_bbbbbb2-fp1", "scn_bbbbbb2-fp2"}
        assert all("SCN-AAAAAA" in (e.comment or "") for e in events)
    db.dispose()


def test_an_accepted_risk_is_carried_with_its_end_and_reason(tmp_path: Path) -> None:
    db = Database(tmp_path / "server.db")
    start = utcnow()
    until = start.date() + timedelta(days=30)
    scans = ["scn_aaaaaa1", "scn_bbbbbb2", "scn_cccccc3"]
    with db.transaction() as session:
        session.add(Project(id="prj_a", name="A", source_type="sample"))
        for index, scan_id in enumerate(scans):
            session.add(ScanRow(id=scan_id, project_id="prj_a", status="completed",
                                started_at=start + timedelta(seconds=index),
                                finished_at=start + timedelta(seconds=index)))  # fmt: skip
        session.flush()
        held = _finding(scans[0], "held", "accepted_risk")
        held.risk_expires_on = until
        ended = _finding(scans[0], "ended", "accepted_risk")
        ended.risk_expires_on = start.date() - timedelta(days=1)
        session.add_all([held, ended])
        session.add_all(_finding(scan_id, fp) for scan_id in scans[1:] for fp in ("held", "ended"))
        session.flush()
        for comment, status in (("an older reason", "confirmed"), ("vendor fix due", held.status)):
            session.add(FindingEvent(finding_id=held.id, actor="asha", action="status",
                                     from_status="open", to_status=status,
                                     comment=comment))  # fmt: skip
        session.flush()
        for scan_id in scans[1:]:  # carried from the scan before, twice
            scan = session.get(ScanRow, scan_id)
            assert scan is not None
            assert carry_triage(session, scan) == 1
            session.flush()
    with db.transaction() as session:
        for scan_id, before in zip(scans[1:], ("SCN-AAAAAA", "SCN-BBBBBB"), strict=True):
            row = session.get(FindingRow, f"{scan_id}-held")
            assert row is not None
            assert (row.status, row.risk_expires_on) == ("accepted_risk", until)
            event = session.scalars(
                select(FindingEvent).where(FindingEvent.finding_id == row.id)
            ).one()
            assert event.comment is not None
            assert before in event.comment
            assert event.comment.endswith("unchanged. Reason: vendor fix due")
            over = session.get(FindingRow, f"{scan_id}-ended")
            assert over is not None
            assert (over.status, over.risk_expires_on) == ("open", None)
    db.dispose()


def test_carry_triage_without_a_previous_scan(tmp_path: Path) -> None:
    db = Database(tmp_path / "server.db")
    with db.transaction() as session:
        session.add(Project(id="prj_a", name="A", source_type="sample"))
        session.add(ScanRow(id="scn_cccccc3", project_id="prj_a", status="running",
                            started_at=utcnow()))  # fmt: skip
        session.flush()
        scan = session.get(ScanRow, "scn_cccccc3")
        assert scan is not None
        assert carry_triage(session, scan) == 0
    db.dispose()
