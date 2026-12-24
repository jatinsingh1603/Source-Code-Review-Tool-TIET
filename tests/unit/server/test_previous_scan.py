"""A scan is compared with the last scan of its own branch, not with another branch's (#312)."""

from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import text

from codekavach.server.db.engine import Database
from codekavach.server.db.models import FindingRow, Project, ScanRow, utcnow
from codekavach.server.finding_query import FindingFilters, list_findings
from codekavach.server.insights import baseline_states, carry_triage, previous_scan, trends

# Two branches scanned in turn: (id, branch, fingerprints found).
SCANS = (
    ("main1", "main", ("a", "b")),
    ("pull1", "feature/pay", ("a", "b", "c")),
    ("main2", "main", ("a", "b")),
    ("pull2", "feature/pay", ("a", "c")),
    ("other", None, ("a",)),
)


@pytest.fixture
def db(tmp_path: Path) -> Iterator[Database]:
    database = Database(tmp_path / "server.db")
    start = utcnow() - timedelta(hours=1)
    with database.transaction() as session:
        session.add(Project(id="prj", name="A", source_type="path"))
        for n, (scan, branch, found) in enumerate(SCANS):
            at = start + timedelta(minutes=n)
            session.add(ScanRow(id=scan, project_id="prj", status="completed", git_branch=branch,
                                started_at=at, finished_at=at + timedelta(seconds=9)))  # fmt: skip
            session.flush()
            for fp in found:
                status = "false_positive" if (scan, fp) == ("pull1", "c") else "open"
                session.add(FindingRow(id=f"{scan}-{fp}", scan_id=scan, title=fp, severity="high",
                                       fingerprint=fp, status=status))  # fmt: skip
    yield database
    database.dispose()


@pytest.mark.parametrize(
    ("scan", "base"),
    [
        ("main1", None),
        ("pull1", "main1"),
        ("main2", "main1"),
        ("pull2", "pull1"),
        ("other", "pull2"),
    ],
)
def test_the_last_scan_of_the_branch_is_the_baseline(
    db: Database, scan: str, base: str | None
) -> None:
    with db.transaction() as session:
        row = session.get(ScanRow, scan)
        assert row is not None
        found = previous_scan(session, row)
        assert (found.id if found else None) == base


def test_new_and_fixed_do_not_mix_two_branches(db: Database) -> None:
    with db.transaction() as session:
        row = session.get(ScanRow, "main2")
        assert row is not None
        # the finding of the pull request was never on main, so main has not fixed it
        assert baseline_states(session, row, None) == (
            "main1", {"main2-a": "unchanged", "main2-b": "unchanged"}, [])  # fmt: skip
        series = trends(session, [s for n, *_ in SCANS if (s := session.get(ScanRow, n))])["scans"]
        assert [(p["scan_id"], p["new"], p["fixed"]) for p in series] == [
            ("main1", None, None), ("pull1", 1, 0), ("main2", 0, 0), ("pull2", 0, 1),
            ("other", 0, 1)]  # fmt: skip


def test_a_decision_made_on_the_branch_is_kept_after_main_was_scanned(db: Database) -> None:
    with db.transaction() as session:
        row = session.get(ScanRow, "pull2")
        assert row is not None and carry_triage(session, row) == 1
        kept = session.get(FindingRow, "pull2-c")
        assert kept is not None and kept.status == "false_positive"


def test_a_database_of_an_older_release_gets_the_column(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    first = Database(path)
    with first.transaction() as session:
        session.execute(text("ALTER TABLE scans DROP COLUMN git_branch"))
        session.add(Project(id="p", name="P", source_type="path"))
    first.dispose()
    second = Database(path)
    with second.transaction() as session:
        session.add(ScanRow(id="s", project_id="p", git_branch="main"))
    second.dispose()


def test_a_fixed_finding_lists_the_frameworks_its_own_scan_selected(db: Database) -> None:
    refs = [{"scheme": key, "id": "1", "title": "x"} for key in ("pci-dss", "sebi")]
    with db.transaction() as session:
        for number in ("pull1-b", "pull2-a"):
            row = session.get(FindingRow, number)
            assert row is not None
            row.data = {"compliance": refs}
        session.flush()
        page = list_findings(session, ["pull2"], FindingFilters(baseline_state="fixed,unchanged"),
                             settings={}, frameworks_of=lambda _scan: ("sebi",))  # fmt: skip
        shown = {item["id"]: (item["baseline_state"], item["frameworks"]) for item in page["items"]}
    assert shown["pull1-b"] == ("fixed", ["sebi"])
    assert shown["pull2-a"] == ("unchanged", ["sebi"])
