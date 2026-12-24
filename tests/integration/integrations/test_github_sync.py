"""The whole GitHub sync over an in-memory GitHub: lifecycle, board, refusals, resume (E34-02)."""

import datetime as dt
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from tests.support.github_fake import FakeGitHub, finding

from codekavach.config import Settings
from codekavach.integrations.github import run_github_sync
from codekavach.integrations.github.findings import normalize_all
from codekavach.integrations.github.render import parse_marker
from codekavach.integrations.github.sync import SyncOptions, sync_scan

TODAY = dt.date(2026, 12, 19)


class Scan:
    def __init__(self, findings: list[dict[str, Any]], scan_id: str = "scan_A") -> None:
        self.findings = findings
        self.id = scan_id


def config(**github: Any) -> Settings:
    return Settings.model_validate(
        {"integrations": {"github": {"enabled": True, "project_owner": "o", **github}}}
    )


def board_fields() -> list[dict[str, Any]]:
    def select(name: str, *options: str) -> dict[str, Any]:
        return {"id": f"F_{name}", "name": name,
                "options": [{"id": f"O_{name}_{o}", "name": o} for o in options]}  # fmt: skip

    return [
        select("Status", "Todo", "Done"),
        select("Severity", "High", "Critical"),
        select("CWE", "CWE-89"),
        {
            "id": "F_Sprint",
            "name": "Sprint",
            "configuration": {
                "iterations": [{"id": "it", "startDate": "2026-12-15", "duration": 14}]
            },
        },
    ]


def run(fake: FakeGitHub, scan: Scan, cfg: Settings | None = None, **kw: Any) -> Any:
    return run_github_sync(
        scan, cfg or config(), repo="o/r", project=kw.pop("project", 1), issues=True,
        board=kw.pop("board", True), dry_run=kw.pop("dry_run", False), client=fake.client(),
        today=TODAY, **kw,
    )  # fmt: skip


def test_the_lifecycle_create_noop_close_reopen_with_board_calls() -> None:
    fake = FakeGitHub(board_fields=board_fields())
    scan = Scan([finding(1), finding(2, "critical")])
    first = run(fake, scan)
    assert (first["created"], first["status"]) == (2, "complete")
    assert first["board"] == {"added": 2, "fields_set": 8, "skipped": []}
    assert fake.board_items["I_1"]["values"]["F_Sprint"] == "it"
    assert set(fake.labels) == {
        "codekavach", "codekavach:severity:high", "codekavach:severity:critical",
        "codekavach:cwe-89",
    }  # fmt: skip
    writes = list(fake.writes())
    again = run(fake, scan)
    assert (again["created"], again["updated"], again["closed"]) == (0, 0, 0)
    assert fake.writes()[len(writes) :] == []  # an unchanged re-sync writes nothing
    closed = run(fake, Scan([finding(2, "critical")]))
    # The critical finding is created first, so finding 1 is issue 2.
    assert closed["closed"] == 1 and fake.issues[1]["state"] == "closed"
    assert fake.board_items["I_2"]["values"]["F_Status"] == "O_Status_Done"
    back = run(fake, scan)
    assert back["reopened"] == 1 and fake.issues[1]["state"] == "open"
    assert fake.board_items["I_2"]["values"]["F_Status"] == "O_Status_Todo"


def by_an_older_version(found: dict[str, Any], **changes: Any) -> dict[str, Any]:
    """``found`` as the current version reports it, after an older one filed it as ``found``."""
    now = {**found, "fingerprint": "ckfp1:" + "f" * 32, **changes}
    return {**now, "earlier_fingerprints": ["ckfp1:" + "0" * 32, found["fingerprint"]]}


@pytest.mark.parametrize("advisory", [False, True])
def test_an_issue_of_an_older_version_is_taken_over_not_doubled(advisory: bool) -> None:
    fake = FakeGitHub()
    cfg = config(advisory_mode=advisory)
    old = finding(1)
    run(fake, Scan([old]), cfg, board=False)
    now = by_an_older_version(old, title="A better title")
    run(fake, Scan([now]), cfg, board=False)
    kept = fake.advisories if advisory else fake.issues
    assert len(kept) == 1
    text = kept[0]["description" if advisory else "body"]
    assert parse_marker(text) == now["fingerprint"]
    assert advisory or kept[0]["state"] == "open"


def test_an_issue_of_another_file_with_the_same_older_fingerprint_is_left_alone() -> None:
    fake = FakeGitHub()
    old = finding(1)
    run(fake, Scan([old]), board=False)
    other = [{**old["locations"][0], "path": "other/" + old["locations"][0]["path"]}]
    result = run(fake, Scan([old, by_an_older_version(old, locations=other)]), board=False)
    assert (result["created"], result["updated"], len(fake.issues)) == (1, 0, 2)


def test_a_public_repository_is_refused_without_the_acknowledgement() -> None:
    fake = FakeGitHub(visibility="public")
    result = run(fake, Scan([finding(1)]))
    assert result["status"] == "refused"
    assert result["skipped_reasons"] == {"public_repo_unacknowledged": 1}
    assert fake.writes() == [] and fake.log == [("GET", "/repos/o/r")]


def test_an_acknowledged_public_repository_gets_the_minimal_body() -> None:
    fake = FakeGitHub(visibility="public")
    cfg = config(public_repo_ack=True, detail_level="minimal")
    result = run(fake, Scan([finding(1)]), cfg, board=False)
    assert result["created"] == 1
    body = fake.issues[0]["body"]
    assert "### Evidence" not in body and "SELECT" not in body and "parameterised" not in body
    assert "public repository" in body


def test_a_dry_run_previews_the_requests_and_the_first_body_and_writes_nothing() -> None:
    fake = FakeGitHub()
    result = run(fake, Scan([finding(1), finding(2)]), dry_run=True)
    assert fake.writes() == []
    assert result["preview"]["requests_planned"] == 2
    assert result["preview"]["first_body"].startswith("<!-- codekavach-fingerprint: ckfp1:")


def test_the_parent_issue_attaches_children_and_degrades_to_references() -> None:
    fake = FakeGitHub()
    result = run(fake, Scan([finding(1), finding(2)]), config(parent_issue=True), board=False)
    assert result["parent"] == {"number": 3, "attached": 2, "downgraded": False}
    assert fake.sub_issues == {3: [1001, 1002]}
    assert "codekavach:audit:scan_A" in fake.issues[0]["labels"]
    old = FakeGitHub(sub_issues=False)
    result = run(old, Scan([finding(1), finding(2)]), config(parent_issue=True), board=False)
    assert result["parent"]["downgraded"] is True
    assert "- #1" in old.issues[2]["body"] and "- #2" in old.issues[2]["body"]


def test_advisory_mode_raises_drafts_or_falls_back_to_issues() -> None:
    fake = FakeGitHub()
    scan = Scan([finding(1, "critical"), finding(2, "medium")])
    result = run(fake, scan, config(advisory_mode=True), board=False)
    assert result["advisories"] == {"created": 1, "updated": 0}
    assert len(fake.advisories) == 1 and len(fake.issues) == 1
    again = run(fake, scan, config(advisory_mode=True), board=False)
    assert again["advisories"] == {"created": 0, "updated": 0} and again["created"] == 0
    blocked = FakeGitHub(advisories=False)
    result = run(blocked, scan, config(advisory_mode=True), board=False)
    assert result["advisories"]["fallback"] == "advisory_permission_missing"
    assert len(blocked.issues) == 2


def test_a_rate_limited_run_is_partial_and_the_next_run_finishes(tmp_path: Path) -> None:
    fake = FakeGitHub()
    views = normalize_all([finding(n) for n in range(1, 6)])
    options = SyncOptions()
    fake.fail_after(6)  # three label requests and three issues
    first = sync_scan(
        views, scan_id="scan_A", repo="o/r", client=fake.client(), dry_run=False,
        options=options, state_dir=tmp_path,
    )  # fmt: skip
    assert first["status"] == "partial" and first["resume_token"] == "scan_A@o/r"
    assert len(fake.issues) == 3
    fake.writes_left = None
    second = sync_scan(
        views, scan_id="scan_A", repo="o/r", client=fake.client(), dry_run=False,
        options=options, state_dir=tmp_path,
    )  # fmt: skip
    assert second["status"] == "complete" and second["created"] == 2
    assert len(fake.issues) == 5 and len(fake.markers()) == 5


@settings(
    max_examples=25, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
)
@given(
    numbers=st.sets(st.integers(1, 40), min_size=1, max_size=12),
    severities=st.lists(
        st.sampled_from(["low", "medium", "high", "critical"]), min_size=12, max_size=12
    ),
    cut=st.integers(0, 14),
)
def test_resuming_creates_the_same_markers_as_an_uninterrupted_run(
    tmp_path_factory: Any, numbers: set[int], severities: list[str], cut: int
) -> None:
    raw = [finding(n, severities[i]) for i, n in enumerate(sorted(numbers))]
    views = normalize_all(raw)
    options = SyncOptions(min_severity="low", group_below="medium")
    whole = FakeGitHub()
    sync_scan(views, scan_id="s", repo="o/r", client=whole.client(), dry_run=False, options=options)
    broken = FakeGitHub()
    state = tmp_path_factory.mktemp("state")
    broken.fail_after(cut)
    sync_scan(
        views, scan_id="s", repo="o/r", client=broken.client(), dry_run=False, options=options,
        state_dir=state,
    )  # fmt: skip
    broken.writes_left = None
    sync_scan(
        views, scan_id="s", repo="o/r", client=broken.client(), dry_run=False, options=options,
        state_dir=state,
    )  # fmt: skip
    assert broken.markers() == whole.markers()
    assert len(broken.issues) == len(whole.issues)
