"""The issue transition table, grouping, budgets and the pre-write guard (E34-02)."""

import json
from typing import Any

import pytest
from tests.support.github_fake import FakeGitHub, finding

from codekavach.integrations.github.findings import normalize
from codekavach.integrations.github.issues import (
    GitHubTracker,
    IssuePlan,
    apply_plan,
    build_items,
    guard_content,
    plan_issues,
)
from codekavach.integrations.github.render import render_issue
from codekavach.integrations.github.sarif import build_sarif
from codekavach.integrations.tracker import TrackerAdapter

KEY = f"ckfp1:{1:032x}"


def existing_issue(state: str, body: str) -> dict[str, Any]:
    return {"number": 1, "state": state, "title": "t", "body": body, "html_url": "u"}


def items(*views: Any) -> list[Any]:
    return [render_issue(normalize(v)) for v in views]


CURRENT = render_issue(normalize(finding(1)))
STALE = render_issue(normalize(finding(1, remediation="old advice")))


@pytest.mark.parametrize(
    ("present", "issue", "expected"),
    [
        (True, None, "create"),
        (True, existing_issue("open", CURRENT.body), None),  # unchanged: no request
        (True, existing_issue("open", STALE.body), "update"),
        (True, existing_issue("closed", CURRENT.body), "reopen"),
        (False, existing_issue("open", CURRENT.body), "close"),
        (False, existing_issue("closed", CURRENT.body), None),
        (False, None, None),
    ],
)
def test_the_transition_table(
    present: bool, issue: dict[str, Any] | None, expected: str | None
) -> None:
    wanted = [CURRENT] if present else []
    plan = plan_issues(wanted, {KEY: issue} if issue else {})
    assert [a.action for a in plan.actions] == ([expected] if expected else [])


def test_an_unchanged_finding_costs_no_request() -> None:
    fake = FakeGitHub()
    plan = plan_issues([CURRENT], {KEY: existing_issue("open", CURRENT.body)})
    apply_plan(fake.client(), "o/r", plan, [CURRENT])
    assert plan.requests() == 0 and fake.log == []


def test_reopen_and_close_comment_and_name_the_scan() -> None:
    fake = FakeGitHub()
    client = fake.client()
    apply_plan(client, "o/r", plan_issues([CURRENT], {}), [CURRENT])
    fake.issues[0]["state"] = "closed"
    apply_plan(
        client, "o/r", plan_issues([CURRENT], {KEY: fake.issues[0]}), [CURRENT], scan_id="s1"
    )
    assert fake.issues[0]["state"] == "open"
    assert "regression" in fake.comments[1][-1] and "s1" in fake.comments[1][-1]
    apply_plan(client, "o/r", plan_issues([], {KEY: fake.issues[0]}), [], scan_id="s2")
    assert fake.issues[0]["state"] == "closed" and "s2" in fake.comments[1][-1]


def test_a_finding_below_the_floor_is_skipped_and_keeps_its_issue_open() -> None:
    views = [normalize(finding(1, "low"))]
    wanted, reported, skipped = build_items(views, min_severity="medium")
    plan = plan_issues(
        wanted, {KEY: existing_issue("open", CURRENT.body)}, reported=reported, skipped=skipped
    )
    assert [(a.action, a.reason) for a in plan.actions] == [("skip", "below_threshold")]


def test_findings_below_the_grouping_threshold_share_one_issue_per_cwe() -> None:
    views = [normalize(finding(n, "low", cwe=[79 if n < 3 else 22])) for n in (1, 2, 3)]
    views.append(normalize(finding(4, "high")))
    wanted, _, _ = build_items(views, min_severity="low", group_below="medium")
    keys = [i.key for i in wanted]
    assert keys == [f"ckfp1:{4:032x}", "ckgrp1:codekavach:cwe-22", "ckgrp1:codekavach:cwe-79"]


def test_the_budget_caps_creates_and_updates_together() -> None:
    wanted = items(finding(1), finding(2), finding(3))
    plan = plan_issues(wanted, {}, max_issues=2)
    assert [a.action for a in plan.actions] == ["create", "create", "skip"]
    assert plan.actions[-1].reason == "max_issues_reached"


def test_the_guard_refuses_a_title_that_would_carry_a_detected_secret() -> None:
    token = "ghp_" + "Q" * 36
    content = render_issue(normalize(finding(1)))
    hostile = type(content)(**{**content.__dict__, "title": f"[HIGH] leaked {token}"})
    assert guard_content(hostile) == "guard_secret_detected"
    assert guard_content(content) is None


def test_the_guard_refuses_a_protected_term_and_nothing_is_written() -> None:
    content = render_issue(normalize(finding(1, remediation="Rotate the AcmeVaultKey value.")))
    assert guard_content(content, ["acmevaultkey"]) == "guard_protected_term"
    assert guard_content(content, ["abc"]) is None  # shorter than four characters
    fake = FakeGitHub()
    plan = plan_issues([content], {})
    apply_plan(fake.client(), "o/r", plan, [content], protected=["AcmeVaultKey"])
    assert fake.issues == []
    assert [(a.action, a.reason) for a in plan.actions] == [("skip", "guard_protected_term")]


def test_the_github_tracker_implements_the_contract() -> None:
    fake = FakeGitHub()
    tracker = GitHubTracker(fake.client(), "o/r")
    assert isinstance(tracker, TrackerAdapter)
    created = tracker.create_item(CURRENT.title, CURRENT.body, CURRENT.labels)
    assert created.key == KEY and tracker.find_by_marker(KEY) == created
    tracker.close_item(created, "bye")
    assert fake.issues[0]["state"] == "closed"
    tracker.reopen_item(created, "back")
    assert fake.issues[0]["state"] == "open"
    tracker.ensure_labels({"codekavach": "5319e7"})
    tracker.ensure_labels({"codekavach": "000000"})  # an existing label keeps its colour
    assert fake.labels == {"codekavach": "5319e7"}
    assert tracker.board_sync([])["skipped"] == ["board_not_configured"]


def test_an_empty_plan_counts_nothing() -> None:
    assert IssuePlan().requests() == 0


def test_a_monitored_finding_gets_no_issue_and_keeps_the_one_it_has() -> None:
    watched = normalize(finding(1, gate={"mode": "monitor"}))
    shown = normalize(finding(2, gate={"mode": "comment"}))
    wanted, reported, skipped = build_items([watched, shown])
    assert [item.key for item in wanted] == [shown.fingerprint]
    assert KEY in reported  # so an issue it had is not closed as if the flaw were gone
    assert [(skip.fingerprint, skip.reason) for skip in skipped] == [(KEY, "monitored")]
    (result,) = build_sarif([watched, shown])["runs"][0]["results"]
    assert "(2)" in json.dumps(result)
