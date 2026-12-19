"""Performance budgets of the E34-02 issue sync.

Rendering and diffing 1,000 findings takes under two seconds, and an unchanged re-sync of 300
findings makes at most 10 requests (the repository read and the paged label listing).
"""

import pytest

from codekavach.integrations.github.findings import normalize_all
from codekavach.integrations.github.issues import build_items, plan_issues
from codekavach.integrations.github.sync import SyncOptions, sync_scan
from tests.support.github_fake import FakeGitHub, finding
from tests.support.perf import budget, measure

pytestmark = pytest.mark.perf


def test_rendering_and_diffing_1000_findings_takes_under_two_seconds() -> None:
    raw = [finding(n, ("medium", "high", "critical")[n % 3]) for n in range(1000)]

    def render_and_diff() -> None:
        items, reported, _ = build_items(normalize_all(raw))
        existing = {
            i.key: {"number": n, "state": "open", "body": i.body} for n, i in enumerate(items, 1)
        }
        assert plan_issues(items, existing, reported=reported).actions == []

    assert measure(render_and_diff, repeat=1) < budget(2.0)


def test_an_unchanged_resync_of_300_findings_makes_at_most_ten_requests() -> None:
    fake = FakeGitHub()
    views = normalize_all([finding(n) for n in range(300)])
    options = SyncOptions(max_issues=500)
    sync_scan(views, scan_id="s", repo="o/r", client=fake.client(), dry_run=False, options=options)
    assert len(fake.issues) == 300
    client = fake.client()
    report = sync_scan(
        views, scan_id="s", repo="o/r", client=client, dry_run=False, options=options
    )
    assert report["created"] == report["updated"] == 0
    assert client.requests_made <= 10
