"""The switches of ``[integrations.github]`` decide what ``sync github`` writes.

``dry_run = true`` was the documented default and nothing read it: a plain ``sync github`` with a
token in the environment wrote issues. ``enabled``, ``issue_sync``, ``checks`` and
``sarif_upload`` had no reader either. The scans here are records in the real local database.
"""

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from tests.support.factories import make_finding, make_project, make_scan
from tests.support.github_fake import FakeGitHub

from codekavach.cli.errors import UsageError
from codekavach.config.models.root import Settings
from codekavach.core.models.enums import Severity
from codekavach.core.models.finding import Finding
from codekavach.core.models.scan import Scan
from codekavach.core.store.layout import StateLayout
from codekavach.core.store.repositories import ScanRecorder
from codekavach.integrations.github import run_github_sync

COMMIT = "0123456789abcdef0123456789abcdef01234567"
ON = {"enabled": True, "repository": "o/r"}


def store(root: Path, findings: tuple[Finding, ...] | None = None, **scan: Any) -> Scan:
    """Record a finished scan, by default with one high finding, for the project at ``root``."""
    root.mkdir(exist_ok=True)
    (root / ".git").mkdir(exist_ok=True)
    project = make_project(root=str(root.resolve()))
    record = make_scan(
        project_id=project.id, **{"git_commit": COMMIT, "git_branch": "main", **scan}
    )
    recorder = ScanRecorder(StateLayout(root / ".codekavach").ensure())
    running = record.evolve(status="running", finished_at=None, summary=None, stages=())
    recorder.start(project, running, stale_before=record.started_at, now=record.started_at)
    found = (make_finding(severity=Severity.HIGH),) if findings is None else findings
    recorder.finish(record, (), found)
    return record


def sync(root: Path, fake: FakeGitHub, github: dict[str, Any], **options: Any) -> Any:
    settings = Settings.model_validate({"integrations": {"github": github}})
    return run_github_sync(
        "latest", settings, repo="o/r", project=None, target=root, client=fake.client(), **options
    )


@pytest.fixture
def root(tmp_path: Path) -> Path:
    path = tmp_path / "project"
    store(path)
    return path


def test_the_default_settings_write_nothing_and_do_not_connect(root: Path) -> None:
    fake = FakeGitHub()
    result = sync(root, fake, {})
    assert result["dry_run"] is True and result["created"] == 1
    assert fake.log == []
    assert any("enabled is false" in note for note in result["notes"])


def test_an_enabled_integration_still_previews_until_it_is_applied(root: Path) -> None:
    fake = FakeGitHub()
    result = sync(root, fake, {**ON, "issue_sync": True})
    assert result["dry_run"] is True and fake.writes() == []
    assert ("GET", "/repos/o/r") in fake.log
    applied = sync(root, fake, {**ON, "issue_sync": True}, dry_run=False)
    assert applied["created"] == len(fake.issues) == 1


def test_dry_run_false_in_the_settings_applies_and_the_option_wins(root: Path) -> None:
    fake = FakeGitHub()
    live = {**ON, "issue_sync": True, "dry_run": False}
    assert sync(root, fake, live, dry_run=True)["dry_run"] is True
    assert fake.issues == []
    assert sync(root, fake, live)["created"] == len(fake.issues) == 1


def test_no_option_overrides_a_disabled_integration(root: Path) -> None:
    # --offline and an organisation policy switch it off through the same key.
    fake = FakeGitHub()
    with pytest.raises(UsageError) as refused:
        sync(root, fake, {}, dry_run=False, issues=True, checks=True, sarif=True)
    assert refused.value.code == "github_disabled" and fake.log == []


def test_a_real_run_needs_something_selected(root: Path) -> None:
    fake = FakeGitHub()
    with pytest.raises(UsageError) as refused:
        sync(root, fake, ON, dry_run=False)
    assert refused.value.code == "nothing_selected" and fake.log == []


@pytest.mark.parametrize("how", ["setting", "option"])
def test_checks_annotate_the_scanned_commit(root: Path, how: str) -> None:
    fake = FakeGitHub()
    github, options = ({**ON, "checks": True}, {}) if how == "setting" else (ON, {"checks": True})
    planned = sync(root, fake, github, **options)
    assert planned["checks"]["status"] == "planned" and fake.writes() == []
    done = sync(root, fake, github, dry_run=False, **options)
    (run,) = fake.check_runs
    assert run["head_sha"] == COMMIT and run["conclusion"] == "failure"
    assert len(run["output"]["annotations"]) == 1
    assert done["checks"]["status"] == "created" and fake.issues == []


@pytest.mark.parametrize("how", ["setting", "option"])
def test_sarif_is_uploaded_for_the_scanned_branch(root: Path, how: str) -> None:
    fake = FakeGitHub()
    github, options = (
        ({**ON, "sarif_upload": True}, {}) if how == "setting" else (ON, {"sarif": True})
    )
    planned = sync(root, fake, github, **options)
    assert planned["sarif"]["status"] == "planned" and fake.writes() == []
    done = sync(root, fake, github, dry_run=False, **options)
    (upload,) = fake.sarif_uploads
    assert (upload["commit_sha"], upload["ref"]) == (COMMIT, "refs/heads/main")
    (run,) = upload["sarif"]["runs"]
    assert len(run["results"]) == 1 and run["automationDetails"] == {"id": "codekavach/"}
    assert (done["sarif"]["status"], done["sarif"]["id"]) == ("uploaded", "sarif-1")


def test_the_scan_of_a_directory_has_a_category_of_its_own(tmp_path: Path) -> None:
    # Code scanning closes what an upload of the same category does not repeat.
    root = tmp_path / "project"
    store(root, subdirectory="services/pay")
    fake = FakeGitHub()
    sync(root, fake, ON, sarif=True, dry_run=False)
    (run,) = fake.sarif_uploads[0]["sarif"]["runs"]
    assert run["automationDetails"] == {"id": "codekavach/services/pay/"}
    uri = run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri.startswith("services/pay/")


@pytest.mark.parametrize(
    ("scan", "options", "code"),
    [
        ({"git_commit": None}, {"checks": True}, "commit_unknown"),
        ({"git_dirty": True}, {"checks": True}, "uncommitted_changes"),
        ({"git_branch": None}, {"sarif": True}, "ref_unknown"),
        ({"partial": True}, {"sarif": True}, "scan_narrowed"),
    ],
)
def test_what_cannot_be_attached_is_refused_before_any_write(
    tmp_path: Path, scan: dict[str, Any], options: dict[str, Any], code: str
) -> None:
    root = tmp_path / "project"
    store(root, **scan)
    fake = FakeGitHub()
    with pytest.raises(UsageError) as refused:
        sync(root, fake, ON, issues=True, dry_run=False, **options)
    assert refused.value.code == code and fake.writes() == []
    assert sync(root, fake, ON, dry_run=True, **options)["notes"]


def test_the_commit_and_the_ref_can_be_named(tmp_path: Path) -> None:
    root = tmp_path / "project"
    store(root, git_commit=None, git_branch=None)
    fake = FakeGitHub()
    named = {"commit": "f" * 40, "ref": "refs/pull/7/merge"}
    sync(root, fake, ON, checks=True, sarif=True, dry_run=False, **named)
    assert fake.check_runs[0]["head_sha"] == "f" * 40
    assert fake.sarif_uploads[0]["ref"] == "refs/pull/7/merge"


def test_a_public_repository_gets_no_check_and_no_sarif(root: Path) -> None:
    fake = FakeGitHub(visibility="public")
    result = sync(root, fake, ON, issues=False, checks=True, sarif=True, dry_run=False)
    assert result["status"] == "refused" and fake.writes() == []


def test_minimal_detail_and_the_guard_hold_for_checks_and_sarif(root: Path) -> None:
    fake = FakeGitHub()
    github = {**ON, "detail_level": "minimal"}
    sync(root, fake, github, checks=True, sarif=True, dry_run=False)
    finding = make_finding()
    sent = str(fake.check_runs) + str(fake.sarif_uploads)
    assert finding.remediation and finding.remediation not in sent


PATH = str(make_finding().locations[0].path)


@pytest.mark.parametrize("listed", ["domain term", "zero-leak file"])
def test_a_public_repository_gets_no_item_with_a_confidential_term(root: Path, listed: str) -> None:
    privacy: dict[str, Any] = {}
    if listed == "domain term":
        privacy = {"domain_terms": [PATH]}
    else:
        (root / ".codekavach-terms.txt").write_text(f"# ours\n{PATH}\n", encoding="utf-8")

    def run(visibility: str) -> tuple[Any, FakeGitHub]:
        fake = FakeGitHub(visibility=visibility)
        github = {**ON, "public_repo_ack": True}
        settings = Settings.model_validate({"integrations": {"github": github}, "privacy": privacy})
        result = run_github_sync(
            "latest", settings, repo="o/r", project=None, target=root, client=fake.client(),
            issues=True, checks=True, sarif=True, dry_run=False,
        )  # fmt: skip
        return result, fake

    result, public = run("public")
    assert public.issues == [] and PATH not in str(public.check_runs) + str(public.sarif_uploads)
    assert result["checks"]["guard_refused"] == {"guard_protected_term": 1}
    # Holding a finding's text back does not make the check pass.
    assert public.check_runs[-1]["conclusion"] == "failure"
    # The private repository holds the code itself, so its names are no secret there.
    assert len(run("private")[1].issues) == 1


def failed_stage() -> dict[str, Any]:
    failed = {"name": "analyse-rules", "status": "failed", "error_code": "stage_failed"}
    return {"status": "completed_with_errors", "stages": (failed,)}


def test_an_incomplete_scan_closes_no_issue_and_no_alert(tmp_path: Path) -> None:
    # The stage that failed found nothing, which is not the same as the flaws being fixed.
    root = tmp_path / "project"
    store(root)
    fake = FakeGitHub()
    sync(root, fake, ON, issues=True, dry_run=False)
    later = make_scan().started_at + timedelta(hours=1)
    store(root, findings=(), started_at=later, finished_at=later + timedelta(minutes=1),
          **failed_stage())  # fmt: skip
    result = sync(root, fake, ON, issues=True, checks=True, dry_run=False)
    assert result["closed"] == 0 and fake.issues[0]["state"] == "open"
    assert any("no issue was closed" in note for note in result["notes"])
    (run,) = fake.check_runs
    assert run["conclusion"] == "failure" and "analyse-rules" in run["output"]["summary"]
    with pytest.raises(UsageError) as refused:
        sync(root, fake, ON, sarif=True, dry_run=False)
    assert refused.value.code == "scan_incomplete" and fake.sarif_uploads == []


def test_no_gate_means_a_successful_check(root: Path) -> None:
    fake = FakeGitHub()
    settings = Settings.model_validate(
        {"integrations": {"github": ON}, "scan": {"fail_on": "none"}}
    )
    run_github_sync(
        "latest", settings, repo="o/r", project=None, target=root, client=fake.client(),
        checks=True, dry_run=False,
    )  # fmt: skip
    assert fake.check_runs[0]["conclusion"] == "success"
