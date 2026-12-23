"""The commit, branch and dirty flag of the scanned code reach the scan record and every report.

Issue #312: the ingest stage knew them and nothing carried them on, so a report could not say which
version of the code it was about. These scans use a real git repository.
"""

import io
import json
import os
import shutil
import subprocess
import tarfile
from pathlib import Path
from typing import Any

import pytest

from codekavach.config import load_settings
from codekavach.core.models.enums import ScanStatus
from codekavach.core.models.scan import Scan
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.cancel import CancellationToken
from codekavach.core.pipeline.events import Event, InMemoryEventBus, StageFinished
from codekavach.core.pipeline.runner import ScanOutcome, assemble_scan, run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.report.model.build import build_report_document
from codekavach.report.render.html import render_html
from codekavach.report.render.json import build_json
from codekavach.report.render.manifest import build_manifest
from codekavach.report.render.sarif import build_sarif
from tests.support.factories import make_project, make_scan
from tests.support.ingest import SALT_HEX, ingest_registry, stages_registry

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
UNKNOWN = (None, None, None)


def git(root: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.invalid",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.invalid",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    done = subprocess.run(
        ["git", "-C", str(root), *args],  # noqa: S607
        check=True,
        capture_output=True,
        env=env,
    )
    return done.stdout.decode().strip()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "services" / "api").mkdir(parents=True)
    git(root, "init", "-q", "-b", "main")
    (root / "app.py").write_text("print('hello')\n", encoding="utf-8")
    (root / "services" / "api" / "main.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", "init")
    return root


def scan(project: Path, target: str | None = None, **options: Any) -> ScanOutcome:
    env = {"CODEKAVACH_HOME": str(project.parent / "home")}
    return run_scan(
        load_settings(target=project, env=env),
        target or str(project),
        salt=ScanSalt.from_hex(SALT_HEX),
        **{"registry": ingest_registry(), **options},
    )


def revision(record: Scan) -> tuple[str | None, str | None, bool | None]:
    return record.git_commit, record.git_branch, record.git_dirty


def inventory(outcome: ScanOutcome) -> dict[str, Any]:
    layout = StateLayout(outcome.state_dir)
    found = OnDiskArtefactStore.open_existing(layout, str(outcome.scan.id)).get_json(keys.INVENTORY)
    assert isinstance(found, dict)
    return found


def test_a_clean_tree_names_its_commit_in_the_record_and_every_report(repo: Path) -> None:
    outcome = scan(repo)
    commit = git(repo, "rev-parse", "HEAD")
    assert revision(outcome.scan) == (commit, "main", False)
    found = inventory(outcome)
    assert (found["file_count"], found["line_count"]) == (2, 3)
    assert found["by_language"] == {"python": 3}
    assert str(repo) not in json.dumps(found)

    doc = build_report_document(outcome.scan, (), None)
    assert build_json(doc)["scan"]["git_commit"] == commit
    run = build_sarif(doc)["runs"][0]["properties"]
    assert (run["git_commit"], run["git_branch"], run["git_dirty"]) == (commit, "main", False)
    manifest = build_manifest([], doc)
    assert (manifest.repository_commit, manifest.repository_dirty) == (commit, False)
    html = render_html(doc)
    assert commit in html and "with uncommitted changes" not in html
    assert "the version identified by the commit above" in html


def test_a_changed_tree_is_reported_as_changed(repo: Path) -> None:
    (repo / "app.py").write_text("print('changed')\n", encoding="utf-8")
    outcome = scan(repo)
    assert outcome.scan.git_dirty is True
    html = render_html(build_report_document(outcome.scan, (), None))
    assert "with uncommitted changes" in html
    assert "the version identified by the commit above" not in html


def test_a_second_scan_of_a_clean_tree_is_still_clean(repo: Path) -> None:
    """What the first scan left behind (state directory, reports) is not a change of the code."""
    scan(repo)
    (repo / "codekavach-report").mkdir()
    (repo / "codekavach-report" / "report.html").write_text("x", encoding="utf-8")
    assert scan(repo).scan.git_dirty is False


def test_a_detached_head_has_a_commit_and_no_branch(repo: Path) -> None:
    git(repo, "checkout", "-q", "--detach")
    assert revision(scan(repo).scan) == (git(repo, "rev-parse", "HEAD"), None, False)


def test_a_directory_below_the_root_belongs_to_the_same_commit(repo: Path) -> None:
    outcome = scan(repo, str(repo / "services" / "api"))
    assert revision(outcome.scan) == (git(repo, "rev-parse", "HEAD"), "main", False)
    assert inventory(outcome)["file_count"] == 1


def test_a_clone_is_clean(repo: Path) -> None:
    outcome = scan(repo, repo.as_uri())
    assert revision(outcome.scan) == (git(repo, "rev-parse", "HEAD"), "main", False)


def test_a_resumed_scan_keeps_the_revision(repo: Path) -> None:
    token, bus = CancellationToken(), InMemoryEventBus()

    def cancel_after_ingest(event: Event) -> None:
        if isinstance(event, StageFinished):
            token.cancel()

    bus.subscribe(cancel_after_ingest)
    registry = stages_registry("ingest", "parse")
    cut = scan(repo, registry=registry, bus=bus, cancellation=token)
    assert cut.scan.status is ScanStatus.CANCELLED
    resumed = scan(repo, registry=registry, resume="latest")
    assert resumed.scan.id == cut.scan.id and resumed.scan.status is ScanStatus.COMPLETED
    assert revision(resumed.scan) == (git(repo, "rev-parse", "HEAD"), "main", False)


def test_code_without_a_repository_has_no_revision(tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "app.py").write_text("x = 1\n", encoding="utf-8")
    outcome = scan(plain)
    assert revision(outcome.scan) == UNKNOWN
    html = render_html(build_report_document(outcome.scan, (), None))
    assert "commit above" not in html and "no version-control revision" in html


def test_an_archive_has_no_revision_even_with_a_git_directory_inside(repo: Path) -> None:
    archive = repo.parent / "code.tar"
    with tarfile.open(archive, "w") as tar:
        for path in ("app.py", ".git/HEAD", ".git/refs/heads/main"):
            data = (repo / path).read_bytes()
            entry = tarfile.TarInfo(path)
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    assert revision(scan(repo, str(archive)).scan) == UNKNOWN


def test_without_git_installed_the_commit_is_known_and_the_flag_is_not(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    commit = git(repo, "rev-parse", "HEAD")
    monkeypatch.setattr("codekavach.ingest.gitmeta.shutil.which", lambda _name: None)
    outcome = scan(repo)
    assert revision(outcome.scan) == (commit, "main", None)
    html = render_html(build_report_document(outcome.scan, (), None))
    assert "uncommitted changes is not known" in html


@pytest.mark.parametrize(
    "value",
    [
        None,
        [],
        {"git_commit": "not a hash", "git_branch": 7, "git_dirty": "yes"},
        {"git_commit": "../../etc", "git_branch": "b" * 300},
    ],
)
def test_a_missing_or_damaged_artefact_leaves_the_fields_empty(repo: Path, value: object) -> None:
    outcome = scan(repo)
    layout = StateLayout(outcome.state_dir)
    store = OnDiskArtefactStore(layout, str(make_scan().id))
    if value is not None:
        store.put(keys.INVENTORY, value)
    again = assemble_scan(
        result=outcome.result,
        store=store,
        settings=load_settings(target=repo, env={}).settings,
        project=make_project(),
        clock=lambda: outcome.scan.started_at,
    )
    assert revision(again) == UNKNOWN
