"""The server keeps which revision it scanned, without the ``.git`` it was read from (#312)."""

import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

pytest.importorskip("fastapi")

from codekavach.config import load_settings
from codekavach.core.pipeline.runner import run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.ingest.gitmeta import GitMetadata, read_git_metadata
from codekavach.server.jobs import workspace
from codekavach.server.jobs.changes import since_ref, since_scan
from codekavach.server.jobs.scan import _materialise
from codekavach.server.routers.scans import scan_json
from tests.support.ingest import SALT_HEX, ingest_registry

HOST = "git.kavachbank-internal.example.invalid"
IDENTITY = ("-c", "user.name=t", "-c", "user.email=t@example.invalid")


def git(root: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(root), *IDENTITY, *args],  # noqa: S607
        check=True,
        capture_output=True,
    )
    return done.stdout.decode().strip()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q", "-b", "release/2")
    git(root, "remote", "add", "origin", f"https://{HOST}/core.git")
    (root / "app.py").write_text("x = 1\n", encoding="utf-8")
    git(root, "add", ".")
    git(root, "commit", "-q", "-m", "init")
    return root


def intake(tmp_path: Path, original: Path) -> tuple[Path, GitMetadata]:
    config = SimpleNamespace(allow_local_paths=True)
    project: Any = SimpleNamespace(source_type="path", source_path=str(original))
    paths: Any = SimpleNamespace(source=tmp_path / "work" / "source")
    job: Any = SimpleNamespace(state=SimpleNamespace(config=config))
    return paths.source, _materialise(project, paths, job)


@pytest.mark.parametrize("changed", [False, True])
def test_a_copied_project_keeps_its_commit_and_whether_it_was_changed(
    tmp_path: Path, repo: Path, changed: bool
) -> None:
    if changed:
        (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
    source, revision = intake(tmp_path, repo)
    outcome = run_scan(
        load_settings(target=source, env={"CODEKAVACH_HOME": str(tmp_path / "home")}),
        str(source),
        salt=ScanSalt.from_hex(SALT_HEX),
        registry=ingest_registry(),
        ingest_options={"dirty": revision.dirty},
    )
    commit = git(repo, "rev-parse", "HEAD")
    record = outcome.scan
    assert (record.git_commit, record.git_branch) == (commit, "release/2")
    assert record.git_dirty is changed
    kept = b"".join(p.read_bytes() for p in (source / ".git").rglob("*") if p.is_file())
    assert HOST.encode() not in kept


def test_a_clone_is_named_and_its_git_directory_is_dropped(
    tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = subprocess.run

    def local_allowed(command: list[str], **kwargs: Any) -> Any:
        if "clone" in command:  # the test's remote is a directory, which the server refuses
            command = [part.replace("file.allow=never", "file.allow=always") for part in command]
        return run(command, **kwargs)

    monkeypatch.setattr(subprocess, "run", local_allowed)
    into = tmp_path / "clone"
    revision = workspace.clone_git(repo.as_uri(), into)
    assert revision == GitMetadata(
        commit=git(repo, "rev-parse", "HEAD"), branch="release/2", dirty=False
    )
    assert not (into / ".git").exists()
    workspace.mark_revision(into, revision)
    assert read_git_metadata(into).commit == revision.commit
    assert not (into / ".git" / "config").exists()


@pytest.mark.parametrize("base", ["main", "v1", "commit"])
def test_a_clone_is_compared_with_a_branch_a_tag_or_a_commit(
    tmp_path: Path, repo: Path, monkeypatch: pytest.MonkeyPatch, base: str
) -> None:
    git(repo, "branch", "main")
    git(repo, "tag", "v1")
    git(repo, "config", "uploadpack.allowReachableSHA1InWant", "true")
    first = git(repo, "rev-parse", "HEAD")
    (repo / "new.py").write_text("y = 1\n", encoding="utf-8")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "second")
    run = subprocess.run

    def local_allowed(command: list[str], **kwargs: Any) -> Any:
        command = [part.replace("file.allow=never", "file.allow=always") for part in command]
        return run(command, **kwargs)

    monkeypatch.setattr(subprocess, "run", local_allowed)
    into = tmp_path / "clone"
    ref = first if base == "commit" else base
    revision = workspace.clone_git(repo.as_uri(), into, base=ref)
    assert revision.branch == "release/2"
    found = since_ref(into, workspace.BASE_REF, name=ref, into=tmp_path / "base").change
    assert (found.base, found.kind, found.commit) == (ref, "tree", first)
    assert [file.path for file in found.files] == ["new.py"] and not found.deleted
    # The base is there as files, without its history.
    assert (tmp_path / "base" / "app.py").is_file()
    assert not (tmp_path / "base" / "new.py").exists()
    assert not (tmp_path / "base" / ".git").exists()
    workspace.mark_revision(into, revision)
    assert not (into / ".git" / "config").exists()
    with pytest.raises(workspace.IntakeError, match="no branch, tag or commit named nowhere"):
        workspace.clone_git(repo.as_uri(), tmp_path / "other", base="nowhere")


def test_of_a_state_directory_only_the_rules_of_the_client_are_kept(tmp_path: Path) -> None:
    # An archive or a clone could bring a cache or a ledger of its own to the scan.
    original = tmp_path / "bank"
    (original / ".codekavach" / "cache").mkdir(parents=True)
    (original / ".codekavach" / "cache" / "planted").write_text("x", encoding="utf-8")
    (original / ".codekavach" / "suppressions.yaml").write_text("suppressions: []\n", "utf-8")
    copied = workspace.copy_tree(original, tmp_path / "copy")
    workspace.keep_rule_files(copied, original)
    workspace.keep_rule_files(original)
    for root in (copied, original):
        assert [path.name for path in (root / ".codekavach").rglob("*")] == ["suppressions.yaml"]
    (tmp_path / "plain").mkdir()
    workspace.keep_rule_files(tmp_path / "plain")
    assert not (tmp_path / "plain" / ".codekavach").exists()


def test_a_scan_is_compared_with_the_copy_of_an_earlier_one(tmp_path: Path) -> None:
    before, now = tmp_path / "before", tmp_path / "now"
    for root, files in (
        (before, {"same.py": "a\n", "old.py": "b\n", "gone.py": "c\n", "edit.py": "d\n"}),
        (now, {"same.py": "a\n", "new/old.py": "b\n", "edit.py": "e\n", "add.py": "f\n"}),
    ):
        for name, text in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text, encoding="utf-8")
    found = since_scan(now, before, name="SCN-ABC123").change
    assert (found.base, found.kind, found.tree) == ("SCN-ABC123", "tree", str(before))
    assert {file.path: file.previous_path for file in found.files} == {
        "add.py": None, "edit.py": None, "new/old.py": "old.py"}  # fmt: skip
    assert found.deleted == ("gone.py",)
    with pytest.raises(workspace.IntakeError, match="run a full scan first"):
        since_scan(now, tmp_path / "removed", name="SCN-ABC123")


def test_an_uploaded_git_directory_is_never_kept(tmp_path: Path) -> None:
    root = tmp_path / "upload"
    (root / ".git").mkdir(parents=True)
    (root / ".git" / "config").write_text("[core]\n\tfsmonitor = evil\n", encoding="utf-8")
    (root / ".git" / "HEAD").write_text("0" * 40, encoding="utf-8")
    workspace.mark_revision(root, GitMetadata())
    assert (root / ".git").is_dir() and list((root / ".git").iterdir()) == []


def test_the_scan_list_shows_the_recorded_commit(monkeypatch: pytest.MonkeyPatch) -> None:
    record = {"git_commit": "ab" * 20, "git_branch": "release/2"}
    monkeypatch.setattr("codekavach.server.routers.scans._scan_record", lambda _row: record)
    names = ("privacy", "counts", "rules", "languages", "created_at", "started_at", "finished_at")
    row: Any = SimpleNamespace(**dict.fromkeys(names))
    for name in ("id", "project_id", "status", "stage", "progress", "privacy_level", "provider",
                 "model", "send", "files", "lines", "error", "core_scan_id",
                 "is_diff"):  # fmt: skip
        setattr(row, name, None)
    shown = scan_json(row)
    assert (shown["commit"], shown["ref"]) == ("ab" * 20, "release/2")
