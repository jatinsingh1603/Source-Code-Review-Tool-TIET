"""What a change did to each file, and the base of the change as files (ADR-0028)."""

import os
import stat
from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.core.models import ChangeSet, FileChange
from codekavach.ingest.base_tree import BaseTreeError, base_names, export_base
from codekavach.ingest.diff import ChangedLines, change_set, changed_lines
from codekavach.ingest.limits import IngestLimits
from tests.support.hostile import commit_files, git, has_git, make_repo

pytestmark = pytest.mark.skipif(not has_git(), reason="git is not installed")

LIMITS = IngestLimits.from_settings(Settings().ingest)
TEN = "".join(f"line {n}\n" for n in range(1, 11))


def by_path(change: ChangeSet) -> dict[str, FileChange]:
    assert change.resolved
    return change.by_path()


def test_blocks_are_read_by_their_counts_and_not_by_what_a_line_looks_like() -> None:
    patch = (
        b"diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n"
        b"@@ -1 +1,2 @@\n-old\n+++ b/evil.py\n+@@ -1 +1,900 @@\n"
        b"@@ -9,2 +10,0 @@ def f():\n-x\n-y\n"
        b"@@ -20 +19 @@\n-z\n\\ No newline at end of file\n+z\n"
    )
    assert changed_lines(patch) == {
        "a.py": ChangedLines(added=((1, 2), (19, 19)), removed_after=(10,))
    }


def test_the_changed_lines_of_a_commit(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "r", {"a.py": TEN, "gone.py": "x\n", "same.py": "y\n"})
    git(repo, "tag", "base")
    changed = TEN.replace("line 3\n", "line three\nand more\n").replace("line 8\n", "")
    (repo / "gone.py").unlink()
    commit_files(repo, {"a.py": changed, "new.py": "n\n"}, "change")
    (repo / "untracked.py").write_text("u\n", encoding="utf-8")
    change = change_set(repo, "base", [])
    files = by_path(change)
    assert (change.kind, change.base) == ("commit", "base")
    assert change.commit == git(repo, "rev-parse", "base")
    assert sorted(files) == ["a.py", "new.py", "untracked.py"]
    assert files["a.py"].lines == ((3, 4),)
    assert files["a.py"].removed_after == (8,)
    assert files["new.py"].lines is None and files["untracked.py"].lines is None
    assert change.deleted == ("gone.py",)


def test_a_line_removed_from_a_function_alters_it_without_touching_it() -> None:
    file = FileChange(path="a.py", lines=((3, 4),), removed_after=(8,))
    assert file.touches(4, 6) and not file.touches(5, 20)
    assert file.alters(5, 20) and file.alters(9, 12)  # line 9 begins below the removed one
    assert not file.alters(10, 12)
    assert FileChange(path="a.py").touches(1, 1)


def test_a_renamed_file_is_paired_with_its_old_path(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "r", {"pkg/old name.py": TEN * 5})
    git(repo, "tag", "base")
    (repo / "pkg" / "new").mkdir()
    git(repo, "mv", "pkg/old name.py", "pkg/new/näme.py")
    commit_files(repo, {"pkg/new/näme.py": TEN * 5 + "tail\n"}, "move")
    change = change_set(repo, "base", [])
    assert change.files == (
        FileChange(path="pkg/new/näme.py", previous_path="pkg/old name.py", lines=((51, 51),)),
    )
    assert change.deleted == ()


def test_paths_start_at_the_scanned_directory(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "r", {"svc/a.py": "x\n", "other/b.py": "x\n"})
    git(repo, "tag", "base")
    commit_files(repo, {"svc/a.py": "y\n", "other/b.py": "y\n"}, "change")
    assert sorted(by_path(change_set(repo / "svc", "base", []))) == ["a.py"]
    assert base_names(repo / "svc", git(repo, "rev-parse", "base"), LIMITS) == {"a.py"}


def test_a_base_that_does_not_exist_is_not_an_empty_change(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "r", {"a.py": "x\n"})
    for since in ("nowhere", "0" * 40, "scan_" + "0" * 26, "--output=/tmp/x"):
        change = change_set(repo, since, [])
        assert change.asked and not change.resolved
    filters = tmp_path / "filters"
    make_repo(filters, {"a.py": "x\n"})
    git(filters, "config", "filter.evil.clean", "touch pwned")
    assert not change_set(filters, "HEAD", []).resolved


def test_the_base_is_exported_as_it_was_stored(tmp_path: Path) -> None:
    files = {"a.py": "one\r\ntwo\n", "d/b.py": "", ".gitattributes": "d/ export-ignore\n* text\n"}
    repo = make_repo(tmp_path / "r", files)
    stored = git(repo, "show", "HEAD:a.py")
    commit = git(repo, "rev-parse", "HEAD")
    commit_files(repo, {"a.py": "changed\n", "later.py": "z\n"}, "later")
    (repo / ".git" / "hooks" / "post-checkout").write_text("#!/bin/sh\ntouch pwned\n")
    into = tmp_path / "out" / "tree"
    assert export_base(repo, commit, into, limits=LIMITS) == 3
    written = {p.relative_to(into).as_posix() for p in into.rglob("*") if p.is_file()}
    assert written == set(files)  # also what export-ignore names
    assert (into / "a.py").read_bytes().decode().splitlines() == stored.splitlines()
    assert (into / "d" / "b.py").read_bytes() == b""
    if os.name == "posix":
        assert stat.S_IMODE((into / "a.py").stat().st_mode) == 0o600
        assert stat.S_IMODE(into.stat().st_mode) == 0o700
    assert git(repo, "status", "--porcelain") == ""  # index and working tree as they were
    assert not list(tmp_path.rglob("pwned"))


def test_links_submodules_and_unsafe_names_are_not_written(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "r", {"a.py": "x\n"})
    (repo / "link").symlink_to("/etc/passwd")
    commit_files(repo, {}, "link")
    blob = git(repo, "rev-parse", "HEAD:a.py")
    # git refuses to check such a tree out, but a hostile repository can hold it
    listing = f"100644 blob {blob}\t..\n100644 blob {blob}\tgit~1\n100644 blob {blob}\tok.py\n"
    tree = _mktree(repo, listing)
    commit = git(repo, "commit-tree", "-m", "hostile", tree)
    into = tmp_path / "out"
    assert export_base(repo, commit, into, limits=LIMITS) == 1
    assert [p.name for p in into.iterdir()] == ["ok.py"]
    plain = tmp_path / "plain"
    assert export_base(repo, git(repo, "rev-parse", "HEAD"), plain, limits=LIMITS) == 1
    assert [p.name for p in plain.iterdir()] == ["a.py"]


def _mktree(repo: Path, listing: str) -> str:
    import subprocess  # noqa: PLC0415

    return subprocess.run(
        ["git", "mktree"],  # noqa: S607
        cwd=repo,
        input=listing,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()


def test_a_base_over_the_limits_or_unknown_is_an_error(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "r", {"a.py": "x" * 90, "b.py": "x" * 90})
    commit = git(repo, "rev-parse", "HEAD")
    small = Settings.model_validate({"ingest": {"max_files": 1}}).ingest
    with pytest.raises(BaseTreeError, match="base_too_large"):
        export_base(repo, commit, tmp_path / "1", limits=IngestLimits.from_settings(small))
    small = Settings.model_validate({"ingest": {"max_total_bytes": 100}}).ingest
    with pytest.raises(BaseTreeError, match="base_too_large"):
        export_base(repo, commit, tmp_path / "2", limits=IngestLimits.from_settings(small))
    with pytest.raises(BaseTreeError, match="base_not_readable"):
        export_base(repo, "0" * 40, tmp_path / "3", limits=LIMITS)
    single = Settings.model_validate({"ingest": {"max_file_size_bytes": 50}}).ingest
    into = tmp_path / "4"
    assert export_base(repo, commit, into, limits=IngestLimits.from_settings(single)) == 0
