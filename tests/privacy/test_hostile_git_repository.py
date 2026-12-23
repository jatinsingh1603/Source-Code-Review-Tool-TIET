"""Git runs no program that the scanned repository names, and fetches nothing for it.

A scan target is untrusted. ``.git/config`` can name commands, and ``git status``, ``git diff`` and
``git log -p`` run them: content filters, text converters, signature checkers and the server that
hands out missing objects (which is also a network connection). Each test plants one such command
and asks every question CodeKavach asks. ``test_the_plant_works`` keeps the plants honest: plain
git does run them.
"""

import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from codekavach.analysis.secrets.history import scan_history
from codekavach.analysis.secrets.stage import secret_registry
from codekavach.config.models.root import Settings
from codekavach.ingest.diff import diff_against_ref
from codekavach.ingest.gitmeta import read_git_metadata

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")


def git(root: Path, *arguments: str, check: bool = True) -> str:
    identity = ["-c", "user.name=T", "-c", "user.email=t@example.invalid"]
    done = subprocess.run(
        ["git", "-C", str(root), *identity, *arguments],  # noqa: S607
        check=check,
        capture_output=True,
        text=True,
    )
    return done.stdout.strip()


def repository(root: Path) -> Path:
    root.mkdir()
    git(root, "init", "-q", "-b", "main")
    (root / "a.py").write_text("x = 1\n", encoding="utf-8")
    git(root, "add", "-A")
    git(root, "commit", "-q", "-m", "one")
    (root / "a.py").write_text("x = 2\n", encoding="utf-8")
    git(root, "commit", "-q", "-am", "two")
    return root


def plant_missing_object(root: Path, command: str) -> None:
    tree = git(root, "rev-parse", "HEAD^{tree}")
    (root / ".git" / "objects" / tree[:2] / tree[2:]).unlink()
    git(root, "config", "core.repositoryformatversion", "1")
    git(root, "config", "extensions.partialClone", "origin")
    git(root, "config", "remote.origin.promisor", "true")
    git(root, "config", "remote.origin.url", str(root))
    git(root, "config", "remote.origin.uploadpack", f"{command}; git-upload-pack")


def plant_filter(root: Path, command: str) -> None:
    git(root, "config", "filter.x.clean", f"{command}; cat")
    (root / ".gitattributes").write_text("*.py filter=x\n", encoding="utf-8")
    (root / "a.py").write_text("x = 3\n", encoding="utf-8")


def plant_text_converter(root: Path, command: str) -> None:
    git(root, "config", "diff.x.textconv", f"{command}; cat")
    (root / ".gitattributes").write_text("*.py diff=x\n", encoding="utf-8")


def plant_submodule_filter(root: Path, command: str) -> None:
    inner = repository(root / "inner")
    git(root, "add", "inner")
    git(root, "commit", "-q", "-m", "with a submodule")
    plant_filter(inner, command)


def plant_signature_checker(root: Path, command: str) -> None:
    checker = root.parent / "checker.sh"
    checker.write_text(f"#!/bin/sh\n{command}\n", encoding="utf-8")
    checker.chmod(0o755)
    signed = git(root, "cat-file", "commit", "HEAD").replace(
        "\n\n", "\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n x\n -----END PGP SIGNATURE-----\n\n", 1
    )
    made = subprocess.run(
        ["git", "-C", str(root), "hash-object", "-t", "commit", "-w", "--stdin"],  # noqa: S607
        input=signed + "\n",
        text=True,
        capture_output=True,
        check=True,
    )
    git(root, "update-ref", "refs/heads/main", made.stdout.strip())
    git(root, "config", "log.showSignature", "true")
    git(root, "config", "gpg.program", str(checker))


PLANTS: dict[str, tuple[Callable[[Path, str], None], tuple[str, ...]]] = {
    "missing object": (plant_missing_object, ("status",)),
    "filter": (plant_filter, ("diff", "HEAD~1")),
    "text converter": (plant_text_converter, ("log", "-p")),
    "submodule filter": (plant_submodule_filter, ("diff", "HEAD~1")),
    "signature checker": (plant_signature_checker, ("log", "-p")),
}


@pytest.fixture(params=PLANTS)
def planted(request: pytest.FixtureRequest, tmp_path: Path) -> tuple[Path, Path, tuple[str, ...]]:
    plant, plain = PLANTS[request.param]
    root, ran = repository(tmp_path / "repo"), tmp_path / "ran"
    plant(root, f"touch '{ran}'")
    ran.unlink(missing_ok=True)
    return root, ran, plain


def test_the_plant_works(planted: tuple[Path, Path, tuple[str, ...]]) -> None:
    root, ran, plain = planted
    git(root, *plain, check=False)
    assert ran.exists()


def test_the_dirty_flag_runs_nothing(planted: tuple[Path, Path, tuple[str, ...]]) -> None:
    root, ran, _ = planted
    assert read_git_metadata(root, check_dirty=True).commit is not None
    assert not ran.exists()


def test_a_diff_scan_runs_nothing(planted: tuple[Path, Path, tuple[str, ...]]) -> None:
    root, ran, _ = planted
    diff_against_ref(root, "HEAD~1")
    assert not ran.exists()


def test_the_history_scan_runs_nothing(planted: tuple[Path, Path, tuple[str, ...]]) -> None:
    root, ran, _ = planted
    scan_history(root, Settings(), secret_registry())
    assert not ran.exists()


def test_a_diff_scan_of_a_repository_with_its_own_filter_has_no_base(tmp_path: Path) -> None:
    root = repository(tmp_path / "repo")
    assert diff_against_ref(root, "HEAD~1") is not None
    plant_filter(root, "true")
    assert diff_against_ref(root, "HEAD~1") is None
