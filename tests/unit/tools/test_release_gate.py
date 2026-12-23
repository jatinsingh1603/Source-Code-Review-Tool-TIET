"""The release helper tags only when the privacy suite ran green at HEAD (E28-01)."""

import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parents[3]


def _load(name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / "dev" / f"{name}.py")
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


release_gate = _load("release_gate")

GREEN = '<testsuites><testsuite tests="12" failures="0" errors="0" skipped="1"/></testsuites>'
RED = '<testsuites><testsuite tests="12" failures="1" errors="0" skipped="0"/></testsuites>'
EMPTY = '<testsuite tests="0" failures="0" errors="0" skipped="0"/>'


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        [shutil.which("git") or "git", *args], cwd=repo, capture_output=True, text=True, check=True
    ).stdout.strip()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    _git(root, "config", "user.email", "release@example.invalid")
    _git(root, "config", "user.name", "Release Test")
    _git(root, "config", "tag.gpgSign", "false")
    (root / "a.txt").write_text("a\n", encoding="utf-8")
    (root / "pyproject.toml").write_text('[project]\nversion = "1.2.3"\n', encoding="utf-8")
    (root / ".gitignore").write_text("build/\n", encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-q", "-m", "a")
    return root


def _score(repo: Path, residual_raw: str | None = "0 occurrences") -> Path:
    components = [{"name": "level_strength", "kind": "indicative", "raw": "L3", "value": 75}]
    if residual_raw is not None:
        components.append(
            {"name": "residual_terms", "kind": "measured", "raw": residual_raw, "value": 100}
        )
    path = repo / "build" / "privacy-score.json"
    path.parent.mkdir(exist_ok=True)
    envelope = {"ok": True, "data": {"score": {"score": 88, "components": components}}}
    path.write_text(json.dumps(envelope), encoding="utf-8")
    return path


def _recorded(repo: Path, junit_text: str, residual_raw: str | None = "0 occurrences") -> Path:
    junit = repo / "build" / "privacy-suite.xml"
    junit.parent.mkdir(exist_ok=True)
    junit.write_text(junit_text, encoding="utf-8")
    out = repo / "build" / "privacy-suite.json"
    score = _score(repo, residual_raw)
    release_gate.record(junit, "local gate 2026-12-18", repo=repo, into=out, score=score)
    return out


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        ("3 occurrences", "3 residual term"),
        ("not checked", "no checked privacy score"),
        (None, "no checked privacy score"),
    ],
)
def test_a_score_with_residual_terms_or_none_checked_is_refused(
    repo: Path, raw: str | None, reason: str
) -> None:
    with pytest.raises(release_gate.RefusedError, match=reason):
        release_gate.tag("v1.2.3", _recorded(repo, GREEN, raw), repo=repo)


def test_the_recorded_score_is_kept_in_the_record(repo: Path) -> None:
    made = json.loads(_recorded(repo, GREEN).read_text(encoding="utf-8"))
    assert made["score"] == 88 and made["residual_terms"] == 0


def test_a_green_record_at_head_tags_with_the_run_address(repo: Path) -> None:
    message = release_gate.tag("v1.2.3", _recorded(repo, GREEN), repo=repo)
    assert _git(repo, "tag", "--list") == "v1.2.3"
    assert "12 tests" in message
    assert "local gate 2026-12-18" in _git(repo, "tag", "-n9", "v1.2.3")


@pytest.mark.parametrize(
    ("junit", "reason"), [(RED, "not green"), (EMPTY, "no test")], ids=["red", "empty"]
)
def test_a_suite_that_is_not_green_is_refused(repo: Path, junit: str, reason: str) -> None:
    with pytest.raises(release_gate.RefusedError, match=reason):
        release_gate.tag("v1.2.3", _recorded(repo, junit), repo=repo)
    assert _git(repo, "tag", "--list") == ""


def test_a_record_for_another_commit_is_refused(repo: Path) -> None:
    recorded = _recorded(repo, GREEN)
    (repo / "b.txt").write_text("b\n", encoding="utf-8")
    _git(repo, "add", "b.txt")
    _git(repo, "commit", "-q", "-m", "b")
    with pytest.raises(release_gate.RefusedError, match="another commit"):
        release_gate.tag("v1.2.3", recorded, repo=repo)


def test_a_dirty_tree_a_bad_name_and_a_missing_record_are_refused(repo: Path) -> None:
    recorded = _recorded(repo, GREEN)
    with pytest.raises(release_gate.RefusedError, match="version tag"):
        release_gate.tag("latest", recorded, repo=repo)
    with pytest.raises(release_gate.RefusedError, match="no privacy suite record"):
        release_gate.tag("v1.2.3", repo / "build" / "missing.json", repo=repo)
    (repo / "a.txt").write_text("changed\n", encoding="utf-8")
    with pytest.raises(release_gate.RefusedError, match="uncommitted"):
        release_gate.tag("v1.2.3", recorded, repo=repo)


def test_an_empty_run_address_is_not_recorded(repo: Path) -> None:
    junit = repo / "build" / "privacy-suite.xml"
    junit.parent.mkdir(exist_ok=True)
    junit.write_text(GREEN, encoding="utf-8")
    with pytest.raises(release_gate.RefusedError, match="run address"):
        release_gate.record(junit, " ", repo=repo, into=repo / "build" / "r.json")


def test_the_command_line_refuses_with_exit_one(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    recorded = _recorded(repo, RED)
    monkeypatch.chdir(repo)
    assert release_gate.main(["tag", "v1.0.0", "--record", str(recorded)]) == 1
    assert "release refused: the privacy suite is not green" in capsys.readouterr().err
    data = json.loads(recorded.read_text(encoding="utf-8"))
    assert data["failures"] == 1
    assert data["commit"] == _git(repo, "rev-parse", "HEAD")


def test_a_tag_of_another_version_than_the_package_is_refused(
    repo: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(release_gate.RefusedError, match=r"pyproject.toml has version 1.2.3"):
        release_gate.tag("v2.0.0", _recorded(repo, GREEN), repo=repo)
    assert _git(repo, "tag", "--list") == ""
    monkeypatch.chdir(repo)
    assert release_gate.main(["version", "v1.2.3"]) == 0
    assert release_gate.main(["version", "v1.2.3-rc.1"]) == 1
    assert "not 1.2.3rc1" in capsys.readouterr().err
    (repo / "pyproject.toml").write_text('[project]\nversion = "1.2.3rc1"\n', encoding="utf-8")
    assert release_gate.main(["version", "v1.2.3-rc.1"]) == 0
    extension = repo / "extensions" / "vscode" / "package.json"
    extension.parent.mkdir(parents=True)
    extension.write_text('{"version": "0.1.0"}', encoding="utf-8")
    assert release_gate.main(["version", "v1.2.3-rc.1"]) == 1
    assert "package.json has version 0.1.0" in capsys.readouterr().err
