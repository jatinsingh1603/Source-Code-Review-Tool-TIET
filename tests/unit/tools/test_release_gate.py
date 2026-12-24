"""The release helper tags only when the privacy suite ran green at HEAD (E28-01)."""

import importlib.util
import json
import re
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


def _changelog(root: Path, *versions: str) -> None:
    sections = "".join(
        f"\n## [{v}] - 2026-12-24\n\n### Added\n\n- What {v} brings.\n" for v in versions
    )
    (root / "CHANGELOG.md").write_text(f"# Changelog\n{sections}", encoding="utf-8")


def _signed(tag: str, commit: str) -> str:
    """The committed page, filled in the way two reviewers would."""
    text = (ROOT / release_gate.SIGNOFF).read_text(encoding="utf-8")
    text = text.replace("| Tag | open |", f"| Tag | {tag} |")
    text = text.replace("| Commit reviewed | open |", f"| Commit reviewed | {commit} |")
    text = text.replace(" | open | open |\n", " | pass | run of 2026-12-24 |\n")
    head, _, _ = text.partition("| Name | Role | Date |")
    return (
        f"{head}| Name | Role | Date |\n|---|---|---|\n"
        "| Reviewer One | Security lead | 2026-12-24 |\n"
        "| Reviewer Two | Maintainer | 2026-12-24 |\n"
    )


def _sign(root: Path, tag: str) -> None:
    page = root / release_gate.SIGNOFF
    page.parent.mkdir(parents=True, exist_ok=True)
    page.write_text(_signed(tag, _git(root, "rev-parse", "HEAD")), encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-q", "-m", "sign")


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
    _changelog(root, "1.2.3")
    (root / "changelog.d").mkdir()
    (root / "changelog.d" / "README.md").write_text("How to write one.\n", encoding="utf-8")
    (root / ".gitignore").write_text("build/\n", encoding="utf-8")
    _git(root, "add", ".")
    _git(root, "commit", "-q", "-m", "a")
    _sign(root, "v1.2.3")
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
    assert release_gate.main(["check", "v1.2.3"]) == 0
    assert release_gate.main(["check", "v1.2.3-rc.1"]) == 1
    assert "not 1.2.3rc1" in capsys.readouterr().err
    (repo / "pyproject.toml").write_text('[project]\nversion = "1.2.3rc1"\n', encoding="utf-8")
    release_gate.check_version("v1.2.3-rc.1", repo=repo)
    extension = repo / "extensions" / "vscode" / "package.json"
    extension.parent.mkdir(parents=True)
    extension.write_text('{"version": "0.1.0"}', encoding="utf-8")
    assert release_gate.main(["check", "v1.2.3-rc.1"]) == 1
    assert "package.json has version 0.1.0" in capsys.readouterr().err


# the changelog


def test_the_notes_are_the_section_of_the_version(repo: Path) -> None:
    _changelog(repo, "1.2.4", "1.2.3", "1.2.2")
    assert release_gate.notes("v1.2.3", repo=repo) == "### Added\n\n- What 1.2.3 brings."
    with pytest.raises(release_gate.RefusedError, match=r"no section for 1\.2\.5"):
        release_gate.notes("v1.2.5", repo=repo)
    (repo / "CHANGELOG.md").write_text("## [1.2.3] - 2026-12-24\n\n", encoding="utf-8")
    with pytest.raises(release_gate.RefusedError, match="empty"):
        release_gate.notes("v1.2.3", repo=repo)


def test_notes_too_long_for_a_release_end_after_an_entry_with_a_link(repo: Path) -> None:
    entries = "".join(f"- Entry {i} of many.\n" for i in range(100))
    text = f"## [1.2.3] - 2026-12-24\n\n### Added\n\n{entries}"
    (repo / "CHANGELOG.md").write_text(text, encoding="utf-8")
    assert release_gate.release_text("v1.2.3", repo=repo).endswith("- Entry 99 of many.")
    cut = release_gate.release_text("v1.2.3", repo=repo, limit=500)
    kept, _, link = cut.rpartition("\n\n")
    assert len(kept) <= 500
    assert kept.splitlines()[-1].endswith(" of many.")
    assert "/blob/v1.2.3/CHANGELOG.md" in link


def test_a_fragment_that_is_left_stops_the_release(repo: Path) -> None:
    (repo / "changelog.d" / "12.fixed.md").write_text("Fixed.\n", encoding="utf-8")
    with pytest.raises(release_gate.RefusedError, match=r"1 fragment\(s\), first 12\.fixed\.md"):
        release_gate.check_ready("v1.2.3", repo=repo)


# the sign-off


def test_the_committed_page_is_open_and_refuses_a_stable_release() -> None:
    text = (ROOT / release_gate.SIGNOFF).read_text(encoding="utf-8")
    found = release_gate.open_items(text, "v1.0.0")
    assert "0 of two reviewers signed with name, role and date" in found
    assert {name for name in release_gate.SIGNOFF_CHECKS if f"{name}: the result is open" in found}
    assert len(found) == len(release_gate.SIGNOFF_CHECKS) + 3
    rows = [row[0] for row in release_gate._rows(text, "Checks")]
    assert rows == list(release_gate.SIGNOFF_CHECKS)


@pytest.mark.parametrize(
    ("old", "new", "reason"),
    [
        ("| Tag | v1.2.3 |", "| Tag | v1.2.2 |", "it is for v1.2.2, not v1.2.3"),
        (r"| Privacy suite | ", "| Privacy | ", "Privacy suite: the result is open"),
        ("| pass | run of 2026-12-24 |", "| fail | run of 2026-12-24 |", "the result is fail"),
        ("| pass | run of 2026-12-24 |", "| pass |  |", "no evidence is named"),
        ("| Reviewer Two |", "| reviewer one |", "1 of two reviewers"),
        ("| Maintainer | 2026-12-24 |", "| Maintainer | soon |", "1 of two reviewers"),
    ],
)
def test_an_incomplete_sign_off_stops_a_stable_release(
    repo: Path, old: str, new: str, reason: str
) -> None:
    page = repo / release_gate.SIGNOFF
    text = page.read_text(encoding="utf-8")
    assert old in text
    release_gate.check_signoff("v1.2.3", repo=repo)
    page.write_text(text.replace(old, new, 1), encoding="utf-8")
    with pytest.raises(release_gate.RefusedError, match=re.escape(reason)):
        release_gate.check_signoff("v1.2.3", repo=repo)
    release_gate.check_signoff("v0.9.0", repo=repo)


def test_a_change_after_the_review_or_an_unknown_commit_voids_the_sign_off(repo: Path) -> None:
    (repo / "a.txt").write_text("changed after the review\n", encoding="utf-8")
    _git(repo, "commit", "-q", "-am", "late")
    with pytest.raises(release_gate.RefusedError, match=r"changed after .* first a\.txt"):
        release_gate.check_signoff("v1.2.3", repo=repo)
    page = repo / release_gate.SIGNOFF
    page.write_text(_signed("v1.2.3", "0" * 40), encoding="utf-8")
    with pytest.raises(release_gate.RefusedError, match="not in this history"):
        release_gate.check_signoff("v1.2.3", repo=repo)
    page.unlink()
    with pytest.raises(release_gate.RefusedError, match="is missing"):
        release_gate.check_signoff("v1.2.3", repo=repo)


def test_every_reason_is_named_at_once(repo: Path) -> None:
    (repo / "changelog.d" / "12.fixed.md").write_text("Fixed.\n", encoding="utf-8")
    with pytest.raises(release_gate.RefusedError) as refused:
        release_gate.check_ready("v2.0.0", repo=repo)
    for part in ("pyproject.toml has version", "no section for 2.0.0", "it is for v1.2.3"):
        assert part in str(refused.value)


# the CI run


def _run(**changes: object) -> dict[str, object]:
    return {
        "name": "ci-ok",
        "head_sha": "a" * 40,
        "status": "completed",
        "conclusion": "success",
        "started_at": "2026-12-24T10:00:00Z",
        "html_url": "https://example.invalid/run/1",
        "app": {"slug": "github-actions"},
        **changes,
    }


def test_a_green_ci_run_of_the_commit_is_accepted(tmp_path: Path) -> None:
    older = _run(conclusion="failure", started_at="2026-12-24T09:00:00Z")
    answer = tmp_path / "checks.json"
    answer.write_text(json.dumps({"check_runs": [_run(), older]}), encoding="utf-8")
    assert release_gate.main(["ci", str(answer), "--commit", "a" * 40]) == 0
    assert release_gate.main(["ci", str(answer), "--commit", "b" * 40]) == 1


@pytest.mark.parametrize(
    ("runs", "reason"),
    [
        ([], "no ci-ok run"),
        ([_run(name="lint")], "no ci-ok run"),
        ([_run(app={"slug": "some-app"})], "no ci-ok run"),
        ([_run(conclusion="failure")], "not green .* failure"),
        ([_run(conclusion=None, status="in_progress")], "not green .* in_progress"),
        ([_run(), _run(conclusion="cancelled", started_at="2026-12-24T11:00:00Z")], "cancelled"),
    ],
)
def test_a_commit_without_a_green_ci_run_is_refused(
    runs: list[dict[str, object]], reason: str
) -> None:
    with pytest.raises(release_gate.RefusedError, match=reason):
        release_gate.check_ci({"check_runs": runs}, "a" * 40)
