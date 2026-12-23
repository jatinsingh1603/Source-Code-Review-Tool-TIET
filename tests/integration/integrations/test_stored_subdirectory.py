"""The stored scan of a sub-directory can be read back from every command that takes a target.

A scan belongs to the project, which for ``scan repo/services/pay`` is the repository. Reading it
back looked for a project at the sub-directory itself, so a successful scan was followed by "no
stored scan found" in the Action, the VS Code extension and ``sync github``.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from tests.support.cli import CliResult, run_cli
from tests.support.github_fake import FakeGitHub

from codekavach.config import load_settings
from codekavach.integrations.github import run_github_sync
from codekavach.integrations.store import ScanNotFoundError, load_scan

INJECTION = 'import os\n\n\ndef run(name):\n    os.system("ls " + name)\n'
SUB = "services/pay"
CLEAN = {"CODEKAVACH_LLM__ENABLED": "false", "GITHUB_TOKEN": "", "GH_TOKEN": ""}


def command(root: Path, *args: str) -> CliResult:
    return run_cli([*args], cwd=root, home=root.parent / "home", env=CLEAN)


def scan(root: Path, *args: str) -> str:
    result = command(root, "scan", *args, "--offline", "--fail-on", "none", "--json")
    assert result.exit_code == 0, result.stderr
    return str(result.json["data"]["scan_id"])


@pytest.fixture(scope="module")
def repo(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("mono") / "repo"
    for name in (SUB, "services/web"):
        (root / name).mkdir(parents=True)
        (root / name / "app.py").write_text(INJECTION, encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(root)], check=True)  # noqa: S607
    return root


@pytest.fixture(scope="module")
def scanned(repo: Path) -> dict[str, str]:
    """Scan ids: the sub-directory first, the whole repository after it."""
    return {"sub": scan(repo, SUB), "whole": scan(repo, ".")}


def paths(data: dict[str, Any]) -> set[str]:
    return {str(loc["path"]) for f in data["findings"] for loc in f["locations"]}


def read(repo: Path, *args: str) -> dict[str, Any]:
    result = command(repo, "findings", *args, "--json")
    assert result.exit_code == 0, result.stdout + result.stderr
    data: dict[str, Any] = result.json["data"]
    return data


def test_the_scan_of_a_directory_is_read_back_from_it(repo: Path, scanned: dict[str, str]) -> None:
    data = read(repo, SUB, "--scan", scanned["sub"])
    assert paths(data) == {"app.py"}
    assert (data["scanned_directory"], data["complete"]) == (SUB, False)
    # From above, the same finding is named from there.
    assert paths(read(repo, ".", "--scan", scanned["sub"])) == {f"{SUB}/app.py"}


def test_a_directory_of_a_wider_scan_shows_its_own_findings(
    repo: Path, scanned: dict[str, str]
) -> None:
    data = read(repo, SUB)
    assert data["scan_id"] == scanned["whole"], "the newest scan that covers the directory"
    assert paths(data) == {"app.py"}
    assert data["summary"]["findings_total"] == len(data["findings"]) > 0
    whole = read(repo, ".")
    assert paths(whole) == {f"{SUB}/app.py", "services/web/app.py"} and whole["complete"] is True


def test_sarif_names_files_from_the_top_of_the_repository(
    repo: Path, scanned: dict[str, str]
) -> None:
    result = command(repo, "findings", SUB, "--scan", scanned["sub"], "--format", "sarif")
    assert result.exit_code == 0, result.stderr
    results = json.loads(result.stdout)["runs"][0]["results"]
    uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results}
    assert uris == {f"{SUB}/app.py"}


def test_a_scan_of_a_sibling_directory_is_not_shown(repo: Path, scanned: dict[str, str]) -> None:
    settings = load_settings(target=repo, env=dict(os.environ)).settings
    with pytest.raises(ScanNotFoundError, match="services/pay, not services/web"):
        load_scan(repo / "services/web", settings, scanned["sub"])


def test_sync_from_a_directory_previews_repository_paths(
    repo: Path, scanned: dict[str, str]
) -> None:
    result = command(
        repo,
        "sync",
        "github",
        SUB,
        "--scan",
        scanned["sub"],
        "--repo",
        "o/r",
        "--dry-run",
        "--json",
    )
    assert result.exit_code == 0, result.stdout + result.stderr
    data = result.json["data"]
    assert data["created"] > 0
    assert f"{SUB}/app.py" in data["preview"]["first_body"]


def test_syncing_a_part_of_the_project_closes_no_issue(repo: Path, scanned: dict[str, str]) -> None:
    fake = FakeGitHub()
    settings = load_settings(
        target=repo,
        env={
            "CODEKAVACH_INTEGRATIONS__GITHUB__ENABLED": "true",
            "CODEKAVACH_INTEGRATIONS__GITHUB__REPOSITORY": "o/r",
        },
    ).settings

    def sync(scan_id: str, target: Path) -> Any:
        return run_github_sync(
            scan_id, settings, repo="o/r", project=None, issues=True, board=False, dry_run=False,
            target=target, client=fake.client(),
        )  # fmt: skip

    try:
        whole = sync(scanned["whole"], repo)
        assert whole["created"] >= 2
        for scan_id in (scanned["sub"], scanned["whole"]):
            part = sync(scan_id, repo / SUB)
            assert part["closed"] == 0
            assert any("no issue was closed" in note for note in part["notes"])
    finally:  # the scans are shared, and the resumable state is kept per scan
        shutil.rmtree(repo / ".codekavach" / "github")
    assert {issue["state"] for issue in fake.issues} == {"open"}


def test_the_report_of_a_directory_uses_its_scan(repo: Path, scanned: dict[str, str]) -> None:
    result = command(repo, "report", "services/web", "--format", "json", "--json")
    assert result.exit_code == 0, result.stdout + result.stderr
    assert result.json["data"]["scan_id"] == scanned["whole"]


def test_the_baseline_of_a_directory_is_the_one_the_next_scan_reads(
    repo: Path, scanned: dict[str, str]
) -> None:
    made = command(repo, "baseline", "create", SUB, "--scan", scanned["sub"], "--json")
    assert made.exit_code == 0, made.stdout + made.stderr
    try:
        assert (repo / ".codekavach" / "baseline.json").is_file()
        assert not (repo / SUB / ".codekavach").exists()
        shown = command(repo, "baseline", "show", "--json").json["data"]
        assert {e["path"] for e in shown["entries"]} == {f"{SUB}/app.py"}
    finally:
        assert command(repo, "baseline", "clear", SUB, "--json").json["data"]["removed"] is True


@pytest.mark.parametrize("engine", ["semgrep-ce", "no-such-engine"])
def test_an_engine_that_was_asked_for_and_did_not_run_is_a_gap(tmp_path: Path, engine: str) -> None:
    # The scan said "completed" with fewer findings, the Action passed, and the issue sync took the
    # findings of the missing engine for fixed.
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(INJECTION, encoding="utf-8")
    arguments = ["scan", str(root), "--offline", "--fail-on", "none", "--json"]
    # No engine is installed on this path, whatever the machine has.
    env = {**CLEAN, "CODEKAVACH_ENGINES__ENABLED": json.dumps([engine]), "PATH": "/nonexistent"}
    result = run_cli(arguments, cwd=root, home=tmp_path / "home", env=env)
    assert result.exit_code == 0, result.stderr
    name = f"analyse-engines:{engine}"
    assert result.json["data"]["degraded_stages"] == [name]
    assert any(engine in warning["message"] for warning in result.json["warnings"])
    strict = run_cli([*arguments, "--strict"], cwd=root, home=tmp_path / "home", env=env)
    assert strict.exit_code == 4
    data = command(root, "findings", ".", "--json").json["data"]
    assert (data["complete"], data["failed_stages"]) == (False, [name])
