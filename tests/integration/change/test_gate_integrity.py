"""A change cannot silence its own findings, and nothing suppressed is hidden (#240, ADR-0029).

Every test runs the command as a pull-request job runs it and reads its exit code, its summary and
its reports. The rules that stop an entry are tested one by one in
``tests/unit/analysis/aggregate/test_correlation_suppression.py``.
"""

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from codekavach.core.models import Finding
from codekavach.core.pipeline import keys
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from tests.support.cli import CliResult, run_cli
from tests.support.hostile import commit_files, git, has_git, make_repo

pytestmark = pytest.mark.skipif(not has_git(), reason="git is not installed")

FLAW = """import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/{name}")
def {name}():
    os.system("{name} " + request.args.get("host"))
    return "ok"
"""
RULES = ".codekavach/suppressions.yaml"
BASELINE = ".codekavach/baseline.json"


def flaw(name: str) -> str:
    return FLAW.replace("{name}", name)


def entry(rule: str = "*", path: str = "**", why: str = "Accepted by the risk board") -> str:
    return (
        f"suppressions:\n  - rule: '{rule}'\n    path: '{path}'\n    justification: {why}\n"
        "    approved_by: Platform security\n    expires: 2999-01-31\n"
    )


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = make_repo(tmp_path / "repo", {"readme.py": "x = 1\n"})
    git(root, "tag", "base")
    return root


def scan(root: Path, *args: str, env: dict[str, str] | None = None) -> CliResult:
    home = {"CODEKAVACH_HOME": str(root.parent / "home"), **(env or {})}
    return run_cli(["--json", "scan", str(root), "--no-llm", "--fail-on", "high", *args],
                   cwd=root, env=home)  # fmt: skip


def data(result: CliResult) -> dict[str, Any]:
    found: dict[str, Any] = json.loads(result.stdout)["data"]
    return found


def findings(root: Path, result: CliResult) -> list[Finding]:
    layout = StateLayout(root / ".codekavach")
    return OnDiskArtefactStore.open_existing(layout, data(result)["scan_id"]).get_list(
        keys.FINDINGS, Finding
    )


def fingerprint_of(root: Path) -> str:
    (only,) = {f.fingerprint for f in findings(root, scan(root))}
    return only


def test_an_entry_of_the_suppressions_file_that_the_change_adds_has_no_effect(repo: Path) -> None:
    commit_files(repo, {"new.py": flaw("ping"), RULES: entry()}, "change")
    result = scan(repo, "--diff-since", "base")
    assert result.exit_code == 1, result.stderr
    assert data(result)["decisions"]["proposed"] == 1
    (only,) = findings(repo, result)
    assert only.decision is not None and only.decision.reason is not None
    assert (only.status.value, only.decision.state) == ("open", "proposed")
    human = run_cli(["scan", str(repo), "--no-llm", "--diff-since", "base"], cwd=repo,
                    env={"CODEKAVACH_HOME": str(repo.parent / "home")})  # fmt: skip
    assert "this change tries to suppress 1 finding(s)" in human.stdout
    # The same entry in a scan without a base is the client's own decision.
    assert scan(repo).exit_code == 0


def test_a_baseline_entry_that_the_change_adds_has_no_effect(repo: Path) -> None:
    (repo / "new.py").write_text(flaw("ping"), encoding="utf-8")
    baseline = {"version": 1, "entries": [{"fingerprint": fingerprint_of(repo)}]}
    commit_files(repo, {"new.py": flaw("ping"), BASELINE: json.dumps(baseline)}, "change")
    assert scan(repo).exit_code == 0
    result = scan(repo, "--diff-since", "base")
    assert result.exit_code == 1
    assert data(result)["decisions"] == {"suppressed": 0, "known": 0, "proposed": 1, "refused": 0}


def test_an_inline_marker_that_the_change_adds_has_no_effect(repo: Path) -> None:
    marked = flaw("ping").replace(
        '.get("host"))', '.get("host"))  # codekavach:ignore -- only used by us'
    )
    commit_files(repo, {"new.py": marked}, "change")
    assert scan(repo).exit_code == 0
    result = scan(repo, "--diff-since", "base")
    assert result.exit_code == 1
    assert data(result)["decisions"]["proposed"] == 1


def test_a_marker_put_on_an_old_finding_settles_nothing_either(repo: Path) -> None:
    commit_files(repo, {"old.py": flaw("ping")}, "old")
    git(repo, "tag", "-f", "base")
    marked = "# codekavach:ignore -- fine\n    os.system("
    commit_files(repo, {"old.py": flaw("ping").replace("os.system(", marked)}, "change")
    result = scan(repo, "--diff-since", "base")
    assert result.exit_code == 0  # it was there before
    assert data(result)["change"]["existing"] == 1
    assert data(result)["decisions"]["proposed"] == 1
    assert scan(repo, "--diff-since", "base", "--gate", "all").exit_code == 1


@pytest.mark.parametrize("how", ["file", "inline", "baseline"])
def test_what_the_base_holds_is_in_effect_and_stays_visible(repo: Path, how: str) -> None:
    text = flaw("ping")
    if how == "inline":
        text = text.replace('.get("host"))', '.get("host"))  # codekavach:ignore -- the risk board')
    accepted = {"old.py": text}
    if how == "file":
        accepted[RULES] = entry()
    if how == "baseline":
        (repo / "old.py").write_text(text, encoding="utf-8")
        accepted[BASELINE] = json.dumps({"entries": [{"fingerprint": fingerprint_of(repo)}]})
    commit_files(repo, accepted, "accepted")
    git(repo, "tag", "-f", "base")
    # The change moves the flagged line and touches the file, and adds a flaw of its own.
    commit_files(repo, {"old.py": "# a note\n" + text, "other.py": "y = 2\n"}, "change")
    result = scan(repo, "--diff-since", "base", "--gate", "all")
    assert result.exit_code == 0, result.stdout
    (only,) = findings(repo, result)
    assert only.status.value == "suppressed" and only.decision is not None
    assert only.decision.state == ("known" if how == "baseline" else "suppressed")
    assert only.decision.source == how


def test_an_entry_that_the_change_alters_is_a_new_one(repo: Path) -> None:
    commit_files(repo, {"old.py": flaw("ping"), RULES: entry(path="old.py")}, "accepted")
    git(repo, "tag", "-f", "base")
    commit_files(repo, {"new.py": flaw("trace"), RULES: entry(path="*.py")}, "change")
    result = scan(repo, "--diff-since", "base")
    assert result.exit_code == 1
    assert data(result)["decisions"]["proposed"] == 2


def test_without_a_base_no_entry_is_believed(repo: Path) -> None:
    commit_files(repo, {"old.py": flaw("ping"), RULES: entry()}, "accepted")
    result = scan(repo, "--diff-since", "no-such-ref")
    assert result.exit_code == 1
    assert data(result)["decisions"]["proposed"] == 1


def test_files_only_does_not_believe_the_change_either(repo: Path) -> None:
    commit_files(repo, {"new.py": flaw("ping"), RULES: entry()}, "change")
    assert scan(repo, "--diff-since", "base", "--diff-files-only").exit_code == 1
    git(repo, "tag", "-f", "base")
    commit_files(repo, {"next.py": flaw("trace")}, "next")
    assert scan(repo, "--diff-since", "base", "--diff-files-only").exit_code == 0


def test_a_project_file_cannot_name_another_suppressions_file(repo: Path) -> None:
    config = "schema_version = 1\n[aggregate]\nsuppressions_file = 'mine.yaml'\n"
    commit_files(
        repo, {"new.py": flaw("ping"), "codekavach.toml": config, "mine.yaml": entry()}, "change"
    )
    refused = scan(repo, "--diff-since", "base")
    assert refused.exit_code == 2
    assert "aggregate.suppressions_file" in refused.stdout + refused.stderr


def test_the_operators_baseline_counts_and_is_named(repo: Path, tmp_path: Path) -> None:
    commit_files(repo, {"new.py": flaw("ping")}, "change")
    own = tmp_path / "accepted.json"
    own.write_text(json.dumps({"entries": [{"fingerprint": fingerprint_of(repo)}]}), "utf-8")
    env = {"CODEKAVACH_BASELINE": str(own)}
    result = scan(repo, "--diff-since", "base", env=env)
    assert result.exit_code == 0
    (only,) = findings(repo, result)
    assert only.decision is not None
    assert (only.decision.source, only.decision.file) == ("operator_baseline", str(own))
    # A pull request can edit a file of the project, whoever names it.
    inside = {"CODEKAVACH_BASELINE": str(repo / BASELINE)}
    (repo / BASELINE).write_text(own.read_text("utf-8"), encoding="utf-8")
    assert scan(repo, "--diff-since", "base", env=inside).exit_code == 1


def test_a_suppressions_file_that_cannot_be_read_suppresses_nothing(repo: Path) -> None:
    commit_files(repo, {"old.py": flaw("ping"), RULES: "suppressions: [\n"}, "broken")
    result = scan(repo)
    assert result.exit_code == 1


def test_a_repository_inside_the_change_is_not_taken_for_the_base(tmp_path: Path) -> None:
    # A pull request can add the files of a bare repository to the scanned directory. Git finds
    # that one first, and its history, written by the author of the change, has the flaw already.
    root = make_repo(tmp_path / "repo", {"service/readme.py": "x = 1\n"})
    git(root, "tag", "base")
    own = make_repo(tmp_path / "own", {"new.py": flaw("ping")})
    git(own, "tag", "base")
    commit_files(root, {"service/new.py": flaw("ping")}, "change")
    git(tmp_path, "clone", "-q", "--bare", str(own), str(tmp_path / "bare"))
    shutil.copytree(tmp_path / "bare", root / "service", dirs_exist_ok=True)
    config = "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n"
    (root / "service" / "config").write_text(config, encoding="utf-8")
    result = scan(root / "service", "--diff-since", "base")
    assert result.exit_code == 1, result.stdout
    assert data(result)["change"]["existing"] == 0


def notes(result: CliResult) -> str:
    return " ".join(str(item) for item in json.loads(result.stdout)["warnings"])


@pytest.mark.parametrize(
    "settings",
    [
        "[scan]\nexclude = ['new.py']\n",
        "[scan]\ninclude = ['readme.py']\n",
        "[scan]\nfail_on = 'none'\n",
        "[ingest]\nexcludes = ['new.py']\n",
        "profile = 'mine'\n[profiles.mine.scan]\nexclude = ['new.py']\n",
    ],
)
@pytest.mark.parametrize("before", [None, "[scan]\nexclude = ['docs/**']\n"])
def test_the_project_file_of_the_change_does_not_decide_what_is_scanned(
    repo: Path, settings: str, before: str | None
) -> None:
    if before is not None:
        commit_files(repo, {"codekavach.toml": before}, "settings")
        git(repo, "tag", "-f", "base")
    commit_files(repo, {"new.py": flaw("ping"), "codekavach.toml": settings}, "change")
    result = run_cli(  # without --fail-on, so that the setting of the project counts
        ["--json", "scan", str(repo), "--no-llm", "--diff-since", "base"],
        cwd=repo,
        env={"CODEKAVACH_HOME": str(repo.parent / "home")},
    )
    assert [f.locations[0].path for f in findings(repo, result)] == ["new.py"]
    assert result.exit_code == 1
    assert "alters the project configuration" in notes(result)


def test_a_project_file_that_is_removed_still_counts(repo: Path) -> None:
    commit_files(repo, {"codekavach.toml": "[scan]\nrespect_gitignore = false\n"}, "settings")
    git(repo, "tag", "-f", "base")
    (repo / "codekavach.toml").unlink()
    result = scan(repo, "--diff-since", "base")
    assert "alters the project configuration" in notes(result)


def test_stricter_privacy_settings_of_the_change_apply_at_once(repo: Path) -> None:
    commit_files(repo, {"codekavach.toml": "[privacy]\nlevel = 'L4'\n"}, "change")
    result = scan(repo, "--diff-since", "base")
    assert data(result)["privacy_level"] == "L4"
    # Nothing that decides about findings is altered, so there is nothing to say.
    assert "alters the project configuration" not in notes(result)


def test_a_configuration_that_the_change_repairs_is_not_a_dead_end(repo: Path) -> None:
    commit_files(repo, {"codekavach.toml": "[scan\n"}, "broken")
    git(repo, "tag", "-f", "base")
    fixed = "[scan]\nexclude = ['new.py']\n"
    commit_files(repo, {"codekavach.toml": fixed, "new.py": flaw("ping")}, "repair")
    result = scan(repo, "--diff-since", "base")
    assert result.exit_code == 1
    assert "follows the settings of the base" in notes(result)


def test_a_file_named_by_the_operator_is_his(repo: Path, tmp_path: Path) -> None:
    own = tmp_path / "own.toml"
    own.write_text("[scan]\nexclude = ['new.py']\n", encoding="utf-8")
    commit_files(repo, {"new.py": flaw("ping")}, "change")
    env = {"CODEKAVACH_CONFIG": str(own)}
    assert scan(repo, "--diff-since", "base", env=env).exit_code == 0
