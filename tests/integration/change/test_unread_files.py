"""A change cannot hide a file from the gate by making it unreadable (#240, ADR-0030).

A NUL character in a comment, padding over a size limit or a directory below the depth limit keeps
a source file out of the scan. The scan names it, and with ``scan.fail_on_unread`` the gate fails.
The setting is that of the base, the operator or the organisation, never that of the change.
"""

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from tests.support.cli import CliResult, run_cli
from tests.support.hostile import commit_files, git, has_git, make_repo

pytestmark = pytest.mark.skipif(not has_git(), reason="git is not installed")

CONFIG = "codekavach.toml"
ON, OFF = "[scan]\nfail_on_unread = true\n", "[scan]\nfail_on_unread = false\n"
FLAW = 'import os\n\n\ndef run(name):\n    os.system("ls " + name)\n'
NUL = "# \0\n" + FLAW
UNPARSED = FLAW + "# padding\n" * 220_000  # over parsing.max_source_bytes, under the ingest limit
ERRORS = FLAW + "print 'a' % ) (\n" * 60  # the grammar gives up on it, and so do the rules
UNREAD = FLAW + "# padding\n" * 520_000  # over the size limit of ingest


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = make_repo(tmp_path / "repo", {"readme.py": "x = 1\n"})
    git(root, "tag", "base")
    return root


def scan(
    root: Path, *args: str, base: str = "base", env: dict[str, str] | None = None
) -> CliResult:
    home = {"CODEKAVACH_HOME": str(root.parent / "home"), **(env or {})}
    return run_cli(
        ["--json", "scan", str(root), "--no-llm", "--diff-since", base, *args], cwd=root, env=home
    )


def unread(result: CliResult) -> dict[str, Any]:
    found: dict[str, Any] = json.loads(result.stdout)["data"]["threshold"]["unread"]
    return found


def set_base(root: Path, files: dict[str, str]) -> None:
    commit_files(root, files, "base")
    git(root, "tag", "-f", "base")


@pytest.mark.parametrize(
    ("path", "text"),
    [
        ("hidden.py", NUL),
        ("hidden.py", UNREAD),
        ("hidden.py", UNPARSED),
        ("/".join(["d"] * 70) + "/hidden.py", FLAW),
        ("hidden.py", ERRORS),
        ("hidden", "#!/usr/bin/env python3\n" + NUL),
        ("hidden", "#!/usr/bin/env python3\n" + UNREAD),
        ("hidden.yml", "services:\n  a:\n    privileged: true\n" + "# padding\n" * 110_000),
    ],
    ids=[
        "nul",
        "over-the-size-limit",
        "too-large-to-parse",
        "too-deep",
        "syntax-errors",
        "script-without-extension",
        "large-script-without-extension",
        "too-large-to-check",
    ],
)
def test_a_file_that_nobody_can_read_fails_the_gate_of_the_base(
    repo: Path, path: str, text: str
) -> None:
    set_base(repo, {CONFIG: ON})
    commit_files(repo, {path: text}, "change")
    result = scan(repo)
    assert unread(result) == {"files": 1, "fail": True, "exceeded": True}, result.stderr
    assert result.exit_code == 1
    assert "one source file that could not be read" in result.stdout
    assert scan(repo, "--fail-on", "none").exit_code == 1  # it is no finding with a severity


@pytest.mark.parametrize(
    ("target", "files"),
    [("notes.txt", 1), ("other.js", 1), ("absent.py", 1), ("../away.py", 1), ("lib.py", 0)],
)
def test_a_link_with_the_name_of_a_source_file_must_lead_to_one(
    repo: Path, target: str, files: int
) -> None:
    set_base(repo, {CONFIG: ON})
    (repo / "hidden.py").symlink_to(target)
    commit_files(repo, {"notes.txt": FLAW, "other.js": "let a = 1;\n", "lib.py": "x = 1\n"}, "c")
    result = scan(repo)
    assert (unread(result)["files"], result.exit_code) == (files, files), result.stderr


@pytest.mark.skipif(sys.platform != "linux", reason="other systems refuse such names")
@pytest.mark.parametrize(
    "name", ["h\nx.py", "d\\x.py", "h\udcff.py", "/".join(["n" * 200] * 6) + ".py"]
)
def test_a_file_whose_name_nothing_can_store_is_named_and_stops_no_scan(
    repo: Path, name: str
) -> None:
    set_base(repo, {CONFIG: ON, "d/x.py": "x = 1\n"})
    commit_files(repo, {"seen.py": FLAW}, "change")
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(FLAW, encoding="utf-8")
    result = scan(repo)
    assert result.exit_code == 1, result.stderr
    threshold = json.loads(result.stdout)["data"]["threshold"]
    assert (threshold["counted"], threshold["unread"]["files"]) == (1, 1)


SECRET = 'AWS = "AKIAIOSFODNN7EXAMPLE"\n'


@pytest.mark.parametrize(
    "padding", ["# " + ";" * 200 + "\n", "# " + "x" * 98 + "\n"], ids=["semicolons", "length"]
)
def test_padding_does_not_hide_a_secret(repo: Path, padding: str) -> None:
    long = padding if ";" in padding else padding * 11_000  # over one million bytes
    set_base(repo, {CONFIG: '[scan]\nfail_on = "low"\n'})
    commit_files(repo, {"settings.py": SECRET + long}, "change")
    result = scan(repo)
    assert result.exit_code == 1, result.stderr
    assert json.loads(result.stdout)["data"]["threshold"]["counted"] == 1


def test_a_file_that_was_unreadable_before_is_not_part_of_the_change(repo: Path) -> None:
    set_base(repo, {CONFIG: ON, "old.py": NUL})
    commit_files(repo, {"new.py": "y = 2\n"}, "change")
    result = scan(repo)
    assert (result.exit_code, unread(result)["files"]) == (0, 0)


def test_a_file_that_is_no_source_does_not_count(repo: Path) -> None:
    set_base(repo, {CONFIG: ON})
    commit_files(repo, {"logo.png": "\0\0"}, "change")
    assert scan(repo).exit_code == 0


def test_a_changed_file_in_a_place_the_scan_leaves_out_is_announced(repo: Path) -> None:
    set_base(repo, {CONFIG: ON, "vendor/old.py": FLAW})
    commit_files(repo, {"build/a.py": FLAW, "vendor/b.py": FLAW, "build/a.txt": "x\n"}, "change")
    result = scan(repo)
    assert (result.exit_code, unread(result)["files"]) == (0, 0)
    assert "This change adds or alters 2 source files in a place that the scan" in result.stdout
    set_base(repo, {"seen.py": "y = 1\n"})
    commit_files(repo, {"seen.py": "y = 2\n"}, "change")
    assert "in a place that the scan leaves out" not in scan(repo).stdout


def test_the_command_line_only_names_the_file_when_nobody_set_it(repo: Path) -> None:
    commit_files(repo, {"hidden.py": NUL}, "change")
    result = scan(repo)
    assert (result.exit_code, unread(result)) == (
        0,
        {"files": 1, "fail": None, "exceeded": False},
    )
    human = run_cli(
        ["scan", str(repo), "--no-llm", "--diff-since", "base"],
        cwd=repo,
        env={"CODEKAVACH_HOME": str(repo.parent / "home")},
    )
    assert "1 source file of the change could not be read or parsed: not counted" in human.stdout


@pytest.mark.parametrize("change", [OFF, "", None], ids=["off", "unset", "file-removed"])
def test_the_change_cannot_switch_it_off(repo: Path, change: str | None) -> None:
    set_base(repo, {CONFIG: ON})
    if change is None:
        git(repo, "rm", "-q", CONFIG)
        commit_files(repo, {"hidden.py": NUL}, "change")
    else:
        commit_files(repo, {CONFIG: change, "hidden.py": NUL}, "change")
    result = scan(repo)
    assert (result.exit_code, unread(result)["fail"]) == (1, True)


def test_a_waiver_that_only_the_change_holds_counts_as_unset(repo: Path) -> None:
    commit_files(repo, {CONFIG: OFF, "hidden.py": NUL}, "change")
    assert unread(scan(repo))["fail"] is None  # so the action still fails
    assert unread(scan(repo, base="no-such-ref"))["fail"] is None


@pytest.mark.parametrize(
    ("config", "args", "env", "applied"),
    [
        ('fail_on = "none"', (), {}, "high"),
        ('fail_on = "critical"', (), {}, "high"),
        ('fail_on = "low"', (), {}, "low"),
        ('fail_on = "low"', ("--fail-on", "none"), {}, "none"),
        ('fail_on = "none"', (), {"CODEKAVACH_SCAN__FAIL_ON": "critical"}, "critical"),
    ],
)
def test_without_a_base_a_change_cannot_raise_its_threshold(
    repo: Path, config: str, args: tuple[str, ...], env: dict[str, str], applied: str
) -> None:
    commit_files(repo, {CONFIG: f"[scan]\n{config}\n", "flaw.py": FLAW}, "change")
    result = scan(repo, *args, base="no-such-ref", env=env)
    threshold = json.loads(result.stdout)["data"]["threshold"]
    assert threshold["fail_on"] == applied, result.stderr
    assert result.exit_code == (0 if applied == "none" else 1), result.stderr


def test_a_waiver_of_the_base_is_in_effect(repo: Path) -> None:
    set_base(repo, {CONFIG: OFF})
    commit_files(repo, {"hidden.py": NUL}, "change")
    result = scan(repo)
    assert (result.exit_code, unread(result)["fail"]) == (0, False)


def test_without_a_base_every_file_nobody_can_read_counts(repo: Path) -> None:
    set_base(repo, {CONFIG: ON, "old.py": NUL, "large.py": UNPARSED})
    result = scan(repo, base="no-such-ref")
    assert (result.exit_code, unread(result)["files"]) == (1, 2)
    assert "The base of this change is not known" in result.stdout


def test_the_organisation_can_lock_it(repo: Path, tmp_path: Path) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text(
        'policy_version = 1\norganisation = "Synthetic Bank"\nenforcement = "clamp"\n'
        '[lock]\n"scan.fail_on_unread" = true\n',
        encoding="utf-8",
    )
    set_base(repo, {CONFIG: OFF})
    commit_files(repo, {"hidden.py": NUL}, "change")
    result = scan(repo, env={"CODEKAVACH_ORG_POLICY": str(policy)})
    assert (result.exit_code, unread(result)["fail"]) == (1, True), result.stderr


def test_the_operator_can_set_it_for_every_project(repo: Path) -> None:
    commit_files(repo, {CONFIG: OFF, "hidden.py": NUL}, "change")
    assert scan(repo, env={"CODEKAVACH_SCAN__FAIL_ON_UNREAD": "true"}).exit_code == 1


@pytest.mark.parametrize(
    ("base", "conclusion"), [("", "failure"), (OFF, "success"), (ON, "failure")]
)
def test_the_check_run_follows_the_setting_of_the_base(
    repo: Path, base: str, conclusion: str
) -> None:
    set_base(repo, {CONFIG: base})
    commit_files(repo, {CONFIG: OFF, "hidden.py": NUL}, "change")
    number = json.loads(scan(repo).stdout)["data"]["scan_id"]
    planned = run_cli(
        ["--json", "sync", "github", str(repo), "--scan", number, "--repo", "o/r", "--checks"],
        cwd=repo,
        env={"CODEKAVACH_HOME": str(repo.parent / "home")},
    )
    checks = json.loads(planned.stdout)["data"]["checks"]
    assert (checks["status"], checks["conclusion"]) == ("planned", conclusion), planned.stderr


def sync(repo: Path, *args: str) -> dict[str, Any]:
    done = run_cli(
        ["--json", "sync", *args, "--repo", "o/r"],
        cwd=repo,
        env={"CODEKAVACH_HOME": str(repo.parent / "home")},
    )
    assert done.exit_code == 0, done.stderr
    data: dict[str, Any] = json.loads(done.stdout)["data"]
    return data


@pytest.mark.parametrize("hidden", [False, True], ids=["finding", "unread-file"])
def test_a_change_cannot_lower_the_threshold_of_its_own_check(
    repo: Path, tmp_path: Path, hidden: bool
) -> None:
    set_base(repo, {CONFIG: '[scan]\nfail_on = "low"\n'})
    waived = {CONFIG: '[scan]\nfail_on = "none"\n', "new.py": NUL if hidden else FLAW}
    commit_files(repo, waived, "change")
    result = scan(repo)
    assert result.exit_code == (0 if hidden else 1)
    number = json.loads(result.stdout)["data"]["scan_id"]
    checks = sync(repo, "github", str(repo), "--scan", number, "--checks", "--no-issues")["checks"]
    assert checks["conclusion"] == "failure"
    out = tmp_path / "report.json"
    head = git(repo, "rev-parse", "HEAD").strip()
    sync(
        repo, "pull-request", str(repo), "--scan", number, "--pull", "7", "--commit", head,
        "--export", str(out),
    )  # fmt: skip
    written = json.loads(out.read_text(encoding="utf-8"))
    assert (written["fail_on"], written.get("unread_files", 0)) == ("low", int(hidden))


def test_the_report_of_a_pull_request_settles_nothing_and_carries_the_gate(
    repo: Path, tmp_path: Path
) -> None:
    commit_files(repo, {"hidden.py": NUL}, "change")
    number = json.loads(scan(repo).stdout)["data"]["scan_id"]
    out = tmp_path / "report.json"
    done = run_cli(
        [
            "--json", "sync", "pull-request", str(repo), "--scan", number, "--repo", "o/r",
            "--pull", "7", "--commit", git(repo, "rev-parse", "HEAD").strip(), "--export", str(out),
        ],
        cwd=repo,
        env={"CODEKAVACH_HOME": str(repo.parent / "home")},
    )  # fmt: skip
    assert done.exit_code == 0, done.stderr
    written = json.loads(out.read_text(encoding="utf-8"))
    # A finding in the hidden file is absent, not gone: its thread stays open.
    assert (written["unread_files"], written["whole"]) == (1, False)
