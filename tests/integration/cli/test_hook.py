"""``codekavach hook`` over a real repository: what a change introduced, and nothing else (E35)."""

import json
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from codekavach.cli.hook_events import MAX_EVENT_BYTES
from codekavach.config import load_settings
from codekavach.privacy.egress.assistant_answers import open_answers
from codekavach.privacy.egress.ledger import FileLock
from tests.support.hook_project import (
    FIXED,
    HELPER,
    INJECTION,
    MCP_ON,
    OLD,
    PROJECT,
    Repository,
    repository,
    rules,
)
from tests.support.hostile import commit_files, git, has_git

pytestmark = pytest.mark.skipif(not has_git(), reason="git is not installed")


@pytest.fixture(scope="module")
def shared(tmp_path_factory: pytest.TempPathFactory) -> Repository:
    return repository(tmp_path_factory.mktemp("hook"))


@pytest.fixture
def repo(shared: Repository) -> Iterator[Repository]:
    """The repository at its commit; the caches of earlier tests stay, as in real use."""
    yield shared
    git(shared.root, "checkout", "-q", "--", ".")
    git(shared.root, "clean", "-fdq")


def test_an_injection_is_reported_and_the_old_finding_beside_it_is_not(repo: Repository) -> None:
    repo.write("old.py", OLD + INJECTION)
    code, envelope = repo.json("hook", "check")
    data = envelope["data"]
    assert code == 1 and envelope["errors"][0]["code"] == "threshold_exceeded"
    assert data["checked"] is True and data["base"] == "HEAD" and data["failed_stages"] == []
    assert {(path, change) for path, change, _ in rules(data["findings"])} == {
        ("old.py", "introduced")
    }
    assert 89 in {cwe for *_, cwe in rules(data["findings"])}
    assert data["older_findings"] >= 1 and data["project"] == str(repo.root)
    # The last full scan stays the last scan: a check is none.
    code, envelope = repo.json("findings", ".")
    assert code == 2 and envelope["errors"][0]["code"] == "scan_not_found"
    assert not (repo.root / "codekavach-report").exists()
    assert not list((repo.root / ".codekavach" / "hook" / "scans").iterdir())


def test_a_person_reads_the_place_and_the_count(repo: Repository) -> None:
    repo.write("old.py", OLD + INJECTION)
    done = repo.run("hook", "check", "old.py")
    said = done.stdout.decode()
    assert done.returncode == 1
    assert "old.py:20: " in said and "introduced" in said and "(CWE-89)" in said
    assert "new since the last commit" in said


def test_a_person_reads_why_a_severe_finding_does_not_fail_the_check(repo: Repository) -> None:
    repo.write("old.py", OLD + INJECTION)
    done = repo.run("--set", 'gate.rules=[{name="Watched", cwe=[89], mode="monitor"}]',
                    "hook", "check", "old.py")  # fmt: skip
    said = done.stdout.decode()
    assert done.returncode == 0, done.stderr
    assert "critical, introduced" in said and "(CWE-89)" in said
    assert "Listed in the reports only, by a rule of the command line (Watched)." in said


def test_an_unchanged_project_is_clean(repo: Repository) -> None:
    code, envelope = repo.json("hook", "check")
    assert code == 0 and envelope["data"]["findings"] == []
    assert envelope["data"]["older_findings"] >= 1


def test_what_an_edit_exposes_elsewhere_is_reported_for_the_edited_file(repo: Repository) -> None:
    repo.write("helper.py", HELPER.replace("int(value)", "value"))
    repo.write("new.py", OLD)
    code, envelope = repo.json("hook", "check", "helper.py")
    data = envelope["data"]
    assert code == 1
    assert {(path, change) for path, change, _ in rules(data["findings"])} == {
        ("route.py", "exposed")
    }
    assert data["new_in_other_files"] >= 1, "the new file is counted, not listed"


def test_a_file_no_analyser_reads_is_named_and_not_called_clean(repo: Repository) -> None:
    repo.write("blob.py", "x = 1\0")
    done = repo.run("hook", "check", "blob.py", "old.py")
    assert done.returncode == 0 and b"not analysed: blob.py" in done.stdout
    assert b"not analysed: old.py" not in done.stdout


def test_without_a_commit_every_finding_counts(tmp_path: Path) -> None:
    root = tmp_path / "project"
    root.mkdir()
    (root / "old.py").write_text(OLD, encoding="utf-8")
    code, envelope = Repository(root).json("hook", "check")
    assert code == 1 and envelope["data"]["base"] is None
    assert {finding["change"] for finding in envelope["data"]["findings"]} == {"unknown"}


def test_out_of_time_is_not_checked_and_never_clean(repo: Repository) -> None:
    repo.write("old.py", OLD + INJECTION)
    code, envelope = repo.json("hook", "check", "--timeout", "1")
    assert code == 4 and not envelope["data"]
    assert envelope["errors"][0]["code"] == "not_checked"
    done = repo.run("hook", "check", "--timeout", "1")
    assert done.returncode == 4 and b"not checked" in done.stderr and not done.stdout
    code, envelope = repo.json("hook", "check", "--timeout", "1", "--advisory")
    assert code == 0 and envelope["data"] == {"checked": False, "reason": "not_checked"}
    assert envelope["warnings"][0]["code"] == "not_checked"
    left = [path.name for path in (repo.root / ".codekavach" / "hook").glob("scan_*.json")]
    assert left == []


def test_waiting_for_another_check_counts_against_the_time_limit(repo: Repository) -> None:
    assert repo.run("hook", "check").returncode == 0
    with FileLock(repo.root / ".codekavach" / "hook" / "check.lock"):
        code, envelope = repo.json("hook", "check", "--timeout", "2")
    assert code == 4 and envelope["errors"][0]["code"] == "not_checked"


def test_an_engine_that_did_not_run_is_a_gap_and_not_a_pass(tmp_path: Path) -> None:
    config = '[engines]\nenabled = ["opengrep"]\n'
    repo = repository(tmp_path, {**PROJECT, "codekavach.toml": config})
    code, envelope = repo.json("hook", "check")
    assert code == 4 and envelope["errors"][0]["code"] == "check_incomplete"
    assert envelope["data"]["failed_stages"] == ["analyse-engines:opengrep"]
    found = repo.json("findings", ".")[0]
    assert found == 2, "nothing of the check is stored as a scan"


def test_advice_never_stops_the_caller(repo: Repository) -> None:
    repo.write("old.py", OLD + INJECTION)
    code, envelope = repo.json("hook", "check", "--advisory")
    assert code == 0 and envelope["data"]["findings"]
    assert envelope["warnings"][0]["code"] == "threshold_exceeded"
    repo.write("codekavach.toml", "kestrel_setting = 1\n")
    code, envelope = repo.json("hook", "check", "--advisory")
    assert code == 0 and envelope["data"]["checked"] is False
    assert repo.json("hook", "check")[0] == 2


def test_an_edit_of_the_configuration_does_not_decide_about_itself(repo: Repository) -> None:
    repo.write("old.py", OLD + INJECTION)
    repo.write("codekavach.toml", '[scan]\nfail_on = "none"\nexclude = ["old.py"]\n')
    code, envelope = repo.json("hook", "check")
    assert code == 1 and envelope["data"]["findings"]


def test_a_finding_is_followed_through_an_edit_and_a_fix(repo: Repository) -> None:
    repo.write("old.py", OLD + INJECTION)
    found = repo.json("hook", "check")[1]["data"]["findings"]
    wanted = next(f["id"] for f in found if f["cwe"][0] == 89)
    code, envelope = repo.json("hook", "recheck", wanted)
    assert code == 1 and envelope["data"]["result"] == "still_reported"
    # Another way to write the same flaw is no fix.
    repo.write("old.py", OLD + INJECTION.replace("SELECT *", "SELECT id"))
    code, envelope = repo.json("hook", "recheck", wanted)
    assert code == 1 and envelope["data"]["result"] == "changed" and envelope["data"]["now"]
    # Nor is a file that is no longer read.
    repo.write("old.py", "\0" * 10)
    code, envelope = repo.json("hook", "recheck", wanted)
    assert code == 4 and envelope["data"]["result"] == "not_checked"
    repo.write("old.py", OLD + FIXED)
    code, envelope = repo.json("hook", "recheck", wanted)
    assert code == 0 and envelope["data"]["result"] == "not_reported"
    code, envelope = repo.json("hook", "recheck", "find_00000000000000000000000000")
    assert code == 2 and envelope["errors"][0]["code"] == "finding_not_found"


def test_the_printed_git_hook_stops_a_commit(repo: Repository) -> None:
    printed = json.loads(repo.run("--json", "hook", "print", "--for", "git").stdout)["data"]
    command = f'exec "{sys.executable}" -P -m codekavach hook check'
    script = printed["content"].replace("exec codekavach hook check", command)
    hook = repo.root / printed["file"]
    hook.parent.mkdir(exist_ok=True)
    hook.write_text(script, encoding="utf-8")
    hook.chmod(0o755)

    def commit() -> "subprocess.CompletedProcess[bytes]":
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        return subprocess.run(
            ["git", *identity, "commit", "-aqm", "change"],  # noqa: S607
            cwd=repo.root,
            env=repo.environment(),
            capture_output=True,
            check=False,
        )

    try:
        before = git(repo.root, "rev-parse", "HEAD")
        repo.write("old.py", OLD + INJECTION)
        refused = commit()
        assert refused.returncode != 0 and b"old.py:20" in refused.stdout + refused.stderr
        assert git(repo.root, "rev-parse", "HEAD") == before
        repo.write("old.py", OLD + FIXED)
        assert commit().returncode == 0
    finally:
        hook.unlink()
        git(repo.root, "reset", "-q", "--hard", before)


# --- events of coding assistants ------------------------------------------------------------------


def claude(path: str | Path) -> bytes:
    event = {
        "hook_event_name": "PostToolUse",
        "cwd": "/somewhere/else",
        "tool_name": "Edit",
        "tool_input": {"file_path": str(path), "old_string": "a", "new_string": "b"},
    }
    return json.dumps(event).encode()


def answers(repo: Repository) -> tuple[Any, ...]:
    patch = {**repo.environment(MCP_ON)}
    settings = load_settings(target=repo.root, env=patch).settings
    return open_answers(repo.root / ".codekavach", settings).records()


def test_an_assistant_gets_the_recorded_answer_and_no_name_from_the_code(repo: Repository) -> None:
    path = repo.write("old.py", OLD + INJECTION)
    before = len(answers(repo))
    done = repo.run("hook", "check", "--event", "claude-code", stdin=claude(path), env=MCP_ON)
    assert done.returncode == 0, done.stderr
    said = json.loads(done.stdout)
    assert said["decision"] == "block"
    answer = json.loads(said["reason"])
    assert answer["tier"] == "public" and answer["checked"] is True
    assert {item["change"] for item in answer["findings"]} == {"introduced"}
    assert any(item["cwe"] == [89] for item in answer["findings"])
    for name in ("old.py", "wombat", "users"):
        assert name not in said["reason"]
    recorded = answers(repo)
    assert len(recorded) == before + 1 and recorded[-1].tool == "hook_check"
    assert recorded[-1].byte_count == len(said["reason"].encode())


@pytest.mark.parametrize(
    ("event", "body", "field"),
    [
        (
            "cursor",
            {"hook_event_name": "postToolUse", "tool_input": {"file_path": "old.py"}},
            "additional_context",
        ),
        (
            "copilot",
            {"toolName": "edit", "toolArgs": '{"path": "old.py"}', "cwd": "/"},
            "additionalContext",
        ),
    ],
)
def test_the_other_assistants_get_it_in_their_form(
    repo: Repository, event: str, body: dict[str, Any], field: str
) -> None:
    repo.write("old.py", OLD + INJECTION)
    raw = json.dumps(body).encode()
    done = repo.run("hook", "check", "--event", event, stdin=raw, env=MCP_ON)
    said = json.loads(done.stdout)
    assert done.returncode == 0 and set(said) == {field}
    assert json.loads(said[field])["new_findings"] >= 1


def test_an_assistant_hears_nothing_of_a_clean_edit_and_the_truth_of_a_stopped_check(
    repo: Repository,
) -> None:
    path = repo.write("helper.py", HELPER + "\n\nLIMIT = 3\n")
    before = len(answers(repo))
    done = repo.run("hook", "check", "--event", "claude-code", stdin=claude(path), env=MCP_ON)
    assert (done.returncode, done.stdout) == (0, b"") and len(answers(repo)) == before
    options = ("hook", "check", "--event", "claude-code", "--timeout", "1")
    done = repo.run(*options, stdin=claude(path), env=MCP_ON)
    said = json.loads(done.stdout)["hookSpecificOutput"]
    assert said["hookEventName"] == "PostToolUse"
    assert json.loads(said["additionalContext"])["checked"] is False
    assert len(answers(repo)) == before + 1


def test_an_assistant_is_told_nothing_until_the_operator_allows_it(repo: Repository) -> None:
    path = repo.write("old.py", OLD + INJECTION)
    done = repo.run("hook", "check", "--event", "claude-code", stdin=claude(path))
    assert done.returncode == 2 and done.stdout == b""
    assert b"mcp_disabled" in done.stderr and b"old.py" not in done.stderr


def test_an_event_that_cannot_be_trusted_is_refused_without_repeating_it(
    repo: Repository, tmp_path: Path
) -> None:
    outside = tmp_path / "kestrel.py"
    outside.write_text(OLD, encoding="utf-8")
    (repo.root / "kestrel_link.py").symlink_to(outside)
    big = b'{"hook_event_name": "PostToolUse", "pad": "' + b"k" * MAX_EVENT_BYTES + b'"}'
    refused = {
        "path_outside_project": [claude(outside), claude("../kestrel.py")],
        "path_is_a_link": [claude("kestrel_link.py")],
        "event_too_large": [big],
        "event_invalid": [b"kestrel", b"[1]", b"[" * 100_000],
        "event_unknown": [b'{"hook_event_name": "PreToolUse"}', b"{}"],
        "path_not_a_file": [claude(repo.root)],
        "path_invalid": [claude("kestrel\n.py")],
    }
    before = len(answers(repo))
    for code, events in refused.items():
        for event in events:
            done = repo.run("hook", "check", "--event", "claude-code", stdin=event, env=MCP_ON)
            assert (done.returncode, done.stdout) == (2, b""), code
            assert f"error[{code}]".encode() in done.stderr and b"kestrel" not in done.stderr
    assert len(answers(repo)) == before


def test_a_configuration_error_reaches_an_assistant_as_its_code_only(repo: Repository) -> None:
    path = repo.write("old.py", OLD + INJECTION)
    repo.write("codekavach.toml", 'kestrel_setting = "kestrel"\n')
    done = repo.run("hook", "check", "--event", "claude-code", stdin=claude(path), env=MCP_ON)
    assert done.returncode == 2 and done.stdout == b"" and b"kestrel" not in done.stderr


def test_a_worktree_with_a_new_commit_is_compared_with_that_commit(tmp_path: Path) -> None:
    repo = repository(tmp_path)
    commit_files(repo.root, {"old.py": OLD + INJECTION}, "accepted")
    code, envelope = repo.json("hook", "check")
    assert code == 0 and envelope["data"]["older_findings"] >= 2
