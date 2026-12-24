"""What ``codekavach hook`` takes from other programs and prints for them (E35)."""

import io
import json
from pathlib import Path
from typing import Any

import pytest

from codekavach.cli import hook_check
from codekavach.cli.errors import UsageError
from codekavach.cli.hook import _exceeds
from codekavach.cli.hook_check import Check, compare, files_of, inside
from codekavach.cli.hook_events import (
    FORMATS,
    HOOK_TIMEOUT,
    Assistant,
    Target,
    configuration,
    read_event,
    reply,
)
from codekavach.integrations.store import StoredScan
from tests.support.cli_fixtures import Cli

GOLDEN = Path(__file__).parent / "golden" / "hook"


@pytest.mark.parametrize("target", list(Target))
def test_the_printed_configuration_is_the_reviewed_one(cli: Cli, target: Target) -> None:
    printed = cli(["hook", "print", "--for", target.value]).stdout
    assert printed == (GOLDEN / f"{target.value}.txt").read_text(encoding="utf-8")


def test_printing_writes_no_file(cli: Cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    for target in Target:
        assert cli(["--json", "hook", "print", "--for", target.value]).json["data"]["content"]
    assert list(project.iterdir()) == []


def test_an_assistant_waits_longer_than_a_check_allows_itself() -> None:
    grace = hook_check.DEFAULT_TIMEOUT + hook_check.STOP_GRACE_SECONDS
    assert grace < HOOK_TIMEOUT
    for target in (Target.claude_code, Target.cursor, Target.copilot):
        content = json.loads(configuration(target).content)
        assert str(HOOK_TIMEOUT) in json.dumps(content)
        assert f"--event {target.value}" in json.dumps(content)
        assert FORMATS[Assistant(target.value)].event in content["hooks"]


def test_a_gate_rule_decides_in_the_check_too() -> None:
    def found(severity: str, mode: str | None) -> dict[str, Any]:
        return {"severity": severity, "gate": {"mode": mode} if mode else None}

    mixed = (found("critical", "monitor"), found("low", "block"), found("high", None))
    assert _exceeds(mixed, "high") == 2  # the rule on the low one, the severity of the last
    assert _exceeds(mixed, "none") == 1
    assert _exceeds((found("critical", "comment"),), "info") == 0


def event(assistant: Assistant, value: Any) -> tuple[str, ...]:
    return read_event(io.BytesIO(json.dumps(value).encode()), assistant)


def test_only_the_edited_files_are_read_from_an_event() -> None:
    claude = {"hook_event_name": "PostToolUse", "cwd": "/x", "tool_input": {"notebook_path": "a"}}
    assert event(Assistant.claude_code, claude) == ("a",)
    assert event(Assistant.claude_code, {"hook_event_name": "PostToolUse"}) == ()
    assert event(Assistant.copilot, {"toolArgs": {"path": "b.py"}}) == ("b.py",)
    named = {"hook_event_name": "PostToolUse", "tool_input": {"file_path": "c.py"}}
    assert event(Assistant.copilot, named) == ("c.py",)


@pytest.mark.parametrize(
    "value",
    [
        {"hook_event_name": "PostToolUse", "tool_input": {"file_path": 7}},
        {"hook_event_name": "PostToolUse", "tool_input": ["a.py"]},
        {"hook_event_name": "PostToolUse", "tool_input": "not json"},
        {"hook_event_name": 3},
    ],
)
def test_an_event_of_another_shape_is_refused(value: Any) -> None:
    with pytest.raises(UsageError):
        event(Assistant.claude_code, value)


def test_only_claude_code_is_asked_to_stop() -> None:
    assert json.loads(reply(Assistant.claude_code, "x", block=True)) == {
        "decision": "block",
        "reason": "x",
    }
    for assistant in (Assistant.cursor, Assistant.copilot):
        assert "decision" not in reply(assistant, "x", block=True)


def test_a_name_is_taken_only_for_a_place_in_the_project(tmp_path: Path) -> None:
    root = tmp_path / "project"
    (root / "app").mkdir(parents=True)
    (root / "app" / "a.py").write_text("", encoding="utf-8")
    (root / "link").symlink_to(root / "app")
    (tmp_path / "alias").symlink_to(root)
    assert inside(root, "app/a.py", root) == "app/a.py"
    assert inside(root, "../project/app/a.py", root) == "app/a.py"
    assert inside(root, "a.py", root / "app") == "app/a.py"
    assert inside(root, str(root / "app" / "gone.py"), root) == "app/gone.py"
    # The project itself may be reached through a link, as /tmp is on macOS.
    assert inside(root, str(tmp_path / "alias" / "app" / "a.py"), root) == "app/a.py"
    assert files_of(root, ["app/a.py", "app/a.py"], root) == ("app/a.py",)
    for name, code in {
        "../other.py": "path_outside_project",
        "/etc/passwd": "path_outside_project",  # pragma: allowlist secret
        "link/a.py": "path_is_a_link",
        "app": "path_not_a_file",
        ".": "path_not_a_file",
        "": "path_invalid",
        "a\x00b": "path_invalid",
        "a" * 5000: "path_invalid",
    }.items():
        with pytest.raises(UsageError) as refused:
            inside(root, name, root)
        assert refused.value.code == code, name[:20]
    with pytest.raises(UsageError) as many:
        files_of(root, ["a.py"] * 1001, root)
    assert many.value.code == "too_many_files"


def finding(**changed: Any) -> dict[str, Any]:
    return {
        "id": "find_1",
        "severity": "high",
        "status": "open",
        "change": "introduced",
        "cwe": [89],
        "fingerprint": "ckfp1:1",
        "earlier_fingerprints": [],
        "locations": [{"path": "a.py", "start_line": 4, "symbol": "lookup"}],
        "origin": "deterministic",
        **changed,
    }


def check(*findings: dict[str, Any], failed: tuple[str, ...] = (), read: str = "a.py") -> Check:
    scan = StoredScan("scan_1", Path(), list(findings), {}, failed_stages=failed)
    return Check(scan=scan, read=frozenset({read}), files=(), seconds=1.0)


def test_gone_is_said_only_after_a_check_that_would_have_found_it(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("", encoding="utf-8")
    before = finding()

    def result(now: Check, wanted: dict[str, Any] = before) -> str:
        return compare(wanted, now, tmp_path).result

    assert result(check()) == "not_reported"
    assert result(check(finding(change="existing"))) == "still_reported"
    assert result(check(finding(fingerprint="ckfp1:2"))) == "changed"
    assert result(check(finding(fingerprint="ckfp1:2", cwe=[79]))) == "not_reported"
    elsewhere = [{"path": "a.py", "start_line": 40, "symbol": "other"}]
    assert result(check(finding(fingerprint="ckfp1:2", locations=elsewhere))) == "not_reported"
    assert result(check(failed=("analyse-taint",))) == "not_checked"
    assert result(check(read="b.py")) == "not_checked"
    assert result(check(), finding(origin="llm")) == "not_checked"
    (tmp_path / "a.py").unlink()
    assert result(check(read="b.py")) == "not_reported", "the file itself is gone"


def test_the_findings_earlier_checks_named_are_kept_and_bounded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hook_check, "MAX_KNOWN", 3)
    for number in range(5):
        hook_check.remember(tmp_path, [finding(id=f"find_{number}", title="kestrel")])
    kept = json.loads((tmp_path / hook_check.KNOWN_FILE).read_bytes())
    assert list(kept) == ["find_2", "find_3", "find_4"]
    assert "kestrel" not in json.dumps(kept), "no text of a finding is kept"
