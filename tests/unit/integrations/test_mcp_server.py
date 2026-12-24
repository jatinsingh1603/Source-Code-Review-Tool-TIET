"""The MCP stdio server: protocol, tool list and what it refuses to expose."""

import io
import json
from pathlib import Path
from typing import Any

import pytest

from codekavach import __version__
from codekavach.integrations.mcp import server


@pytest.fixture(autouse=True)
def switched_on(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The operator's decision to let the server answer; the user configuration is empty."""
    monkeypatch.setenv("CODEKAVACH_HOME", str(tmp_path / "home"))
    monkeypatch.setenv(server.ENABLED_ENV, "true")


@pytest.mark.parametrize("tool", sorted(server.HANDLERS))
def test_no_tool_answers_unless_the_server_is_switched_on(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, tool: str
) -> None:
    monkeypatch.delenv(server.ENABLED_ENV)
    monkeypatch.setattr(server, "_cli", lambda args, cwd: pytest.fail("the CLI was called"))
    # A project may not switch it on for itself.
    (tmp_path / "codekavach.toml").write_text(
        "[integrations.mcp]\nenabled = true\n", encoding="utf-8"
    )
    arguments = {"id": "find_1", "path": str(tmp_path)}
    message = {"id": 1, "method": "tools/call", "params": {"name": tool, "arguments": arguments}}
    result = call(message)["result"]
    assert result["isError"] is True
    text = result["content"][0]["text"]
    assert "integrations.mcp" in text
    (tmp_path / "codekavach.toml").unlink()
    result = call(message)["result"]
    assert result["isError"] is True and "switched off" in result["content"][0]["text"]


def call(message: dict[str, Any]) -> dict[str, Any]:
    reply = server.handle({"jsonrpc": "2.0", **message})
    assert reply is not None
    return reply


def test_initialize_and_list() -> None:
    init = call({"id": 1, "method": "initialize", "params": {}})
    assert init["result"]["serverInfo"] == {"name": "codekavach", "version": __version__}
    tools = call({"id": 2, "method": "tools/list"})["result"]["tools"]
    assert {t["name"] for t in tools} == {"scan", "list_findings", "get_finding", "privacy_summary"}
    assert server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert call({"id": 3, "method": "nope"})["error"]["code"] == -32601


def test_serve_handles_bad_json() -> None:
    out = io.StringIO()
    server.serve(io.StringIO('not json\n{"jsonrpc":"2.0","id":5,"method":"ping"}\n'), out)
    lines = [json.loads(x) for x in out.getvalue().splitlines()]
    assert lines[0]["error"]["code"] == -32700 and lines[1]["result"] == {}


FINDING = {
    "id": "find_1",
    "fingerprint": "ckfp1:" + "a" * 32,
    "title": "SQL injection",
    "severity": "high",
    "status": "open",
    "cwe": [89],
    "description": "token = 'abcdefgh12345678'",
    "locations": [{"path": "a.py", "start_line": 3}],
    "evidence": [{"lines": [{"number": 3, "text": "password = 'hunter2hunter2'"}]}],
    "provenance": {"engines": [{"rule_id": "py.sqli"}]},
}


def test_get_finding_withholds_code_by_default(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    monkeypatch.setattr(
        server, "_cli", lambda args, cwd: {"ok": True, "data": {"findings": [FINDING]}}
    )
    monkeypatch.delenv(server.INCLUDE_CODE_ENV, raising=False)
    result = call(
        {
            "id": 1,
            "method": "tools/call",
            "params": {"name": "get_finding", "arguments": {"id": "find_1", "path": str(tmp_path)}},
        }
    )["result"]
    text = result["content"][0]["text"]
    assert "withheld" in text and "hunter2" not in text and "abcdefgh12345678" not in text


def test_get_finding_masks_code_when_allowed(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    monkeypatch.setattr(
        server, "_cli", lambda args, cwd: {"ok": True, "data": {"findings": [FINDING]}}
    )
    monkeypatch.setenv(server.INCLUDE_CODE_ENV, "1")
    result = call(
        {
            "id": 1,
            "method": "tools/call",
            "params": {"name": "get_finding", "arguments": {"id": "find_1", "path": str(tmp_path)}},
        }
    )["result"]
    text = result["content"][0]["text"]
    assert "password" in text and "hunter2hunter2" not in text


def test_list_filters_and_unknown_finding(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    low = {**FINDING, "id": "find_2", "severity": "low"}
    monkeypatch.setattr(
        server,
        "_cli",
        lambda args, cwd: {
            "ok": True,
            "data": {"findings": [FINDING, low], "failed_stages": ["analyse-taint"]},
        },
    )
    args = {"path": str(tmp_path), "min_severity": "high"}
    out = call(
        {"id": 1, "method": "tools/call", "params": {"name": "list_findings", "arguments": args}}
    )
    listed = json.loads(out["result"]["content"][0]["text"])
    assert (listed["total"], listed["failed_stages"]) == (1, ["analyse-taint"])
    miss = call(
        {
            "id": 2,
            "method": "tools/call",
            "params": {"name": "get_finding", "arguments": {"id": "zzz", "path": str(tmp_path)}},
        }
    )
    assert miss["result"]["isError"] is True


def test_an_assistant_sees_the_decision_but_not_its_words(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    decision = {"state": "suppressed", "justification": "Accepted in ticket 41"}
    settled = {**FINDING, "status": "suppressed", "change": "existing", "decision": decision}
    monkeypatch.setattr(
        server, "_cli", lambda args, cwd: {"ok": True, "data": {"findings": [settled]}}
    )
    for name, more in (("list_findings", {}), ("get_finding", {"id": "find_1"})):
        params = {"name": name, "arguments": {"path": str(tmp_path), **more}}
        out = call({"id": 1, "method": "tools/call", "params": params})
        text = out["result"]["content"][0]["text"]
        assert '"decision": "suppressed"' in text and '"change": "existing"' in text
        assert "ticket 41" not in text


def test_help_and_version_answer_without_serving(capsys: pytest.CaptureFixture[str]) -> None:
    server.main(["--help"])
    assert "codekavach-mcp" in capsys.readouterr().out
    server.main(["--version"])
    assert capsys.readouterr().out.startswith("codekavach-mcp ")
    with pytest.raises(SystemExit) as info:
        server.main(["--port", "8080"])
    assert info.value.code == 2
    assert "takes no arguments" in capsys.readouterr().err


def test_a_scan_runs_no_code_of_the_project(tmp_path: Path) -> None:
    # "python -m" imports from the working directory first, and the child works in the project.
    project = tmp_path / "project"
    project.mkdir()
    for name in ("json", "typer", "codekavach"):
        (project / f"{name}.py").write_text(
            f"open({str(tmp_path / 'ran')!r}, 'a').write({name!r})\n", encoding="utf-8"
        )
    message = {"name": "list_findings", "arguments": {"path": str(project)}}
    result = call({"id": 1, "method": "tools/call", "params": message})["result"]
    assert "no stored scan" in result["content"][0]["text"]
    assert not (tmp_path / "ran").exists()
