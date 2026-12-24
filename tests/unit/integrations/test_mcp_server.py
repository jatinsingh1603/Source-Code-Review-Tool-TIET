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
    # The assistant learns that it is refused, not what the project file says.
    assert "the configuration is invalid" in result["content"][0]["text"]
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


def test_the_server_relays_the_recorded_answer_byte_for_byte(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    text = '{\n "id": "find_1"\n}'
    calls: list[list[str]] = []

    def cli(args: list[str], cwd: str) -> dict[str, Any]:
        calls.append(args)
        return {"ok": True, "data": {"answer": text, "entry": 4}}

    monkeypatch.setattr(server, "_cli", cli)
    arguments = {"id": "find_1", "path": str(tmp_path)}
    params = {"name": "get_finding", "arguments": arguments}
    result = call({"id": 1, "method": "tools/call", "params": params})["result"]
    assert result == {"content": [{"type": "text", "text": text}], "isError": False}
    assert calls == [
        [
            *("findings", str(tmp_path), "--audience", "assistant"),
            *("--tool", "get_finding", "--id", "find_1"),
        ]
    ]


@pytest.mark.parametrize(
    "data", [None, {}, {"answer": "text"}, {"entry": 1}, {"findings": [{"title": "Kestrel"}]}]
)
def test_output_that_is_no_recorded_answer_is_not_passed_on(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, data: Any
) -> None:
    monkeypatch.setattr(server, "_cli", lambda args, cwd: {"ok": True, "data": data})
    params = {"name": "list_findings", "arguments": {"path": str(tmp_path)}}
    result = call({"id": 1, "method": "tools/call", "params": params})["result"]
    assert result["isError"] is True and "Kestrel" not in json.dumps(result)


def test_the_tools_say_that_details_are_withheld_and_why() -> None:
    told = {tool["name"]: tool["description"] for tool in server.TOOLS}
    for name in ("list_findings", "get_finding"):
        assert "may be sent to your model's provider" in told[name]
        assert "'open'" in told[name]


def test_the_old_switch_for_code_is_named_as_gone(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(server.OLD_CODE_ENV, "1")
    monkeypatch.setattr(server, "serve", lambda: None)
    server.main([])
    assert "integrations.mcp.share_code" in capsys.readouterr().err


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
