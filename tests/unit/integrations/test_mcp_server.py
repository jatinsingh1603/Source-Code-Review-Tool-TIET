"""The MCP stdio server: protocol, tool list and what it refuses to expose."""

import io
import json
import time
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
    assert {tool["name"] for tool in tools} == set(server.HANDLERS)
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


def modern(version: str = "2026-07-28") -> dict[str, Any]:
    return {"_meta": {server.META_VERSION: version, server.META_CAPABILITIES: {}}}


@pytest.mark.parametrize("version", server.LEGACY_VERSIONS)
def test_a_client_with_a_handshake_gets_the_version_it_asks_for(version: str) -> None:
    message = {"id": 1, "method": "initialize", "params": {"protocolVersion": version}}
    assert call(message)["result"]["protocolVersion"] == version
    listed = call({"id": 2, "method": "tools/list"})["result"]
    assert set(listed) == {"tools"}, "fields of the later version are not sent to it"


@pytest.mark.parametrize("version", ["1999-01-01", "2026-07-28", None, 7])
def test_a_handshake_for_another_version_gets_the_newest_that_has_one(version: Any) -> None:
    message = {"id": 1, "method": "initialize", "params": {"protocolVersion": version}}
    assert call(message)["result"]["protocolVersion"] == "2025-11-25"


def test_a_client_that_names_the_version_per_request_needs_no_handshake() -> None:
    found = call({"id": 1, "method": "server/discover", "params": modern()})["result"]
    assert (
        found["supportedVersions"][0] == "2026-07-28" and "2024-11-05" in found["supportedVersions"]
    )
    assert found["resultType"] == "complete" and found["capabilities"] == {"tools": {}}
    assert found["_meta"][server.META_SERVER]["name"] == "codekavach"
    listed = call({"id": 2, "method": "tools/list", "params": modern()})["result"]
    assert listed["resultType"] == "complete" and listed["tools"] == server.TOOLS
    assert listed["ttlMs"] > 0 and listed["cacheScope"] == "public"
    # Neither the handshake nor ping exists in that version.
    for method in ("initialize", "ping"):
        assert call({"id": 3, "method": method, "params": modern()})["error"]["code"] == -32601


def test_a_tool_result_of_the_later_version_says_that_it_is_complete(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    answer = {"ok": True, "data": {"answer": "text", "entry": 1}}
    monkeypatch.setattr(server, "_cli", lambda args, cwd: answer)
    params = {"name": "list_findings", "arguments": {"path": str(tmp_path)}, **modern()}
    result = call({"id": 1, "method": "tools/call", "params": params})["result"]
    assert result["resultType"] == "complete" and result["isError"] is False
    assert "ttlMs" not in result


def test_a_request_for_an_unknown_version_names_those_that_are_served() -> None:
    message = {"id": 1, "method": "tools/list", "params": modern("2031-01-01")}
    error = call(message)["error"]
    assert error["code"] == -32022 and error["data"]["requested"] == "2031-01-01"
    assert error["data"]["supported"] == list(server.SUPPORTED_VERSIONS)


def test_a_request_that_leaves_out_what_the_version_needs_is_refused() -> None:
    without = {"_meta": {server.META_VERSION: "2026-07-28"}}
    for message in (
        {"id": 1, "method": "tools/list", "params": without},
        {"id": 1, "method": "server/discover", "params": {}},
        {"id": 1, "method": "tools/list", "params": [1]},
        {"id": 1, "method": "tools/call", "params": {"name": "nothing"}},
        {"id": 1, "method": "tools/call", "params": {"name": "scan", "arguments": [1]}},
    ):
        assert call(message)["error"]["code"] == -32602, message


def test_every_tool_says_what_it_does_to_the_project() -> None:
    hints = {tool["name"]: tool["annotations"] for tool in server.TOOLS}
    assert all(hint["title"] and hint["destructiveHint"] is False for hint in hints.values())
    # Only a full scan can be asked to send something.
    assert {name for name, hint in hints.items() if hint["openWorldHint"]} == {"scan"}
    assert {name for name, hint in hints.items() if not hint["readOnlyHint"]} == {
        *("scan", "scan_changes", "recheck_finding")
    }


def replies(*messages: Any) -> list[Any]:
    out = io.StringIO()
    server.serve(io.StringIO("".join(json.dumps(item) + "\n" for item in messages)), out)
    return [json.loads(line) for line in out.getvalue().splitlines()]


def test_messages_that_are_no_request_do_not_stop_the_server(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(arguments: dict[str, Any]) -> str:
        raise RuntimeError("kestrel")

    monkeypatch.setitem(server.HANDLERS, "scan", broken)
    ping = {"jsonrpc": "2.0", "id": 5, "method": "ping"}
    failing = {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "scan"}}
    said = replies(3, "x", [ping, {"jsonrpc": "2.0", "method": "note"}], failing, ping)
    assert [item["error"]["code"] for item in said[:2]] == [-32600, -32600]
    assert said[2] == [{"jsonrpc": "2.0", "id": 5, "result": {}}], "a batch, as 2025-03-26 has it"
    by_id = {item["id"]: item for item in said[3:]}
    assert by_id[5]["result"] == {} and by_id[4]["error"] == {
        "code": -32603,
        "message": "internal error",
    }


def test_a_call_that_is_cancelled_while_it_waits_is_never_started(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    started: list[str] = []

    def child(command: list[str], cwd: str, timeout: float) -> str:
        started.append(command[-1])
        time.sleep(0.5)
        return json.dumps({"data": {"answer": "text", "entry": 1}})

    monkeypatch.setattr(server, "run_child", child)
    params = {"name": "recheck_finding", "arguments": {"path": str(tmp_path)}}

    def ask(ident: Any, wanted: str) -> dict[str, Any]:
        given = {**params, "arguments": {**params["arguments"], "id": wanted}}  # type: ignore[dict-item]
        return {"jsonrpc": "2.0", "id": ident, "method": "tools/call", "params": given}

    cancel = {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 2}}
    said = replies(ask(1, "first"), ask(2, "second"), ask("2", "third"), cancel)
    assert [item["id"] for item in said] == [1, "2"], "1 and '1' are two requests"
    assert started == ["first", "third"]


def test_a_call_that_takes_too_long_is_stopped_and_says_so(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(server, "CHILD_TIMEOUT_SECONDS", 0.05)
    params = {"name": "list_findings", "arguments": {"path": str(tmp_path)}}
    result = call({"id": 1, "method": "tools/call", "params": params})["result"]
    assert result["isError"] is True and "nothing is known" in result["content"][0]["text"]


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
