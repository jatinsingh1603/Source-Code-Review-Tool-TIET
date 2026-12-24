"""The MCP server as a client meets it: a process, its protocol, a running call that is stopped."""

import json
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from tests.support.hook_project import FIXED, INJECTION, MCP_ON, OLD, Repository, repository
from tests.support.hostile import has_git

pytestmark = pytest.mark.skipif(not has_git(), reason="git is not installed")


class Client:
    """A client that writes messages and reads the answers line by line."""

    def __init__(self, repo: Repository) -> None:
        self.process = subprocess.Popen(
            [sys.executable, "-P", "-m", "codekavach.integrations.mcp.server"],
            cwd=repo.root,
            env=repo.environment(MCP_ON),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def send(self, **message: Any) -> None:
        assert self.process.stdin is not None
        self.process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
        self.process.stdin.flush()

    def read(self) -> dict[str, Any]:
        assert self.process.stdout is not None
        reply: dict[str, Any] = json.loads(self.process.stdout.readline())
        return reply

    def tool(self, ident: int, name: str, **arguments: Any) -> dict[str, Any]:
        self.send(id=ident, method="tools/call", params={"name": name, "arguments": arguments})
        reply = self.read()
        assert reply["id"] == ident and reply["result"]["isError"] is False, reply
        answer: dict[str, Any] = json.loads(reply["result"]["content"][0]["text"])
        return answer


@pytest.fixture(scope="module")
def repo(tmp_path_factory: pytest.TempPathFactory) -> Repository:
    return repository(tmp_path_factory.mktemp("mcp"))


@pytest.fixture
def client(repo: Repository) -> Iterator[Client]:
    started = Client(repo)
    yield started
    started.process.kill()
    started.process.communicate()


def test_an_assistant_checks_its_edit_and_then_its_fix(repo: Repository, client: Client) -> None:
    repo.write("old.py", OLD + INJECTION)
    said = client.tool(1, "scan_changes", path=str(repo.root), files=["old.py"])
    assert said["checked"] is True and said["tier"] == "public"
    (found,) = [item for item in said["findings"] if item["cwe"] == [89]]
    assert found["change"] == "introduced" and "old.py" not in json.dumps(said)
    again = client.tool(2, "recheck_finding", path=str(repo.root), id=found["id"])
    assert again["result"] == "still_reported" and again["now"][0]["cwe"] == [89]
    repo.write("old.py", OLD + FIXED)
    fixed = client.tool(3, "recheck_finding", path=str(repo.root), id=found["id"])
    assert fixed["result"] == "not_reported" and fixed["now"] == []


def test_a_name_outside_the_project_is_refused(repo: Repository, client: Client) -> None:
    arguments = {"path": str(repo.root), "files": ["../other.py"]}
    client.send(id=1, method="tools/call", params={"name": "scan_changes", "arguments": arguments})
    result = client.read()["result"]
    assert result["isError"] is True and "outside the project" in result["content"][0]["text"]


def workers(root: Path) -> list[str]:
    listed = subprocess.run(
        ["ps", "-eo", "pid,args"],  # noqa: S607
        capture_output=True,
        check=True,
        text=True,
    ).stdout
    return [line for line in listed.splitlines() if str(root) in line and "ps -eo" not in line]


@pytest.mark.skipif(sys.platform == "win32", reason="lists processes with ps")
def test_a_cancelled_call_stops_its_processes_and_is_not_answered(
    repo: Repository, client: Client
) -> None:
    arguments = {"path": str(repo.root)}
    for ident in (7, 8):
        client.send(
            id=ident, method="tools/call", params={"name": "scan_changes", "arguments": arguments}
        )
    deadline = time.monotonic() + 60
    while not any("hook worker" in line for line in workers(repo.root)):
        assert time.monotonic() < deadline
        time.sleep(0.05)
    client.send(method="notifications/cancelled", params={"requestId": 8})
    client.send(method="notifications/cancelled", params={"requestId": 7, "reason": "stop"})
    client.send(method="notifications/cancelled", params={"requestId": 99})
    client.send(id=9, method="ping")
    assert client.read() == {"jsonrpc": "2.0", "id": 9, "result": {}}, "answered while it runs"
    # The next call is the next answer: neither 7 nor 8 has one.
    client.send(id=10, method="tools/call", params={"name": "privacy_summary", "arguments": {}})
    assert client.read()["id"] == 10
    assert workers(repo.root) == []


@pytest.mark.skipif(sys.platform == "win32", reason="lists processes with ps")
def test_a_server_that_is_stopped_leaves_no_process(repo: Repository, client: Client) -> None:
    params = {"name": "scan_changes", "arguments": {"path": str(repo.root)}}
    client.send(id=1, method="tools/call", params=params)
    deadline = time.monotonic() + 60
    while not any("hook worker" in line for line in workers(repo.root)):
        assert time.monotonic() < deadline
        time.sleep(0.05)
    client.process.terminate()
    assert client.process.wait(timeout=30) == 0
    assert workers(repo.root) == []
