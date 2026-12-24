"""A check of a change asks no model and opens no connection, whatever is configured (I1, E35).

The command runs as a real process with a hosted provider selected, its key set and consent given:
everything a scan needs to send. Every Python process of the check loads a guard that refuses and
records each use of the network.
"""

import json
from pathlib import Path

import pytest

from tests.support.hook_project import INJECTION, MCP_ON, OLD, PROJECT, Repository, repository
from tests.support.hostile import has_git

pytestmark = pytest.mark.skipif(not has_git(), reason="git is not installed")

GUARD = """\
import os, socket, sys

LOG = os.environ["HOOK_TEST_LOG"]


def note(text):
    with open(LOG, "a", encoding="utf-8") as log:
        log.write(text + "\\n")


def refuse(event, args):
    if event in {"socket.connect", "socket.getaddrinfo", "socket.gethostbyname", "socket.sendto"}:
        family = getattr(args[0], "family", None) if args else None
        if family == getattr(socket, "AF_UNIX", object()):
            return
        note("network " + event)
        raise OSError("the network is blocked")
    if event == "sqlite3.connect" and "vault" in str(args[0]):
        note("vault opened")


note("guarded " + str(os.getpid()))
sys.addaudithook(refuse)
"""
CONFIG = """\
[llm]
enabled = true
default_provider = "agentrouter"
allow_remote = true

[integrations.mcp]
enabled = true
"""


@pytest.fixture
def repo(tmp_path: Path) -> Repository:
    found = repository(tmp_path, PROJECT)
    guard = tmp_path / "guard"
    guard.mkdir()
    (guard / "sitecustomize.py").write_text(GUARD, encoding="utf-8")
    home = tmp_path / "home"
    home.mkdir()
    (home / "config.toml").write_text(CONFIG, encoding="utf-8")
    found.env = {
        "PYTHONPATH": str(guard),
        "HOOK_TEST_LOG": str(tmp_path / "log"),
        "CODEKAVACH_ACCEPT_EGRESS": "1",
        "AGENTROUTER_API_KEY": "synthetic-key-for-tests-only",  # pragma: allowlist secret
    }
    found.write("old.py", OLD + INJECTION)
    return found


def log_of(repo: Repository) -> list[str]:
    return (repo.root.parent / "log").read_text(encoding="utf-8").splitlines()


def test_a_check_with_a_hosted_provider_configured_opens_no_connection(repo: Repository) -> None:
    # The configuration is in effect: without the hook's own rule this provider would be asked.
    shown = repo.json("config", "show")[1]
    assert "agentrouter" in json.dumps(shown)
    (repo.root.parent / "log").unlink()
    code, envelope = repo.json("hook", "check")
    assert code == 1 and envelope["data"]["findings"]
    log = log_of(repo)
    assert len({line for line in log if line.startswith("guarded")}) >= 2, "the child is guarded"
    assert not [line for line in log if line.startswith("network")]
    assert not [line for line in log if line.startswith("vault")], "no vault is opened"
    state = repo.root / ".codekavach"
    for name in ("ledger", "vault"):
        assert not (state / name).exists() and not (state / "hook" / name).exists()


def test_an_option_that_turns_the_review_on_is_refused_and_nothing_is_sent(
    repo: Repository,
) -> None:
    code, envelope = repo.json("--set", "llm.enabled=true", "hook", "check")
    assert code == 4 and envelope["errors"][0]["code"] == "not_checked"
    assert not [line for line in log_of(repo) if line.startswith("network")]


def test_the_answer_of_a_hook_opens_no_connection_either(repo: Repository) -> None:
    event = {"hook_event_name": "PostToolUse", "tool_input": {"file_path": "old.py"}}
    raw = json.dumps(event).encode()
    done = repo.run("hook", "check", "--event", "claude-code", stdin=raw, env=MCP_ON)
    assert done.returncode == 0 and json.loads(done.stdout)["decision"] == "block"
    assert not [line for line in log_of(repo) if line.startswith("network")]
