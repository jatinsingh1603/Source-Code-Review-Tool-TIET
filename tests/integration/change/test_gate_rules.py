"""``[gate]`` and the decisions of the team in the exit code of a scan (ADR-0047).

Every test runs the command as a pull-request job runs it.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from codekavach.core.models import Finding
from tests.integration.change.test_gate_integrity import data, findings, flaw, repo, scan
from tests.support.cli import run_cli
from tests.support.hostile import commit_files, git, has_git

__all__ = ["repo"]  # the fixture

pytestmark = pytest.mark.skipif(not has_git(), reason="git is not installed")

CONFIG = "codekavach.toml"
MONITOR = '[[gate.rules]]\nmode = "monitor"\ncwe = [78]\nname = "Shell rules on trial"\n'
SQL = """import sqlite3

from flask import Flask, request

app = Flask(__name__)


def clean(value):
    out = []
    for char in value:
        out.append(char)
    return "".join(out)


@app.route("/a")
def a():
    cur = sqlite3.connect("x").cursor()
    name = clean(request.args["name"])
    cur.execute("SELECT * FROM t WHERE n = '" + name + "'")
    return "ok"
"""
SHELL = """

import os


@app.route("/b")
def b():
    os.system("ls " + clean(request.args["name"]))
    return "ok"
"""


def decisions(path: Path, **changes: Any) -> Path:
    one = {
        "id": "dec_00000001",
        "kind": "sanitiser",
        "reason": "framework_protects",
        "cwe": 89,
        "function": "clean",
        "function_file": "db.py",
        "author": "asha",
        "approver": "ravi",
        "approved_at": "2026-12-01T10:00:00Z",
        "expires": "2027-05-01",
        **changes,
    }
    path.write_text(json.dumps({"decisions": [one]}), encoding="utf-8")
    return path


def gates(found: list[Finding]) -> set[tuple[int, str | None]]:
    return {(f.cwe[0], f.gate.mode.value if f.gate else None) for f in found}


def test_a_rule_the_change_adds_does_not_change_its_own_gate(repo: Path) -> None:
    commit_files(repo, {"new.py": flaw("ping"), CONFIG: MONITOR}, "change")
    for args in ((), ("--trust-project-config",)):
        result = scan(repo, "--diff-since", "base", *args)
        assert result.exit_code == 1, result.stdout
        assert data(result)["threshold"]["monitored"] == 0
    # The same rule on the base is a decision that was accepted with it.
    git(repo, "tag", "-f", "base")
    commit_files(repo, {"more.py": flaw("pong"), CONFIG: "# emptied\n"}, "next change")
    result = scan(repo, "--diff-since", "base")
    assert result.exit_code == 0, result.stdout
    assert data(result)["threshold"]["monitored"] == 1
    found = findings(repo, result)
    assert len(found) == 2  # both are in the results, the old one and the new one
    assert all("Shell rules on trial" in f.gate.sentence for f in found if f.gate)


def test_without_a_base_the_rules_of_the_project_only_tighten(repo: Path) -> None:
    commit_files(repo, {"new.py": flaw("ping"), CONFIG: MONITOR}, "change")
    gone = ("--diff-since", "no-such-ref", "--trust-project-config")
    assert scan(repo, *gone).exit_code == 1
    commit_files(repo, {CONFIG: MONITOR.replace("monitor", "block")}, "next")
    result = scan(repo, *gone, "--fail-on", "none")
    assert result.exit_code == 1
    said = json.loads(result.stdout)
    assert said["data"]["threshold"]["by_rule"] == 1
    assert "blocked by the gate" in said["errors"][0]["message"]


def test_a_project_loosens_its_gate_only_when_it_is_trusted(repo: Path) -> None:
    commit_files(repo, {"new.py": flaw("ping"), CONFIG: MONITOR}, "one")
    assert scan(repo).exit_code == 1
    trusted = scan(repo, "--trust-project-config")
    assert (trusted.exit_code, data(trusted)["threshold"]["monitored"]) == (0, 1)


def test_the_command_line_and_the_project_together_are_as_strict_as_the_stricter(
    repo: Path,
) -> None:
    commit_files(repo, {"new.py": flaw("ping"), CONFIG: MONITOR}, "one")
    trust = "--trust-project-config"
    assert scan(repo, trust, "--gate-rule", "block cwe=78").exit_code == 1
    commented = scan(repo, trust, "--gate-rule", "comment path=*.py severity=high,critical")
    assert commented.exit_code == 0
    assert data(commented)["threshold"]["commented"] == 1
    human = run_cli(
        ["scan", str(repo), "--no-llm", trust],
        cwd=repo, env={"CODEKAVACH_HOME": str(repo.parent / "home")},
    )  # fmt: skip
    assert "1 monitored, none of which fail the gate" in human.stdout


def test_a_sanitiser_for_one_flaw_type_says_nothing_about_another(repo: Path) -> None:
    commit_files(repo, {"db.py": SQL + SHELL}, "one")
    file = decisions(repo.parent / "decisions.json")
    result = scan(repo, "--decisions", str(file))
    assert result.exit_code == 1  # the command injection
    assert gates(findings(repo, result)) == {(89, "comment"), (78, None)}
    assert data(result)["threshold"]["lowered_by_decision"] == 1


def test_a_decision_holds_until_the_change_touches_its_function(repo: Path) -> None:
    commit_files(repo, {"db.py": SQL}, "one")
    git(repo, "tag", "-f", "base")
    file = str(decisions(repo.parent / "decisions.json"))
    commit_files(repo, {"other.py": "y = 2\n"}, "elsewhere")
    args = ("--diff-since", "base", "--gate", "all", "--decisions", file)
    assert scan(repo, *args).exit_code == 0
    commit_files(repo, {"db.py": SQL.replace("out.append(char)", "out += [char]")}, "change")
    result = scan(repo, *args)
    assert result.exit_code == 1
    (only,) = findings(repo, result)
    assert only.gate is not None and only.gate.decision is not None
    assert only.gate.decision.effect == "changed"


def test_an_expired_decision_has_no_effect_and_the_scan_says_so(repo: Path) -> None:
    commit_files(repo, {"db.py": SQL}, "one")
    old = {"approved_at": "2020-01-01T10:00:00Z", "expires": "2020-02-01"}
    file = decisions(repo.parent / "decisions.json", **old)
    result = scan(repo, "--decisions", str(file))
    assert result.exit_code == 1
    assert "team_decisions_expired" in {w["code"] for w in json.loads(result.stdout)["warnings"]}


def test_a_file_of_decisions_in_the_project_is_not_used_for_a_change(repo: Path) -> None:
    commit_files(repo, {"db.py": SQL}, "change")
    file = str(decisions(repo / "decisions.json"))
    assert scan(repo, "--decisions", file).exit_code == 0
    result = scan(repo, "--decisions", file, "--diff-since", "base")
    assert result.exit_code == 1
    assert "team_decisions_not_used" in {w["code"] for w in json.loads(result.stdout)["warnings"]}


@pytest.mark.parametrize("rule", ["", "monitor", "watch cwe=89", "block cwe", "block colour=red",
                                  "block cwe=89 cwe=78", "block cwe=abc"])  # fmt: skip
def test_a_gate_rule_that_says_nothing_clear_is_refused(repo: Path, rule: str) -> None:
    result = scan(repo, "--gate-rule", rule)
    assert result.exit_code == 2, result.stdout
