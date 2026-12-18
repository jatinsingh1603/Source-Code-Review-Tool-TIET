"""``codekavach privacy explain`` (E25-03): the level of one path, axis by axis, with no scan."""

import json
from pathlib import Path

import pytest

from tests.support.cli import CliResult, run_cli

CONFIG = '[privacy]\nnever_send = ["src/vault.py"]\n'


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    (root / ".git").mkdir(parents=True)
    (root / "src").mkdir()
    (root / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    (root / "src" / "vault.py").write_text("key = 1\n", encoding="utf-8")
    (root / "codekavach.toml").write_text(CONFIG, encoding="utf-8")
    return root


def explain(project: Path, *args: str) -> CliResult:
    return run_cli(["privacy", "explain", *args], cwd=project)


def test_explain_works_with_no_scan_and_creates_no_state(project: Path) -> None:
    before = sorted(p.name for p in project.iterdir())
    result = explain(project, "src/app.py")
    assert result.exit_code == 0, result.stderr
    assert "src/app.py: effective level L3" in result.stdout
    assert "decided by base" in result.stdout
    assert "provider_tier" in result.stdout  # every contribution is listed with its source
    assert sorted(p.name for p in project.iterdir()) == before  # no state directory


def test_a_never_send_path_says_so_and_exits_0(project: Path) -> None:
    result = explain(project, "src/vault.py")
    assert result.exit_code == 0, result.stderr
    assert "effective level NEVER SENT" in result.stdout
    assert "decided by never_send" in result.stdout


def test_json_returns_the_same_decision_in_the_envelope(project: Path) -> None:
    result = run_cli(["--json", "privacy", "explain", "src/vault.py"], cwd=project)
    assert result.exit_code == 0, result.stderr
    envelope = json.loads(result.stdout)
    assert envelope["ok"] is True and envelope["command"] == "privacy explain"
    data = envelope["data"]
    assert data["never_send"] is True and data["rule_key"] == "never_send:settings"
    winners = [c for c in data["contributions"] if c["winner"]]
    assert [c["axis"] for c in winners] == ["never_send"]
    assert len(data["policy_hash"]) == 64


POLICY = (
    "policy_version = 1\n"
    '[[rule]]\nmatch = "CWE-89"\nlevel = "L4"\n'
    '[[language]]\nlanguage = "java"\nlevel = "L4"\n'
)


def test_rule_adds_the_rule_axis_for_a_path(project: Path) -> None:
    (project / "codekavach.policy.toml").write_text(POLICY, encoding="utf-8")
    plain = explain(project, "src/app.py")
    assert "effective level L3" in plain.stdout
    result = explain(project, "src/app.py", "--rule", "CWE-89")
    assert result.exit_code == 0, result.stderr
    assert "src/app.py: effective level L4" in result.stdout
    assert "rule key rule:" in result.stdout


def test_language_replaces_the_detected_language(project: Path) -> None:
    (project / "codekavach.policy.toml").write_text(POLICY, encoding="utf-8")
    result = explain(project, "src/app.py", "--language", "java")
    assert result.exit_code == 0, result.stderr
    assert "src/app.py: effective level L4" in result.stdout
    assert "decided by language" in result.stdout


def test_rule_is_refused_for_a_candidate_id(project: Path) -> None:
    result = explain(project, "cand_0123456789abcdef", "--rule", "CWE-89")
    assert result.exit_code != 0
    assert "--rule and --language apply to a path" in result.stderr
