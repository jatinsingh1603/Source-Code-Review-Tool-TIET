"""``action/run.sh`` end to end: the gate of the GitHub Action never opens by accident.

The script ran on after a failed command and ended with 0, and the Gate step looked for the word
"failed", so a scan whose findings could not be read made the job pass.
"""

import os
import re
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import pytest
import yaml

ACTION = Path(__file__).resolve().parents[3] / "action"
INJECTION = 'import os\n\n\ndef run(name):\n    os.system("ls " + name)\n'
SECRET = "sk-synthetic-not-a-key"  # pragma: allowlist secret

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the action runs in bash")


@dataclass(frozen=True)
class Run:
    code: int
    log: str
    outputs: dict[str, str]
    summary: str


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    """A repository with one command injection, in ``services/pay``."""
    root = tmp_path / "checkout"
    (root / "services" / "pay").mkdir(parents=True)
    (root / "services" / "pay" / "app.py").write_text(INJECTION, encoding="utf-8")
    (root / "docs").mkdir()
    (root / "docs" / "index.md").write_text("# Docs\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q", str(root)], check=True)  # noqa: S607
    return root


@pytest.fixture
def action(tmp_path: Path, checkout: Path) -> Callable[..., Run]:
    """Runs the script the way the composite action does, with the real CLI."""
    # A wrapper stands in for the installed command, so that a test can make one command fail.
    tools = tmp_path / "bin"
    tools.mkdir()
    real = Path(sys.executable).parent
    wrapper = tools / "codekavach"
    wrapper.write_text(
        "#!/usr/bin/env bash\n"
        'case " $* " in *" sync "*) echo "$CODEKAVACH_INTEGRATIONS__GITHUB__ENABLED $*" '
        f'>> "{tmp_path}/sync"; [ "${{CK_TEST_BREAK:-}}" != sync ]; exit ;; esac\n'
        'case " $* " in *" ${CK_TEST_BREAK:-nothing} "*) echo broken >&2; exit 4 ;; esac\n'
        f'exec "{real}/codekavach" "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(0o755)

    def run(**inputs: str) -> Run:
        outputs, summary = tmp_path / "outputs", tmp_path / "summary.md"
        outputs.write_text("", encoding="utf-8")
        summary.write_text("", encoding="utf-8")
        environment = {
            "PATH": f"{tools}{os.pathsep}{real}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(tmp_path / "home"),
            "CODEKAVACH_HOME": str(tmp_path / "home"),
            "RUNNER_TEMP": str(tmp_path / "runner"),
            "GITHUB_OUTPUT": str(outputs),
            "GITHUB_STEP_SUMMARY": str(summary),
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_REPOSITORY": "o/r",
            **inputs,
        }
        done = subprocess.run(
            ["bash", str(ACTION / "run.sh")],  # noqa: S607
            cwd=checkout,
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )
        lines = outputs.read_text(encoding="utf-8").splitlines()
        return Run(
            code=done.returncode,
            log=done.stdout + done.stderr,
            outputs=dict(line.split("=", 1) for line in lines),
            summary=summary.read_text(encoding="utf-8"),
        )

    return run


def test_the_gate_follows_fail_on(action: Callable[..., Run]) -> None:
    high = action(CK_FAIL_ON="high")
    assert (high.code, high.outputs["outcome"]) == (0, "failed"), high.log
    assert high.outputs["highest-severity"] in {"high", "critical"}
    assert int(high.outputs["findings-count"]) > 0
    assert Path(high.outputs["sarif-path"]).is_file()
    assert Path(high.outputs["report-path"]).is_file()
    assert "services/pay/app.py:" in high.summary
    none = action(CK_FAIL_ON="none")
    assert (none.code, none.outputs["outcome"]) == (0, "passed"), none.log
    assert none.outputs["findings-count"] == high.outputs["findings-count"]


def test_a_clean_directory_passes_and_a_vulnerable_one_does_not(
    action: Callable[..., Run],
) -> None:
    clean = action(CK_TARGET="docs", CK_FAIL_ON="info")
    assert (clean.code, clean.outputs["outcome"]) == (0, "passed"), clean.log
    found = action(CK_TARGET="services/pay", CK_FAIL_ON="medium")
    assert (found.code, found.outputs["outcome"]) == (0, "failed"), found.log


def test_the_mock_provider_reviews_and_the_gate_still_holds(action: Callable[..., Run]) -> None:
    result = action(CK_PROVIDER="mock", CK_FAIL_ON="info")
    assert result.code == 0, result.log
    assert result.outputs["scan-id"].startswith("scan_")
    assert result.outputs["complete"] == "true"
    assert result.outputs["outcome"] != "passed"


@pytest.mark.parametrize(
    ("inputs", "message"),
    [
        ({"CK_FAIL_ON": "hihg"}, "input fail-on"),
        ({"CK_LEVEL": "L9"}, "input privacy-level"),
        ({"CK_TARGET": "missing"}, "input target"),
        ({"CK_PROVIDER": "--no-llm"}, "input provider"),
        ({"CK_SYNC_ISSUES": "yes"}, "input sync-issues"),
        ({"CK_TEST_BREAK": "scan"}, "the scan failed with exit code 4"),
        ({"CK_TEST_BREAK": "findings"}, "reading the findings failed with exit code 4"),
        ({"CK_TEST_BREAK": "sarif"}, "writing the SARIF file failed with exit code 4"),
        ({"CK_PROVIDER": "no-such-provider"}, "the scan failed with exit code"),
    ],
)
def test_whatever_does_not_work_fails_the_step(
    action: Callable[..., Run], inputs: dict[str, str], message: str
) -> None:
    result = action(**inputs)
    assert result.code == 2, result.log
    assert "::error::" in result.log and message in result.log
    assert "outcome" not in result.outputs


def test_an_issue_sync_that_fails_is_reported_after_the_results(
    action: Callable[..., Run],
) -> None:
    result = action(CK_TARGET="docs", CK_SYNC_ISSUES="true", CK_TEST_BREAK="sync")
    assert result.code == 2 and "The issue sync failed" in result.log
    assert result.outputs["outcome"] == "passed"


def test_the_issue_sync_is_switched_on_and_applied_by_the_input(
    tmp_path: Path, action: Callable[..., Run]
) -> None:
    # Without --apply the sync only previews, and without the switch it is refused.
    assert action(CK_TARGET="docs").code == 0
    assert not (tmp_path / "sync").exists()
    result = action(CK_TARGET="docs", CK_SYNC_ISSUES="true")
    assert result.code == 0, result.log
    called = (tmp_path / "sync").read_text(encoding="utf-8").split()
    assert called[:4] == ["true", "sync", "github", "docs"]
    assert {"--apply", "--issues", result.outputs["scan-id"], "o/r"} <= set(called)


def test_a_scan_with_a_failed_stage_is_incomplete_not_passed(
    tmp_path: Path, action: Callable[..., Run]
) -> None:
    # The result of the real scan, changed to what it says when a stage failed and the scan went on.
    script = tmp_path / "bin" / "codekavach"
    text = script.read_text(encoding="utf-8").replace("exec ", "set -o pipefail; ")
    change = """ | sed 's/"degraded_stages":\\[\\]/"degraded_stages":["taint"]/'"""
    script.write_text(text.rstrip("\n") + change + "\n", encoding="utf-8")
    result = action(CK_TARGET="docs")
    # Code scanning closes what an upload does not repeat, so this output keeps the upload back.
    assert result.outputs["complete"] == "false"
    assert (result.code, result.outputs["outcome"]) == (0, "incomplete"), result.log
    assert "taint" in result.summary and "incomplete" in result.summary


@pytest.mark.parametrize(
    "inputs",
    [
        {"CK_PROVIDER": "mock"},
        {"ANTHROPIC_API_KEY": SECRET},
        {"CODEKAVACH_LLM__PROVIDERS__AGENTROUTER__API_KEY": SECRET},
        {"AWS_SECRET_ACCESS_KEY": SECRET},
    ],
)
def test_pull_request_target_is_refused_with_a_provider_or_a_key(
    action: Callable[..., Run], inputs: dict[str, str]
) -> None:
    result = action(GITHUB_EVENT_NAME="pull_request_target", **inputs)
    assert result.code == 2 and "Refusing to run" in result.log
    assert SECRET not in result.log
    assert result.outputs == {}


def test_pull_request_target_without_a_key_scans(action: Callable[..., Run]) -> None:
    # An empty variable is what a workflow gets for a secret that is not set.
    result = action(GITHUB_EVENT_NAME="pull_request_target", ANTHROPIC_API_KEY="", CK_TARGET="docs")
    assert (result.code, result.outputs["outcome"]) == (0, "passed"), result.log


@pytest.mark.parametrize(
    ("outcome", "code"), [("passed", 0), ("failed", 1), ("incomplete", 1), ("", 1)]
)
def test_only_the_outcome_passed_opens_the_gate(outcome: str, code: int) -> None:
    steps = yaml.safe_load((ACTION / "action.yml").read_text(encoding="utf-8"))["runs"]["steps"]
    gate = next(step for step in steps if step.get("name") == "Gate")
    condition = gate["if"]
    assert re.fullmatch(
        r"\$\{\{ !cancelled\(\) && steps\.scan\.outputs\.outcome != 'passed' \}\}", condition
    )
    if code == 0:
        return
    done = subprocess.run(
        ["bash", "-c", gate["run"]],  # noqa: S607
        env={**os.environ, "CK_OUTCOME": outcome, "CK_FAIL_ON": "high"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == code and "::error::" in done.stdout
    assert "${{" not in gate["run"], "no input is pasted into the script"


def test_no_module_of_the_checkout_is_imported(tmp_path: Path, action: Callable[..., Run]) -> None:
    # "python -" imports from the working directory first. A pull request with a json.py ran its own
    # code in the job, with the provider key and the token, and could write its own outcome.
    modules = ("json", "os", "pathlib", "pip", "re", "secrets", "typer")
    for name in modules:
        (tmp_path / "checkout" / f"{name}.py").write_text(
            f"open({str(tmp_path / 'ran')!r}, 'a').write({name!r})\n", encoding="utf-8"
        )
    for event in ("pull_request", "pull_request_target"):
        result = action(CK_FAIL_ON="high", GITHUB_EVENT_NAME=event)
        assert (result.code, result.outputs["outcome"]) == (0, "failed"), result.log
    assert not (tmp_path / "ran").exists()


def test_every_python_command_of_the_action_is_isolated() -> None:
    steps = yaml.safe_load((ACTION / "action.yml").read_text(encoding="utf-8"))["runs"]["steps"]
    commands = "\n".join(str(step.get("run", "")) for step in steps)
    script = (ACTION / "run.sh").read_text(encoding="utf-8")
    for text in (commands, re.sub(r"(?m)^\s*#.*$", "", script)):
        calls = re.findall(r"\bpython3?\b[ \t]+(\S+)", text)
        assert calls and set(calls) == {"-I"}


def test_only_a_complete_scan_is_uploaded_to_code_scanning() -> None:
    steps = yaml.safe_load((ACTION / "action.yml").read_text(encoding="utf-8"))["runs"]["steps"]
    upload = next(step for step in steps if step.get("name") == "Upload SARIF")
    assert "steps.scan.outputs.complete == 'true'" in upload["if"]
