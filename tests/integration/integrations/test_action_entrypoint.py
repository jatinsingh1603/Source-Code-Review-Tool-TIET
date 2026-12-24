"""``action/run.sh`` end to end: the gate of the GitHub Action never opens by accident.

The script ran on after a failed command and ended with 0, and the Gate step looked for the word
"failed", so a scan whose findings could not be read made the job pass.
"""

import json
import os
import re
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import pytest
import yaml

from codekavach.core.notices import L1_SENDS_TERMS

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
        # What would go to GitHub is written down instead.
        'case " $* " in *" --apply"*) echo "$CODEKAVACH_INTEGRATIONS__GITHUB__ENABLED $*" '
        f'>> "{tmp_path}/sync"; [ "${{CK_TEST_BREAK:-}}" != sync ] || exit 1; '
        'echo "{\\"data\\": {\\"status\\": \\"${CK_TEST_STATUS:-complete}\\", '
        '\\"notes\\": [\\"a note\\"]}}"; exit ;; esac\n'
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


@pytest.mark.parametrize(
    ("level", "provider", "told"),
    [("L1", "openai", True), ("L1", "none", False), ("L3", "openai", False)],
)
def test_l1_with_a_provider_says_what_leaves_before_the_scan(
    action: Callable[..., Run], level: str, provider: str, told: bool
) -> None:
    run = action(CK_LEVEL=level, CK_PROVIDER=provider, CK_TEST_BREAK="scan")
    assert run.code == 2  # the scan itself was not started
    assert (f"::warning::{L1_SENDS_TERMS}" in run.log) is told


def test_the_mock_provider_reviews_and_the_gate_still_holds(action: Callable[..., Run]) -> None:
    result = action(CK_PROVIDER="mock", CK_FAIL_ON="info")
    assert result.code == 0, result.log
    assert result.outputs["scan-id"].startswith("scan_")
    assert result.outputs["complete"] == "true"
    assert result.outputs["outcome"] != "passed"


def git(root: Path, *args: str) -> str:
    """Run git in ``root`` with a fixed author."""
    author = ("-c", "user.name=T", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false")
    done = subprocess.run(
        ["git", *author, *args],  # noqa: S607
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )
    return done.stdout.strip()


@pytest.fixture
def pull_request(checkout: Path) -> dict[str, str]:
    """The variables of the runner for a pull request that adds a flaw beside the old one."""
    git(checkout, "checkout", "-q", "-b", "main")
    git(checkout, "add", "-A")
    git(checkout, "commit", "-q", "-m", "old")
    old_base = git(checkout, "rev-parse", "HEAD")
    git(checkout, "checkout", "-q", "-b", "feature")
    (checkout / "services" / "new.py").write_text(INJECTION, encoding="utf-8")
    entry = (
        "suppressions:\n  - rule: '*'\n    path: '**'\n    justification: '@org <b>fine</b>'\n"
        "    approved_by: Me\n    expires: 2999-01-31\n"
    )
    (checkout / ".codekavach").mkdir()
    (checkout / ".codekavach" / "suppressions.yaml").write_text(entry, encoding="utf-8")
    git(checkout, "add", "-A", "-f")
    git(checkout, "commit", "-q", "-m", "change")
    # Main moves on after the pull request was opened, then GitHub merges both for the check.
    git(checkout, "checkout", "-q", "main")
    (checkout / "services" / "other.py").write_text(INJECTION, encoding="utf-8")
    git(checkout, "add", "-A")
    git(checkout, "commit", "-q", "-m", "someone else")
    git(checkout, "checkout", "-q", "--detach")
    git(checkout, "merge", "-q", "--no-ff", "-m", "merge", "feature")
    return {
        "GITHUB_REF": "refs/pull/7/merge",
        "GITHUB_SHA": git(checkout, "rev-parse", "HEAD"),
        "CK_EVENT_BASE": old_base,
    }


def test_a_pull_request_is_judged_by_what_it_changed(
    checkout: Path, action: Callable[..., Run], pull_request: dict[str, str]
) -> None:
    result = action(CK_FAIL_ON="high", **pull_request)
    assert (result.code, result.outputs["outcome"]) == (0, "failed"), result.log
    introduced, rest = result.summary.split("### Exposed by this change")
    existing = rest.split("### Existed before this change")[1].split("### Suppressed")[0]
    assert "services/new.py:" in introduced
    # What was merged to main in the meantime is no part of this change, whatever the event says.
    assert "services/pay/app.py:" in existing and "services/other.py:" in existing
    assert "app.py" not in introduced and "other.py" not in introduced
    counted, found = (int(result.outputs[f"{name}"]) for name in
                      ("counted-findings", "findings-count"))  # fmt: skip
    assert 0 < counted < found
    # The change tries to accept its own flaw: it counts, and the summary says who wanted what.
    settled = result.summary.split("### Suppressed and known findings")[1]
    assert "This change tries to suppress" in settled and "2999-01-31" in settled
    assert "&lt;b&gt;fine" in settled and "@org" not in settled
    assert action(CK_BASE="none", **pull_request).outputs["counted-findings"] == "0"


def test_a_pull_request_that_adds_no_flaw_passes(
    checkout: Path, action: Callable[..., Run], pull_request: dict[str, str]
) -> None:
    git(checkout, "checkout", "-q", "main")
    git(checkout, "checkout", "-q", "-b", "words")
    (checkout / "docs" / "index.md").write_text("# More docs\n", encoding="utf-8")
    git(checkout, "commit", "-q", "-am", "words")
    # The head of the branch is checked out here, so the base is where it left main.
    result = action(CK_EVENT_BASE=git(checkout, "rev-parse", "main"), CK_FAIL_ON="info")
    assert (result.code, result.outputs["outcome"]) == (0, "passed"), result.log
    assert "services/pay/app.py:" in result.summary and int(result.outputs["findings-count"]) > 0
    named = action(CK_BASE="main~1", CK_FAIL_ON="info")
    assert named.outputs["outcome"] == "failed", named.log
    # A second push whose last commit is a merge of main: its first parent is not the base.
    git(checkout, "checkout", "-q", "feature")
    git(checkout, "merge", "-q", "--no-ff", "-m", "update", "main")
    main = git(checkout, "rev-parse", "main")
    branch = action(**{**pull_request, "CK_EVENT_BASE": main})
    assert "services/new.py:" in branch.summary.split("### Exposed")[0]
    assert branch.outputs["outcome"] == "failed", branch.log


def test_the_summary_says_what_the_scan_could_not_look_at(
    checkout: Path, action: Callable[..., Run], pull_request: dict[str, str]
) -> None:
    assert "### Limits of this scan" not in action(**pull_request).summary
    git(checkout, "checkout", "-q", "-b", "blind", "main")
    (checkout / "services" / "new.js").write_text("eval(name) // \0\n", encoding="utf-8")
    git(checkout, "add", "-A")
    git(checkout, "commit", "-q", "-m", "blind")
    result = action(CK_EVENT_BASE=git(checkout, "rev-parse", "main"))
    said = result.summary.split("### Limits of this scan")[1].split("###")[0]
    for text in (said, result.log):
        assert "one source file that could not be read" in text, text


@pytest.mark.parametrize(
    ("base", "change", "fail_on", "outcome"),
    [
        (None, None, "high", "failed"),  # on by default
        (None, "false", "high", "failed"),  # the change does not decide
        ("false", None, "high", "passed"),  # the base does
        (None, None, "none", "passed"),  # the job was told never to fail
        ("true", "false", "none", "failed"),  # and the base insists
    ],
)
def test_a_changed_file_that_nobody_can_read_fails_the_job(  # noqa: PLR0917
    checkout: Path,
    action: Callable[..., Run],
    base: str | None,
    change: str | None,
    fail_on: str,
    outcome: str,
) -> None:
    def commit(branch: str, value: str | None, **files: str) -> None:
        git(checkout, "checkout", "-q", "-b", branch)
        if value is not None:
            files["codekavach.toml"] = f"[scan]\nfail_on_unread = {value}\n"
        for name, text in files.items():
            (checkout / name.replace("_py", ".py")).write_text(text, encoding="utf-8")
        git(checkout, "add", "-A")
        git(checkout, "commit", "-q", "--allow-empty", "-m", branch)

    commit("main", base)
    commit("blind", change, hidden_py="# \0\n" + INJECTION)
    result = action(CK_EVENT_BASE=git(checkout, "rev-parse", "main"), CK_FAIL_ON=fail_on)
    assert (result.code, result.outputs["outcome"]) == (0, outcome), result.log
    assert (result.outputs["unread-files"], result.outputs["counted-findings"]) == ("1", "0")
    said = "source file(s) of this change could not be read or parsed"
    assert (f"::error::1 {said}" in result.log) is (outcome == "failed")
    assert ("**The job fails because of 1 source file(s)" in result.summary) is (
        outcome == "failed"
    )


def test_the_check_and_the_comment_state_the_gate_of_the_job(
    checkout: Path, action: Callable[..., Run], pull_request: dict[str, str]
) -> None:
    run = {**pull_request, "CK_PULL": "7", "CK_HEAD": git(checkout, "rev-parse", "feature")}
    for fail_on in ("info", "none"):
        result = action(CK_FAIL_ON=fail_on, **run)
        assert result.code == 0, result.log
        report = json.loads(Path(result.outputs["pull-request-report"]).read_text("utf-8"))
        assert report["fail_on"] == fail_on


def test_a_checkout_without_the_base_counts_everything_and_says_why(
    checkout: Path, action: Callable[..., Run]
) -> None:
    gone = "1" * 40
    result = action(CK_EVENT_BASE=gone)
    assert (result.code, result.outputs["outcome"]) == (0, "failed"), result.log
    assert "::warning::" in result.log and "fetch-depth: 0" in result.log
    git(checkout, "add", "-A")
    git(checkout, "commit", "-q", "-m", "all")
    same = action(CK_EVENT_BASE=git(checkout, "rev-parse", "HEAD"))
    assert same.outputs["outcome"] == "failed" and "Check the ref" in same.log
    wrong = action(CK_BASE="no-such-branch")
    assert wrong.outputs["outcome"] == "failed" and "names no commit" in wrong.log


@pytest.mark.parametrize(
    ("inputs", "message"),
    [
        ({"CK_FAIL_ON": "hihg"}, "input fail-on"),
        ({"CK_LEVEL": "L9"}, "input privacy-level"),
        ({"CK_TARGET": "missing"}, "input target"),
        ({"CK_PROVIDER": "--no-llm"}, "input provider"),
        ({"CK_SYNC_ISSUES": "yes"}, "input sync-issues"),
        ({"CK_COMMENT": "1"}, "input comment"),
        ({"CK_CHECKS": "on"}, "input checks"),
        ({"CK_OFFLINE": "TRUE"}, "input offline"),
        ({"CK_OFFLINE": "true", "CK_COMMENT": "true"}, "With offline: true"),
        ({"CK_OFFLINE": "true", "CK_UPLOAD_SARIF": "true"}, "With offline: true"),
        ({"CK_OFFLINE": "true", "CK_PROVIDER": "openai"}, "the scan failed"),
        ({"CK_ENGINES": "native; id"}, "input engines"),
        ({"CK_CONFIG": "missing.toml"}, "input config"),
        ({"CK_PROFILE": "no-such-profile"}, "the scan failed"),
        ({"CK_MAX_ISSUES": "0", "CK_SYNC_ISSUES": "true"}, "input max-issues"),
        ({"CK_BOARD": "3"}, "only with sync-issues"),
        ({"CK_PUBLISH": "report.json"}, "runs on workflow_run"),
        ({"CK_BASE": "--output=x"}, "input base"),
        ({"CK_EVENT_BASE": "$(id)"}, "no usable base commit"),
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
    assert result.code == 2 and "the issue sync failed" in result.log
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
    assert called[:5] == ["true", "--json", "sync", "github", "docs"]
    assert {"--apply", "--issues", result.outputs["scan-id"], "o/r"} <= set(called)
    assert "--project" not in called and "--max-issues" not in called
    action(CK_TARGET="docs", CK_SYNC_ISSUES="true", CK_BOARD="3", CK_MAX_ISSUES="9")
    assert "--project 3 --max-issues 9" in (tmp_path / "sync").read_text(encoding="utf-8")


@pytest.fixture
def ours(pull_request: dict[str, str]) -> dict[str, str]:
    """The pull request again, with its number and its own newest commit, from this repository."""
    return {**pull_request, "CK_PULL": "7", "CK_HEAD": "c" * 40, "CK_HEAD_REPO": "o/r"}


def test_a_pull_request_is_commented_on_when_it_is_asked_for(
    tmp_path: Path, action: Callable[..., Run], ours: dict[str, str]
) -> None:
    quiet = action(**ours)
    assert quiet.code == 0, quiet.log
    assert not (tmp_path / "sync").exists()
    exported = json.loads(Path(quiet.outputs["pull-request-report"]).read_text(encoding="utf-8"))
    assert (exported["pull"], exported["head_sha"]) == (7, "c" * 40)
    assert exported["scan_id"] == quiet.outputs["scan-id"]

    done = action(CK_COMMENT="true", CK_CHECKS="true", CK_TEST_STATUS="outdated", **ours)
    assert (done.code, done.outputs["outcome"]) == (0, "failed"), done.log
    (called,) = (tmp_path / "sync").read_text(encoding="utf-8").splitlines()
    assert called.startswith("true --json sync pull-request . --scan ")
    assert f"--pull 7 --commit {'c' * 40} --checks --repo o/r --apply" in called
    assert "::warning::a note" in done.log


def test_a_check_run_without_comments_is_on_the_commit_of_the_pull_request(
    tmp_path: Path, action: Callable[..., Run], ours: dict[str, str]
) -> None:
    assert action(CK_CHECKS="true", **ours).code == 0
    (called,) = (tmp_path / "sync").read_text(encoding="utf-8").splitlines()
    assert "sync github ." in called and f"--commit {'c' * 40}" in called
    assert "--checks --no-issues --no-sarif" in called


def test_a_fork_gets_the_report_and_no_attempt_to_write(
    tmp_path: Path, action: Callable[..., Run], ours: dict[str, str]
) -> None:
    fork = {**ours, "CK_HEAD_REPO": "stranger/r"}
    done = action(CK_COMMENT="true", CK_CHECKS="true", **fork)
    assert done.code == 0 and "::notice::This pull request comes from a fork" in done.log
    assert not (tmp_path / "sync").exists()
    assert Path(done.outputs["pull-request-report"]).is_file()


def test_the_publishing_run_scans_nothing(tmp_path: Path, action: Callable[..., Run]) -> None:
    event = {"GITHUB_EVENT_NAME": "workflow_run", "CK_PUBLISH": "report.json"}
    refused = action(**event, CK_HEAD="main")
    assert refused.code == 2 and "no usable commit" in refused.log and refused.outputs == {}
    done = action(**event, CK_HEAD="d" * 40, CK_TEST_BREAK="scan")
    assert done.code == 0, done.log
    assert done.outputs == {"outcome": "passed"}
    (called,) = (tmp_path / "sync").read_text(encoding="utf-8").splitlines()
    assert f"sync pull-request --from report.json --commit {'d' * 40} --no-checks" in called


def test_the_inputs_of_the_scan_reach_it(
    tmp_path: Path, checkout: Path, action: Callable[..., Run]
) -> None:
    (tmp_path / "ours.toml").write_text('[scan]\nexclude = ["services/**"]\n', encoding="utf-8")
    done = action(CK_CONFIG=str(tmp_path / "ours.toml"), CK_FAIL_ON="info")
    assert done.outputs["outcome"] == "passed", done.log
    done = action(CK_ENGINES="native, secrets", CK_OFFLINE="true", CK_OUTPUT_DIR="out/ck",
                  CK_PROFILE="ci")  # fmt: skip
    assert (done.code, done.outputs["outcome"]) == (0, "failed"), done.log
    assert Path(done.outputs["sarif-path"]) == checkout / "out/ck/codekavach.sarif"
    assert Path(done.outputs["sarif-path"]).is_file()
    assert Path(done.outputs["report-path"]).resolve().is_relative_to(checkout / "out/ck")


def test_a_gate_rule_decides_instead_of_fail_on(tmp_path: Path, action: Callable[..., Run]) -> None:
    rules = tmp_path / "gate.toml"
    rules.write_text('[[gate.rules]]\npath = ["**"]\nmode = "monitor"\n', encoding="utf-8")
    watched = action(CK_CONFIG=str(rules), CK_FAIL_ON="info")
    assert (watched.code, watched.outputs["outcome"]) == (0, "passed"), watched.log
    assert "are monitored only" in watched.summary
    # Nothing is lost on the way.
    assert "services/pay/app.py:" in watched.summary

    rules.write_text('[[gate.rules]]\ncwe = [78]\nmode = "block"\n', encoding="utf-8")
    blocked = action(CK_CONFIG=str(rules), CK_FAIL_ON="none")
    assert (blocked.code, blocked.outputs["outcome"]) == (0, "failed"), blocked.log
    assert blocked.outputs["findings-count"] == watched.outputs["findings-count"]


def test_a_pull_request_cannot_turn_its_own_gate_down(
    checkout: Path, action: Callable[..., Run], pull_request: dict[str, str]
) -> None:
    git(checkout, "checkout", "-q", "feature")
    (checkout / "codekavach.toml").write_text(
        '[[gate.rules]]\npath = ["**"]\nmode = "monitor"\n', encoding="utf-8"
    )
    git(checkout, "add", "-A")
    git(checkout, "commit", "-q", "-m", "quiet")
    git(checkout, "checkout", "-q", "--detach", "main")
    git(checkout, "merge", "-q", "--no-ff", "-m", "merge", "feature")
    pull_request["GITHUB_SHA"] = git(checkout, "rev-parse", "HEAD")
    result = action(CK_FAIL_ON="high", **pull_request)
    assert result.outputs["outcome"] == "failed", result.log


def test_a_payload_below_the_wanted_level_fails_the_gate(
    tmp_path: Path, action: Callable[..., Run]
) -> None:
    rules = tmp_path / "gate.toml"
    rules.write_text(
        '[gate]\nrequire_level = "L4"\n'
        '[llm.providers.mock]\nkind = "mock"\ntrust_tier = "public"\n',
        encoding="utf-8",
    )
    result = action(CK_CONFIG=str(rules), CK_PROVIDER="mock", CK_LEVEL="L3", CK_FAIL_ON="none")
    assert (result.code, result.outputs["outcome"]) == (0, "failed"), result.log
    assert "**The gate is not met:**" in result.summary
    assert "::error::The gate is not met" in result.log


def test_every_input_reaches_the_script_and_the_readme_lists_all() -> None:
    data = yaml.safe_load((ACTION / "action.yml").read_text(encoding="utf-8"))
    readme = (ACTION / "README.md").read_text(encoding="utf-8")
    table = readme.split("## Inputs")[1].split("\n## ")[0]
    rows = {
        name: value.strip().strip("`")
        for name, value in re.findall(r"(?m)^\| `([a-z-]+)` \| ([^|]*) \|", table)
    }
    assert rows == {name: spec["default"] for name, spec in data["inputs"].items()}
    outputs = table.split("Outputs:")[1]
    assert set(re.findall(r"`([a-z-]+)`(?= \(|,| and|\.)", outputs)) >= set(data["outputs"])
    used = set(re.findall(r"inputs\.([a-z-]+)", str(data["runs"])))
    assert used == set(data["inputs"]), "an input without effect, or one that does not exist"
    script = (ACTION / "run.sh").read_text(encoding="utf-8")
    scan = next(step for step in data["runs"]["steps"] if step.get("id") == "scan")
    assert {name for name in scan["env"] if name not in script} == set()
    assert set(re.findall(r"CK_[A-Z_]+", script)) - set(scan["env"]) == {"CK_RUN_VAULT_PASSPHRASE"}
    written = set(re.findall(r'"([a-z-]+)": ', script.split("lines = {")[1].split("}")[0]))
    assert written == set(data["outputs"])


def test_an_engine_that_does_not_exist_never_passes(action: Callable[..., Run]) -> None:
    """The scan ends and is reported, and the step after it fails the job (``outcome``)."""
    result = action(CK_ENGINES="no-such-engine", CK_FAIL_ON="none")
    assert (result.code, result.outputs["outcome"]) == (0, "incomplete"), result.log
    assert "analyse-engines:no-such-engine failed" in result.log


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
