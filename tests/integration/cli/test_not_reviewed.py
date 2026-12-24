"""How many code findings the model did not see, and why, is said wherever the scan is read."""

import json
from pathlib import Path

import pytest

from codekavach.core.notices import NOT_REVIEWED, code_findings_not_reviewed, time_words
from tests.support.cli import CliResult, run_cli
from tests.support.context_scan import PASSPHRASE_VARIABLE, write_project

QUERY = """\
def balanceN(cursor, accountN):
    cursor.execute("SELECT xN FROM t WHERE id = " + accountN)
"""
CONFIG = """\
[llm]
default_provider = "mock"
{limit}
[privacy.vault]
key_source = "passphrase"
passphrase = "env:{variable}"
"""


def scan(tmp_path: Path, limit: str, *options: str) -> tuple[CliResult, Path]:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    text = CONFIG.format(limit=limit, variable=PASSPHRASE_VARIABLE)
    (home / "config.toml").write_text(text, encoding="utf-8")
    root = tmp_path / "project"
    if not root.exists():
        files = {f"app/view{n}.py": QUERY.replace("N", str(n)) for n in range(3)}
        # a secret is no code finding: it has no code to show, whatever the limit
        files["app/keys.py"] = 'password = "Tr0ub4dor-horse-9931"\n'
        write_project(tmp_path, files)
    env = {PASSPHRASE_VARIABLE: "synthetic passphrase for tests only"}
    arguments = ["scan", str(root), "--no-input", *options]
    return run_cli(arguments, env=env, home=home), root


def test_a_limit_is_said_by_the_command_its_json_and_the_report(tmp_path: Path) -> None:
    run, root = scan(tmp_path, "review_limit = 1", "--json")
    notices = {each["code"]: each["message"] for each in run.json["data"]["notices"]}
    said = notices[NOT_REVIEWED]
    assert said.startswith("2 of 3 code findings were not reviewed by the model: over the limit")
    assert "llm.review_limit" in said and "They keep their rating" in said

    env = {PASSPHRASE_VARIABLE: "synthetic passphrase for tests only"}
    out = tmp_path / "out"
    written = run_cli(
        ["report", str(root), "--format", "json", "--output-dir", str(out)],
        env=env,
        home=tmp_path / "home",
    )
    assert written.exit_code == 0, written.stderr
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    overview = next(block for block in report["executive_summary"] if block["id"] == "overview")
    assert said in overview["paragraphs"]
    assert any(said in json.dumps(each) for each in report["limitations"])

    plain, _ = scan(tmp_path, "review_limit = 1")
    assert "2 of 3 code findings were not reviewed by the model" in " ".join(plain.stderr.split())


def test_nothing_is_said_when_the_model_saw_every_code_finding(tmp_path: Path) -> None:
    run, _ = scan(tmp_path, "", "--json")
    codes = {each["code"] for each in run.json["data"]["notices"]}
    assert run.json["data"]["summary"]["findings_total"] >= 3, run.stderr
    assert NOT_REVIEWED not in codes


def test_a_scan_without_a_model_does_not_count_what_the_model_did_not_see(tmp_path: Path) -> None:
    run, _ = scan(tmp_path, "enabled = false", "--json")
    assert NOT_REVIEWED not in {each["code"] for each in run.json["data"]["notices"]}


def test_the_reasons_are_counted_most_frequent_first() -> None:
    notice = code_findings_not_reviewed(
        9, {"llm_budget_exhausted": 1, "llm_review_limit": 3, "withheld_by_policy": 1}
    )
    assert notice.message.startswith(
        "5 of 9 code findings were not reviewed by the model: over the"
    )
    assert "scan) (3); a limit of llm.budget was reached first (1); kept back" in notice.message
    one = code_findings_not_reviewed(1, {"nothing_sent": 1}).message
    assert one == (
        "1 of 1 code finding was not reviewed by the model: nothing was sent, because this was a "
        "dry run. It keeps its rating from the analysis alone."
    )


@pytest.mark.parametrize(
    ("seconds", "words"),
    [
        (None, "time unknown (no earlier scan here has measured this provider)"),
        (29, "up to about 29 seconds"),
        (121, "up to about 3 minutes"),
    ],
)
def test_the_time_is_said_in_words(seconds: int | None, words: str) -> None:
    assert time_words(seconds) == words
