"""How many code findings the model did not see, and why, is said wherever the scan is read."""

import json
from pathlib import Path

import pytest

from codekavach.cli.scan import review_failed
from codekavach.core.notices import (
    NOT_REVIEWED,
    USE_A_PASSPHRASE,
    VAULT_CLOSED,
    code_findings_not_reviewed,
    time_words,
    vault_remedy,
)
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


SECRET = {PASSPHRASE_VARIABLE: "synthetic passphrase for tests only"}


def scan(
    tmp_path: Path,
    limit: str,
    *options: str,
    config: str = CONFIG,
    env: dict[str, str] | None = None,
) -> tuple[CliResult, Path]:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    text = config.format(limit=limit, variable=PASSPHRASE_VARIABLE)
    (home / "config.toml").write_text(text, encoding="utf-8")
    root = tmp_path / "project"
    if not root.exists():
        files = {f"app/view{n}.py": QUERY.replace("N", str(n)) for n in range(3)}
        # a secret is no code finding: it has no code to show, whatever the limit
        files["app/keys.py"] = 'password = "Tr0ub4dor-horse-9931"\n'
        write_project(tmp_path, files)
    arguments = ["scan", str(root), "--no-input", *options]
    return run_cli(arguments, env=SECRET if env is None else env, home=home), root


def test_a_limit_is_said_by_the_command_its_json_and_the_report(tmp_path: Path) -> None:
    run, root = scan(tmp_path, "review_limit = 1", "--json")
    notices = {each["code"]: each["message"] for each in run.json["data"]["notices"]}
    said = notices[NOT_REVIEWED]
    assert said.startswith("2 of 3 code findings were not reviewed by the model: over the limit")
    assert "llm.review_limit" in said and "They keep their rating" in said

    out = tmp_path / "out"
    written = run_cli(
        ["report", str(root), "--format", "json", "--output-dir", str(out)],
        env=SECRET,
        home=tmp_path / "home",
    )
    assert written.exit_code == 0, written.stderr
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    overview = next(block for block in report["executive_summary"] if block["id"] == "overview")
    assert said in overview["paragraphs"]
    assert any(said in json.dumps(each) for each in report["limitations"])

    plain, _ = scan(tmp_path, "review_limit = 1")
    assert "2 of 3 code findings were not reviewed by the model" in " ".join(plain.stderr.split())


KEYRING = '[llm]\ndefault_provider = "mock"\n'
NO_VAULT_KEY = [
    pytest.param(
        CONFIG,
        f"its passphrase is not set ({PASSPHRASE_VARIABLE})",
        f"run export {PASSPHRASE_VARIABLE}='<the vault passphrase>' and scan again.",
        id="a passphrase that is not set",
    ),
    pytest.param(
        KEYRING,
        "the keyring of this machine gives no key for it",
        f"run {USE_A_PASSPHRASE} and scan again.",
        id="no keyring",
    ),
]


@pytest.mark.parametrize(("config", "why", "fix"), NO_VAULT_KEY)
def test_a_vault_without_a_key_is_said_with_the_command_that_helps(
    tmp_path: Path, config: str, why: str, fix: str
) -> None:
    off = ("--fail-on", "none")
    run, root = scan(tmp_path, "", "--json", *off, config=config, env={})
    assert run.exit_code == 0, run.stderr  # the findings are complete without a model
    data = run.json["data"]
    (said,) = [each["message"] for each in data["notices"] if each["code"] == NOT_REVIEWED]
    assert said.startswith("No code finding was reviewed by the model (3 of 3 left out)")
    assert why in said and said.endswith(fix)
    assert data["review"] == {
        "status": "none", "by_model": False, "code_findings": 3, "not_reviewed": 3,
        "reasons": {VAULT_CLOSED: 3},
    }  # fmt: skip
    assert data["egress"] == {"recorded": 0, "blocked": 0}
    warned = {each["code"]: each for each in run.json["warnings"]}
    assert why in warned["vault_key_unavailable"]["message"]

    out = tmp_path / "out"
    formats = ["--format", "json", "--format", "html"]
    written = run_cli(
        ["report", str(root), *formats, "--output-dir", str(out)], env={}, home=tmp_path / "home"
    )
    assert written.exit_code == 0, written.stderr
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    overview = next(block for block in report["executive_summary"] if block["id"] == "overview")
    assert said in overview["paragraphs"]
    page = (out / "report.html").read_text(encoding="utf-8")
    assert "No code finding was reviewed by the model" in page

    plain, _ = scan(tmp_path, "", *off, config=config, env={})
    assert "reviewed by the model: 0 of 3 code findings" in plain.stdout
    assert "recorded but not transmitted" not in plain.stdout  # nothing was recorded
    assert "No code finding was reviewed by the model" in " ".join(plain.stderr.split())

    refused, _ = scan(tmp_path, "", "--strict", *off, config=config, env={})
    assert refused.exit_code == 4


def test_the_exit_code_of_a_review_that_did_not_work() -> None:
    def usage(status: str, *reasons: str) -> dict[str, object]:
        return {"review": {"status": status, "reasons": dict.fromkeys(reasons, 1)}}

    assert review_failed(usage("none", "llm_request_failed"))
    assert not review_failed(usage("partial", "llm_request_failed"))
    assert not review_failed(usage("none", "llm_review_limit", "privacy_slice_language"))
    assert not review_failed(usage("nothing_to_review")) and not review_failed(None)


def test_what_helps_depends_on_where_the_key_comes_from() -> None:
    assert "privacy.vault.kms" in vault_remedy("kms").fix
    assert "PASSPHRASE=env:MY_VAULT_PASSPHRASE" in vault_remedy("passphrase").fix
    named = vault_remedy("passphrase", "file:/run/secrets/vault")
    assert "privacy.vault.passphrase" in named.fix and "/run/secrets" not in f"{named}"
    status = "codekavach vault status --unlock"
    assert status in vault_remedy("keyring", problem="wrong_key").fix
    assert status in vault_remedy("keyring", problem="unusable").fix


def test_nothing_is_said_when_the_model_saw_every_code_finding(tmp_path: Path) -> None:
    run, _ = scan(tmp_path, "", "--json")
    codes = {each["code"] for each in run.json["data"]["notices"]}
    assert run.json["data"]["summary"]["findings_total"] >= 3, run.stderr
    assert NOT_REVIEWED not in codes
    review = run.json["data"]["review"]
    assert (review["status"], review["by_model"], review["code_findings"]) == ("complete", False, 3)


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
