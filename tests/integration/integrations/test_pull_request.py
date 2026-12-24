"""The conversation on a pull request over an in-memory GitHub (E34, issue 276)."""

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from tests.support.cli import CliResult, run_cli
from tests.support.github_fake import FakeGitHub, FakePullRequest

from codekavach.cli.errors import UsageError
from codekavach.config import Settings
from codekavach.integrations.github import run_pull_request
from codekavach.integrations.github.pull_request import new_side, publish
from codekavach.integrations.github.render import md_text
from codekavach.integrations.pull_report import (
    MAX_REPORT_BYTES,
    PullReport,
    ReportRefused,
    anchor,
    dump,
    read_report,
)

HEAD, NEXT = "a" * 40, "b" * 40
SCAN = "scan_01HZZZZZZZZZZZZZZZZZZZZZZZ"
PATCH = (
    "@@ -1,2 +1,5 @@\n import db\n+one = 1\n+two = 2\n+three = 3\n context\n"
    "@@ -40,1 +44,2 @@\n x\n+y"
)


def fp(n: int) -> str:
    return f"ckfp1:{n:032x}"


def row(n: int, line: int = 2, text: str = "one = 1", **extra: Any) -> dict[str, Any]:
    return {
        "fingerprint": fp(n), "severity": "high", "status": "open", "change": "introduced",
        "path": "api/m.py", "start_line": line, "end_line": line, "anchors": [anchor(text)],
        "title": f"SQL injection {n}", "cwe": ["CWE-89"], "rule_id": "py.sqli",
        "impact": "An attacker reads the table.", "remediation": "Bind the value.", **extra,
    }  # fmt: skip


def report(*rows: dict[str, Any], **extra: Any) -> PullReport:
    base = {
        "repository": "o/r", "pull": 7, "head_sha": HEAD, "scan_id": SCAN, "compared": True,
        "whole": True, "fail_on": "high", "detail": "full", "privacy_level": "L2",
        "payloads_sent": 3, "payloads_blocked": 1, "ledger": "intact", "findings": list(rows),
    }  # fmt: skip
    return PullReport.model_validate({**base, **extra})


@pytest.fixture
def fake() -> FakeGitHub:
    github = FakeGitHub()
    github.pull = FakePullRequest(HEAD, {"api/m.py": PATCH})
    return github


def send(fake: FakeGitHub, data: PullReport, **options: Any) -> Any:
    if fake.pull is not None and "stay" not in options:
        fake.pull.head = data.head_sha
    options.pop("stay", None)
    return publish(
        data, fake.client(), **{"dry_run": False, "max_comments": 20, **options}
    )  # fmt: skip


def summary(fake: FakeGitHub) -> str:
    assert fake.pull is not None
    mine = [c["body"] for c in fake.pull.comments if c["viewerDidAuthor"]]
    assert len(mine) == 1
    return str(mine[0])


def test_the_first_push_comments_the_second_updates_and_a_fix_settles(fake: FakeGitHub) -> None:
    pull = fake.pull
    assert pull is not None
    first = send(fake, report(row(1), row(2, 3, "two = 2")))
    assert (first["created"], first["status"], first["gate"]) == (2, "complete", "failed")
    assert [thread["line"] for thread in pull.threads] == [2, 3]
    assert "| Introduced by this change | 2 |" in summary(fake)
    assert "3 payload(s) sent to a model and 1 blocked" in summary(fake)

    fake.log.clear()
    again = send(fake, report(row(1), row(2, 3, "two = 2")))
    assert (again["created"], again["updated"], again["summary"]) == (0, 0, "unchanged")
    assert [path for _, path in fake.writes()] == ["/repos/o/r/check-runs"]

    changed = row(1, severity="critical")
    second = send(fake, report(changed, head_sha=NEXT))
    assert (second["created"], second["updated"], second["settled"]) == (0, 1, 1)
    assert "[CRITICAL]" in pull.threads[0]["said"][0]["body"]
    assert not pull.threads[0]["isResolved"] and pull.threads[1]["isResolved"]
    assert f"No longer reported at commit `{NEXT[:12]}`" in pull.threads[1]["said"][-1]["body"]
    assert len(pull.threads[1]["said"]) == 2

    # The finding returns: the same thread is opened again, no new one.
    back = send(fake, report(changed, row(2, 3, "two = 2")))
    assert (back["created"], back["reopened"]) == (0, 1)
    assert not pull.threads[1]["isResolved"] and len(pull.threads) == 2
    # And it settles a second time.
    assert send(fake, report(changed))["settled"] == 1


def test_a_thread_of_someone_else_is_never_touched(fake: FakeGitHub) -> None:
    pull = fake.pull
    assert pull is not None
    forged = f"<!-- codekavach-fingerprint: {fp(1)} -->\nnothing to see"
    marker = f"<!-- codekavach-summary: {'0' * 16} -->"
    pull.post(forged, path="api/m.py", mine=False)
    pull.post("a question", path="api/m.py", mine=False)
    pull.post(marker, mine=False)
    done = send(fake, report(row(1)))
    assert (done["created"], done["updated"], done["settled"]) == (1, 0, 0)
    assert pull.threads[0]["said"][0]["body"] == forged and len(pull.threads[0]["said"]) == 1
    assert send(fake, report())["settled"] == 1
    assert [thread["isResolved"] for thread in pull.threads] == [False, False, True]


def test_the_marker_of_the_comment_is_the_one_that_is_read_back(fake: FakeGitHub) -> None:
    send(fake, report(row(1)))
    assert fake.pull is not None
    assert fp(1) in fake.pull.threads[0]["said"][0]["body"].splitlines()[0]


def test_a_thread_a_person_resolved_stays_resolved(fake: FakeGitHub) -> None:
    pull = fake.pull
    assert pull is not None
    send(fake, report(row(1)))
    pull.threads[0]["isResolved"] = True
    done = send(fake, report(row(1, severity="critical")))
    assert (done["created"], done["updated"], done["reopened"]) == (0, 0, 0)
    assert pull.threads[0]["isResolved"] and len(pull.threads[0]["said"]) == 1
    assert "its discussion was resolved" in summary(fake)


def test_only_what_the_change_caused_becomes_a_comment(fake: FakeGitHub) -> None:
    old: dict[str, Any] = {"change": "existing", "title": "", "impact": "", "remediation": ""}
    done = send(fake, report(row(1, **old), row(2, 3, "two = 2", change="exposed"),
                             row(3, status="suppressed")))  # fmt: skip
    assert done["created"] == 1
    assert "| Existed before this change (these do not count) | 1 |" in summary(fake)
    assert fake.pull is not None
    assert "did not alter these lines" in fake.pull.threads[0]["said"][0]["body"]


@pytest.mark.parametrize(
    ("after", "said"),
    [
        ({"status": "suppressed"}, "Suppressed at commit"),
        ({"change": "existing"}, "the base has this finding too"),
        ({"status": "false_positive"}, "Closed in CodeKavach"),
    ],
)
def test_the_reply_says_why_a_thread_is_settled(
    fake: FakeGitHub, after: dict[str, Any], said: str
) -> None:
    send(fake, report(row(1)))
    send(fake, report(row(1, **after)))
    assert fake.pull is not None
    assert said in fake.pull.threads[0]["said"][-1]["body"]


@pytest.mark.parametrize(
    "less", [{"whole": False}, {"directory": "web"}, {"whole": False, "failed_stages": ["parse"]}]
)
def test_a_scan_that_saw_less_settles_nothing(fake: FakeGitHub, less: dict[str, Any]) -> None:
    send(fake, report(row(1)))
    assert send(fake, report(**less))["settled"] == 0


def test_a_changed_file_that_nobody_could_read_fails_the_gate_in_the_summary(
    fake: FakeGitHub,
) -> None:
    send(fake, report(unread_files=1, fail_on="none"), checks=True)
    assert "1 source file(s) of this change could not be read or parsed" in summary(fake)
    assert "**Gate: failed.**" in summary(fake)


def test_the_summary_and_the_check_name_the_languages_without_rules(fake: FakeGitHub) -> None:
    send(fake, report(without_rules=[["Rust", 3], ["Objective-C", 1]]), checks=True)
    assert "no rules and no data-flow analysis for these files" in summary(fake)
    assert md_text("Rust (3), Objective-C (1)") in summary(fake)
    assert "Rust (3)" in fake.check_runs[-1]["output"]["summary"]
    with pytest.raises(ValidationError):  # the author of a pull request can write this file
        report(without_rules=[["Rust](https://example.invalid)", 3]])


def test_one_refused_comment_does_not_lose_the_others(fake: FakeGitHub) -> None:
    pull = fake.pull
    assert pull is not None
    pull.patches |= {f"api/{n}.py": PATCH for n in range(5)}
    pull.refuses = {"api/3.py"}
    done = send(fake, report(*(row(n + 1, path=f"api/{n}.py") for n in range(5))))
    assert done["created"] == 4 and len(pull.threads) == 4
    (annotation,) = fake.check_runs[-1]["output"]["annotations"]
    assert annotation["path"] == "api/3.py"
    assert "`api/3.py:2` | GitHub refused the comment" in summary(fake)


def test_a_finding_outside_the_diff_becomes_an_annotation_and_a_row(fake: FakeGitHub) -> None:
    done = send(fake, report(row(1, 30, "far = 1"), row(2, path="other.py")))
    assert done["created"] == 0 and fake.pull is not None and not fake.pull.threads
    assert len(fake.check_runs[-1]["output"]["annotations"]) == 2
    assert summary(fake).count("not on a line of the diff") == 2


def test_the_text_of_a_line_decides_where_the_comment_goes(fake: FakeGitHub) -> None:
    # Merged with its base, the change has the line at 12; the diff shows it at 4.
    send(fake, report(row(1, 12, "three = 3")))
    assert fake.pull is not None and fake.pull.threads[0]["line"] == 4


def test_a_finding_over_several_lines_marks_them_all(fake: FakeGitHub) -> None:
    span = row(1, 2, end_line=4, anchors=[anchor(t) for t in ("one = 1", "two = 2", "three = 3")])
    send(fake, report(span))
    assert fake.pull is not None
    assert (fake.pull.threads[0]["start"], fake.pull.threads[0]["line"]) == (2, 4)


def test_the_limit_keeps_the_most_severe(fake: FakeGitHub) -> None:
    rows = [row(1, severity="medium"), row(2, 3, "two = 2", severity="critical"), row(3)]
    send(fake, report(*rows), max_comments=1)
    assert fake.pull is not None
    (thread,) = fake.pull.threads
    assert "[CRITICAL]" in thread["said"][0]["body"]
    assert summary(fake).count("over the limit of comments") == 2
    # The open thread keeps its place: the limit is for the pull request and not for one run.
    assert send(fake, report(*rows), max_comments=1)["created"] == 0


def test_a_rate_limit_leaves_a_run_that_the_next_one_finishes(fake: FakeGitHub) -> None:
    pull = fake.pull
    assert pull is not None
    pull.refuses = {"no.py"}
    data = report(row(1), row(2, 3, "two = 2"), row(3, path="no.py", anchors=[]))
    pull.patches["no.py"] = PATCH
    fake.fail_after(2)  # the refused review and the first comment
    cut = send(fake, data)
    assert cut["status"] == "partial" and len(pull.threads) == 1 and not pull.comments
    fake.writes_left = None
    done = send(fake, data)
    assert done["status"] == "complete" and done["created"] == 1
    assert len(pull.threads) == 2 and summary(fake)


def test_a_token_that_may_not_resolve_still_answers(fake: FakeGitHub) -> None:
    pull = fake.pull
    assert pull is not None
    send(fake, report(row(1)))
    pull.can_resolve = False
    done = send(fake, report())
    assert done["status"] == "complete" and "could not be resolved" in " ".join(done["notes"])
    assert "No longer reported" in pull.threads[0]["said"][-1]["body"]
    assert send(fake, report())["settled"] == 0  # and does not repeat itself


def test_a_newer_commit_stops_the_run(fake: FakeGitHub) -> None:
    assert fake.pull is not None
    fake.pull.head = NEXT
    done = send(fake, report(row(1)), stay=True)
    assert done["status"] == "outdated" and fake.writes() == []


def test_a_dry_run_writes_nothing_and_says_what_it_would(fake: FakeGitHub) -> None:
    done = send(fake, report(row(1), row(2, 30, "far = 1")), dry_run=True)
    assert done["created"] == 1 and fake.writes() == []
    assert [item["action"] for item in done["items"]] == ["comment", "list"]


def test_hostile_text_stays_text(fake: FakeGitHub) -> None:
    hostile = "@octocat <img src=x> [a](https://e.example) ```\n<!-- codekavach-summary: x --> #12"
    listed = row(2, 30, "far = 1", title=f"{hostile} | x", path="a`|b.py")
    send(fake, report(row(1, title=hostile, impact=hostile, rule_id="`@octocat`"), listed))
    assert fake.pull is not None
    for text in (fake.pull.threads[0]["said"][0]["body"], summary(fake)):
        outside_code = "".join(text.replace("\\`", "").split("`")[::2])
        assert "<img" not in text and "](https" not in text and "@octocat" not in outside_code
        assert text.count("<!--") == 1 and "suggestion" not in text


def test_a_text_the_guard_refuses_is_withheld_but_counts(fake: FakeGitHub) -> None:
    done = send(fake, report(row(1, impact="uses projectzephyr")), protected=["projectzephyr"])
    assert done["withheld"] == {"guard_protected_term": 1} and done["gate"] == "failed"
    assert fake.pull is not None and not fake.pull.threads
    assert fake.check_runs[-1]["conclusion"] == "failure"
    assert "guard_protected_term" in summary(fake) and "projectzephyr" not in summary(fake)


def test_minimal_detail_leaves_out_impact_and_remediation(fake: FakeGitHub) -> None:
    send(fake, report(row(1), detail="minimal"))
    assert fake.pull is not None
    body = fake.pull.threads[0]["said"][0]["body"]
    assert "attacker" not in body and "Bind" not in body and "CWE-89" in body


def test_a_broken_ledger_is_said_and_no_number_is_claimed(fake: FakeGitHub) -> None:
    send(fake, report(ledger="broken", payloads_sent=0, payloads_blocked=0))
    assert "did not pass its check" in summary(fake) and "0 payload" not in summary(fake)


def test_the_report_of_a_fork_is_published_as_a_hint(fake: FakeGitHub) -> None:
    send(fake, report(), trusted=False)
    assert fake.check_runs[-1]["conclusion"] == "neutral"
    assert "a pull request can alter that run" in summary(fake)


def test_two_directories_have_a_summary_each(fake: FakeGitHub) -> None:
    send(fake, report(directory="api"))
    send(fake, report(directory="web"))
    send(fake, report(directory="api"))
    assert fake.pull is not None and len(fake.pull.comments) == 2


def test_the_new_side_of_a_patch() -> None:
    assert new_side("@@ -1,3 +1,3 @@ def f():\n a\n-b\n+c\n d\n\\ No newline at end of file") == {
        1: "a", 2: "c", 3: "d",
    }  # fmt: skip
    assert new_side("") == {}


# -- the report file, which whoever opened the pull request controls ------------------------


def test_a_report_file_survives_the_round_trip(tmp_path: Path) -> None:
    file = tmp_path / "r.json"
    data = report(row(1))
    file.write_text(dump(data))
    assert read_report(file, repository="O/r", head_sha=HEAD) == data


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"repository": "x/y"}, "another repository"),
        ({"head_sha": NEXT}, "another commit"),
        ({"extra": 1}, "form of a report"),
        ({"schema_version": 2}, "form of a report"),
        ({"scan_id": "@octocat"}, "form of a report"),
        ({"failed_stages": ["x" * 101]}, "form of a report"),
        ({"findings": [row(1, path="../../etc/passwd")]}, "form of a report"),
        ({"findings": [row(1, title="x" * 301)]}, "form of a report"),
        ({"findings": [row(1, end_line=1)]}, "form of a report"),
        ({"findings": [row(1, fingerprint="@octocat")]}, "form of a report"),
    ],
)
def test_a_report_that_is_not_what_it_should_be_is_refused(
    tmp_path: Path, change: dict[str, Any], message: str
) -> None:
    file = tmp_path / "r.json"
    file.write_text(json.dumps({**report().model_dump(mode="json"), **change}))
    with pytest.raises(ReportRefused, match=message) as caught:
        read_report(file, repository="o/r", head_sha=HEAD)
    assert "octocat" not in str(caught.value)


def test_a_report_that_is_too_large_or_too_deep_is_refused(tmp_path: Path) -> None:
    file = tmp_path / "r.json"
    file.write_bytes(b" " * (MAX_REPORT_BYTES + 1))
    with pytest.raises(ReportRefused, match="larger than"):
        read_report(file, repository="o/r", head_sha=HEAD)
    file.write_text("[" * 200_000)
    with pytest.raises(ReportRefused, match="form of a report"):
        read_report(file, repository="o/r", head_sha=HEAD)


# -- the back end ---------------------------------------------------------------------------


def settings(**github: Any) -> Settings:
    return Settings.model_validate({"integrations": {"github": {"enabled": True, **github}}})


def back_end(fake: FakeGitHub, file: Path, config: Settings, **options: Any) -> Any:
    return run_pull_request(
        settings=config, target=file.parent, scan="latest", repo="o/r", pull=None, commit=HEAD,
        client=fake.client(), report_file=file, **{"dry_run": False, **options},
    )  # fmt: skip


@pytest.fixture
def file(tmp_path: Path) -> Path:
    path = tmp_path / "r.json"
    path.write_text(dump(report(row(1))))
    return path


def test_a_public_repository_gets_nothing_without_the_acknowledgement(file: Path) -> None:
    fake = FakeGitHub(visibility="public")
    fake.pull = FakePullRequest(HEAD, {"api/m.py": PATCH})
    done = back_end(fake, file, settings())
    assert done["status"] == "refused" and fake.writes() == []
    back_end(fake, file, settings(public_repo_ack=True))
    body = fake.pull.threads[0]["said"][0]["body"]
    assert "attacker" not in body  # minimal, although the report holds more
    back_end(fake, file, settings(public_repo_ack=True, review_detail="full"))
    assert "attacker" in fake.pull.threads[0]["said"][0]["body"]


def test_checks_only_when_they_are_wanted(fake: FakeGitHub, file: Path) -> None:
    back_end(fake, file, settings())
    assert fake.check_runs == []
    back_end(fake, file, settings(checks=True, repository="o/r"))
    assert fake.check_runs[-1]["conclusion"] == "neutral"


def test_a_gate_rule_decides_what_the_pull_request_shows(fake: FakeGitHub) -> None:
    watched, shown = row(1, mode="monitor"), row(2, line=3, text="two = 2", mode="comment")
    send(fake, report(watched, shown), checks=True)
    assert fake.pull is not None
    (thread,) = fake.pull.threads
    assert "SQL injection 2" in thread["said"][0]["body"]
    assert "1 open finding(s) are only monitored" in summary(fake)
    assert fake.check_runs[-1]["conclusion"] == "success"  # both are high, and neither blocks
    assert "1 of them are only monitored" in json.dumps(fake.check_runs[-1])
    assert "SQL injection 1" not in json.dumps([fake.check_runs[-1], summary(fake)])

    send(fake, report(row(1, severity="low", mode="block"), head_sha=NEXT), checks=True)
    assert fake.check_runs[-1]["conclusion"] == "failure"
    assert "blocked by a gate rule" in summary(fake)


def test_a_ledger_condition_that_is_not_met_fails_the_check(fake: FakeGitHub) -> None:
    send(fake, report(failed_checks=["the ledger is gone"], fail_on="none"), checks=True)
    assert fake.check_runs[-1]["conclusion"] == "failure"
    assert "the ledger is gone" in summary(fake)


def test_a_switched_off_integration_writes_nothing(fake: FakeGitHub, file: Path) -> None:
    with pytest.raises(UsageError, match="switched off"):
        back_end(fake, file, settings(enabled=False))
    done = back_end(fake, file, settings(enabled=False), dry_run=True)
    assert done["created"] == 1 and fake.log == []


def test_a_tampered_file_is_a_usage_error(fake: FakeGitHub, file: Path) -> None:
    file.write_text(file.read_text().replace(HEAD, NEXT))
    with pytest.raises(UsageError, match="another commit"):
        back_end(fake, file, settings())
    assert fake.writes() == []


# -- from the scan of a change to the pull request ------------------------------------------

OLD = "import os\n\n\ndef old(name):\n    os.system('ls ' + name)\n"
NEW = "\n\ndef new(host):\n    os.system('ping ' + host)\n"
CLEAN = {"CODEKAVACH_LLM__ENABLED": "false", "GITHUB_TOKEN": "", "GH_TOKEN": ""}


def git(root: Path, *args: str) -> str:
    who = ("-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false")
    done = subprocess.run(["git", *who, *args], cwd=root, check=True, capture_output=True)  # noqa: S607
    return done.stdout.decode()


def command(root: Path, *args: str) -> CliResult:
    return run_cli([*args], cwd=root, home=root.parent / "home", env=CLEAN)


@pytest.fixture(scope="module")
def change(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, str]:
    """A repository checked out as GitHub does for a pull request: at the merge with its base.

    The base got three more lines at the top of the file, so the merge has every line of the change
    three lines further down than the pull request shows it.
    """
    root = tmp_path_factory.mktemp("pull") / "repo"
    (root / "api").mkdir(parents=True)
    file = root / "api/app.py"
    git(root, "init", "-q", "-b", "main")
    file.write_text(OLD)
    git(root, "add", ".")
    git(root, "commit", "-qm", "base")
    git(root, "checkout", "-qb", "topic")
    file.write_text(OLD + NEW)
    git(root, "commit", "-qam", "change")
    head = git(root, "rev-parse", "HEAD").strip()
    git(root, "checkout", "-q", "main")
    file.write_text("# one\n# two\n# three\n" + OLD)
    git(root, "commit", "-qam", "meanwhile")
    git(root, "merge", "-q", "--no-edit", "topic")
    done = command(
        root, "scan", "api", "--offline", "--fail-on", "none", "--diff-since", "HEAD^1", "--json"
    )
    assert done.exit_code == 0, done.stderr
    return root, head


def test_a_change_goes_from_its_scan_through_the_file_to_its_line(
    change: tuple[Path, str], tmp_path: Path
) -> None:
    root, head = change
    file = tmp_path / "report.json"
    wrote = command(root, "sync", "pull-request", "api", "--repo", "o/r", "--pull", "7",
                    "--commit", head, "--export", str(file), "--json")  # fmt: skip
    assert wrote.exit_code == 0, wrote.stderr
    assert wrote.json["data"]["status"] == "exported"
    text = file.read_text()
    assert "os.system" not in text  # no line of code, only hashes of them
    fake = FakeGitHub()
    patch = git(root, "diff", "HEAD~1^1...topic", "--", "api/app.py")
    fake.pull = FakePullRequest(head, {"api/app.py": patch})
    done = run_pull_request(
        settings=settings(), target=tmp_path, scan="latest", repo="o/r", pull=None, commit=head,
        dry_run=False, client=fake.client(), report_file=file,
    )  # fmt: skip
    assert done["status"] == "complete" and done["created"] == 1
    (thread,) = fake.pull.threads
    assert (thread["path"], thread["line"]) == ("api/app.py", 9)
    assert "of `api`" in summary(fake) and "| Existed before this change" in summary(fake)
    assert "0 payload(s) sent" in summary(fake)


def test_the_command_previews_without_contacting_github(change: tuple[Path, str]) -> None:
    root, head = change
    shown = command(root, "sync", "pull-request", "api", "--repo", "o/r", "--pull", "7",
                    "--commit", head)  # fmt: skip
    assert shown.exit_code == 0, shown.stderr
    assert "dry run" in shown.stdout and "api/app.py:12" in shown.stdout
    assert "GitHub was not read" in shown.stdout


@pytest.mark.parametrize(
    ("args", "code"),
    [
        (["--commit", "abc", "--pull", "7"], "bad_commit"),
        (["--commit", HEAD], "pull_missing"),
        (["--commit", HEAD, "--pull", "7", "--from", "x"], "conflicting_options"),
        (["--commit", HEAD, "--from", "absent.json"], "report_refused"),
        (["--commit", HEAD, "--pull", "7", "--apply"], "github_disabled"),
        (["--commit", HEAD, "--pull", "7", "--apply", "--offline"], "offline_network_conflict"),
    ],
)
def test_the_command_refuses_what_makes_no_sense(
    change: tuple[Path, str], args: list[str], code: str
) -> None:
    offline = ["--offline"] if "--offline" in args else []
    rest = [arg for arg in args if arg != "--offline"]
    done = command(change[0], *offline, "sync", "pull-request", "--repo", "o/r", *rest, "--json")
    assert done.exit_code == 2 and code in done.stdout + done.stderr
