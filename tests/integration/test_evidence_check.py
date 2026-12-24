"""What a model's answer rests on is tested in the scan itself, on this machine only (#247)."""

import hashlib
import re
import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from codekavach.core.models.check import EvidenceCheck
from codekavach.core.models.finding import Finding
from codekavach.report.model.build import build_report_document
from codekavach.report.render.html import render_html
from codekavach.report.render.markdown import build_markdown
from codekavach.report.render.sarif import build_sarif
from codekavach.server.insights import remediation_example
from tests.support.context_scan import (
    STAGES,
    ContextScan,
    ScriptedProvider,
    code_of,
    line_with,
    scan_with,
    verdict,
    write_project,
)
from tests.support.two_models import HOSTED, HOUSE, Model, TwoModels

VERIFIED = (*STAGES[:3], "analyse-taint", *STAGES[3:-1], "verify", STAGES[-1])
UNVERIFIED = tuple(name for name in VERIFIED if name != "verify")
PROJECT: dict[str, str] = {
    "app/views.py": """\
import shlex
import subprocess

from flask import request


def archive_ledger(audit_log):
    folder = request.args["folder"]
    quoted = shlex.quote(folder)
    audit_log.append(quoted)
    subprocess.run("tar cf ledger.tar " + folder, shell=True)
""",
}
GOOD = 'subprocess.run("tar cf x " + shlex.quote(VALUE), shell=True)'
PROTECTED = PROJECT["app/views.py"].replace('ledger.tar " + folder', 'ledger.tar " + quoted')


@pytest.fixture(autouse=True)
def no_sockets(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("a socket was opened")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    yield


def tree_of(root: Path) -> dict[str, str]:
    return {
        str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file() and ".codekavach" not in path.parts
    }


def scan(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    answer: Any,
    *,
    source: str = PROJECT["app/views.py"],
    stages: tuple[str, ...] = VERIFIED,
) -> ContextScan:
    root = write_project(tmp_path, {"app/__init__.py": "", "app/views.py": source})
    return scan_with(
        monkeypatch,
        root,
        ScriptedProvider(script=[answer]),
        {
            "llm": {"tasks": ["triage"], "verify": "off"},
            # the whole function is shown, so a model can also name what is not on the path
            "privacy": {"slice": {"default_strategy": "enclosing_function"}},
        },
        stages=stages,
    )


def dismissal(name: str, needle: str) -> Any:
    def answer(prompt: str) -> dict[str, Any]:
        line = line_with(prompt, needle)
        said = {"sanitiser": name, "sanitiser_line": line}
        return {**verdict(False, confidence="high", cited=[line]), **said}

    return answer


def check_of(finding: Finding) -> EvidenceCheck:
    (review,) = finding.provenance.llm_reviews
    assert review.check is not None
    return review.check


@pytest.mark.parametrize(
    ("name", "needle", "problem"),
    [
        ("shlex.quote", "shlex.quote(", "sanitiser_off_path"),
        ("escape_shell", "subprocess.run(", "sanitiser_not_found"),
        ("fn_77", "subprocess.run(", "sanitiser_not_found"),
    ],
)
def test_a_dismissal_without_support_leaves_the_rank_and_asks_for_a_person(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: str, needle: str, problem: str
) -> None:
    alone = scan(
        monkeypatch, tmp_path / "alone", dismissal(name, needle), stages=(*VERIFIED[:5], "rate")
    ).finding()
    done = scan(monkeypatch, tmp_path / "checked", dismissal(name, needle))
    finding = done.finding()
    assert (finding.confidence, finding.risk) == (alone.confidence, alone.risk)
    assert finding.provenance.llm_reviews[0].abstained and finding.status.value == "open"
    check = check_of(finding)
    assert check.problem == problem and check.dismissal_set_aside
    document = build_report_document(done.outcome.scan, [finding], done.settings)
    html, markdown = render_html(document), build_markdown(document)
    sarif = build_sarif(document)
    for text in (html, markdown):
        assert "Undecided, needs human review" in text and "Needs review: the model" in text
    properties = sarif["runs"][0]["results"][0]["properties"]
    assert properties["llm_rationale"] == "unsupported"
    assert "keeps its rank" in properties["llm_evidence"]


def test_a_dismissal_with_a_sanitiser_on_the_path_is_accepted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    done = scan(monkeypatch, tmp_path, dismissal("shlex.quote", "shlex.quote("), source=PROTECTED)
    finding = done.finding()
    (review,) = finding.provenance.llm_reviews
    assert review.is_vulnerable is False and finding.confidence is not None
    check = check_of(finding)
    assert (check.rationale, check.problem) == ("supported", None)
    assert check.sanitiser == "shlex.quote"
    assert check.sanitiser_location is not None and check.sanitiser_location.start_line == 9


def fixed_with(template: str) -> Any:
    """A confirmation whose example uses the stand-ins of the prompt it answers."""

    def answer(prompt: str) -> dict[str, Any]:
        code = code_of(prompt)
        call = re.search(r"\+ (\w+), shell=True", code)
        assert call is not None
        line = line_with(prompt, "shell=True")
        return {
            "explanation": "The value reaches the shell.",
            "is_vulnerable": True,
            "confidence": "high",
            "cwe": [78],
            "cited_lines": [line],
            "needs_context": [],
            "severity": "high",
            "impact": "Commands run.",
            "exploit_scenario": "",
            "remediation": "Pass a list of arguments.",
            "secure_example": template.replace("VALUE", call[1]),
            "secure_example_language": "python",
        }

    return answer


def combined(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, template: str) -> ContextScan:
    root = write_project(tmp_path, {"app/__init__.py": "", **PROJECT})
    return scan_with(
        monkeypatch,
        root,
        ScriptedProvider(script=[fixed_with(template)]),
        {
            "llm": {
                "tasks": ["triage", "explain", "remediate"],
                "verify": "off",
                "review_mode": "combined",
            }
        },
        stages=VERIFIED,
    )


def test_an_example_with_the_same_flaw_is_hidden_and_a_good_one_is_labelled(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    bad = combined(monkeypatch, tmp_path / "bad", 'subprocess.run(f"tar cf x {VALUE}", shell=True)')
    finding = bad.finding()
    assert check_of(finding).example == "still_present"
    assert "tar cf x" not in finding.model_dump_json()
    assert finding.remediation.startswith("Pass a list of arguments.")
    good = combined(monkeypatch, tmp_path / "good", GOOD)
    finding = good.finding()
    assert check_of(finding).example == "no_longer_fires"
    shown = remediation_example(finding.remediation)
    assert shown == {"language": "python", "code": GOOD.replace("VALUE", "folder")}
    assert "the same rule no longer fires on this example" in finding.remediation


def test_the_check_adds_no_request_no_ledger_entry_and_touches_no_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    answer = dismissal("shlex.quote", "shlex.quote(")
    without = scan(monkeypatch, tmp_path / "without", answer, stages=UNVERIFIED)
    before = tree_of(tmp_path / "without" / "project")
    checked = scan(monkeypatch, tmp_path / "with", answer)
    assert len(checked.ledger()) == len(without.ledger())
    assert [entry.outcome for entry in checked.ledger()] == [e.outcome for e in without.ledger()]
    assert checked.reader.verify_chain().ok
    assert tree_of(tmp_path / "with" / "project") == before
    assert before  # the comparison looked at something


def test_a_check_that_breaks_down_never_lets_a_dismissal_through(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def broken(*_: object) -> None:
        raise RuntimeError("synthetic")

    monkeypatch.setattr("codekavach.analysis.verify.stage._shown", broken)
    monkeypatch.setattr("codekavach.analysis.verify.code.ScanCode.file", broken)
    answer = dismissal("shlex.quote", "shlex.quote(")
    finding = scan(monkeypatch, tmp_path, answer, source=PROTECTED).finding()
    check = check_of(finding)
    assert check.problem == "check_failed" and check.dismissal_set_aside
    assert finding.provenance.llm_reviews[0].abstained


def test_a_stage_that_breaks_down_never_lets_a_dismissal_through(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def broken(*_: object) -> None:
        raise RuntimeError("synthetic")

    answer = dismissal("shlex.quote", "shlex.quote(")
    alone = scan(
        monkeypatch, tmp_path / "alone", answer, source=PROTECTED, stages=(*VERIFIED[:5], "rate")
    ).finding()
    monkeypatch.setattr("codekavach.analysis.verify.stage.VerifyStage.run", broken)
    done = scan(monkeypatch, tmp_path / "broken", answer, source=PROTECTED)
    finding = done.finding()
    assert "verify" in done.outcome.result.failed_stages()
    assert (finding.confidence, finding.risk) == (alone.confidence, alone.risk)
    check = check_of(finding)
    assert check.problem == "check_failed" and check.dismissal_set_aside


@pytest.mark.parametrize("inventing", [HOSTED, HOUSE])
def test_a_dismissal_of_several_models_needs_the_reason_of_each(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, inventing: str
) -> None:
    """Whichever answer is shown, no model may rest on a check that is not there."""

    def cites(confidence: str) -> Any:
        return lambda prompt: verdict(
            False, confidence=confidence, cited=[line_with(prompt, "execute(")]
        )

    def names(prompt: str) -> dict[str, Any]:
        said = dismissal("escape_sql", "execute(")(prompt)
        return {**said, "confidence": "medium"}  # the other answer is the one that is shown

    two = TwoModels.of(tmp_path, monkeypatch)
    judges = {"local_provider": None, "consensus_models": [HOUSE]}
    stages = (*STAGES[:-1], "verify", STAGES[-1])
    two.hosted, two.house = Model(HOSTED, cites("high")), Model(HOUSE, cites("high"))
    agreed = two.scan(judges, stages=stages).finding("shop/orders.py")
    assert agreed.provenance.llm_reviews[0].is_vulnerable is False
    assert not check_of(agreed).dismissal_set_aside
    setattr(two, "hosted" if inventing == HOSTED else "house", Model(inventing, names))
    finding = two.scan(judges, stages=stages).finding("shop/orders.py")
    check = check_of(finding)
    assert (check.problem, check.dismissal_set_aside) == ("sanitiser_not_found", True)
    assert finding.provenance.llm_reviews[0].abstained
