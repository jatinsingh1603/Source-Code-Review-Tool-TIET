"""Every format says what a change did and what is suppressed or known (ADR-0029, ADR-0030)."""

import json
import re
import zipfile
from datetime import date
from html import unescape
from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.core.models import AggregateDecisions, ChangeSet, ChangeState, Finding
from codekavach.core.models.change import FindingDecision
from codekavach.core.models.enums import FindingStatus, Severity
from codekavach.core.models.gate import (
    AppliedDecision,
    DismissalReason,
    FindingGate,
    FindingMode,
)
from codekavach.report.model import build_report_document
from codekavach.report.model.build import LedgerSummary
from codekavach.report.model.document import ReportDocument
from codekavach.report.render.registry import renderer_registry
from tests.support.factories import make_finding, make_scan

WHY = "Only the backup host <b>may</b> call it"
BASE = ChangeSet(base="origin/main", kind="commit", commit="ab" * 20)


def finding(number: int, change: ChangeState | None, state: str | None = None) -> Finding:
    decision = None
    if state is not None:
        decision = FindingDecision.model_validate(
            {
                "state": state,
                "source": "baseline" if state == "known" else "file",
                "rule": "iac.*",
                "justification": "" if state == "known" else WHY,
                "approved_by": None if state == "known" else "Platform security",
                "expires": None if state == "known" else date(2999, 1, 31),
                "file": ".codekavach/suppressions.yaml",
                "line": None if state == "known" else 7,
                "reason": "added or altered by the change under review"
                if state == "proposed"
                else None,
            }
        )
    settled = decision is not None and decision.in_effect
    return make_finding(
        id=f"find_01ARYZ6S41{number:016d}",
        fingerprint=f"ckfp1:{number:032x}",
        title=f"Weakness {number}",
        severity=Severity.HIGH,
        change=change,
        decision=decision,
        status=FindingStatus.SUPPRESSED if settled else FindingStatus.OPEN,
    )


FINDINGS = (
    finding(1, ChangeState.INTRODUCED),
    finding(2, ChangeState.EXPOSED, "proposed"),
    finding(3, ChangeState.EXISTING, "suppressed"),
    finding(4, ChangeState.EXISTING, "known"),
)
PROBLEM = "An entry of .codekavach/suppressions.yaml (line 9) suppresses nothing: it names no rule."


def document(
    findings: tuple[Finding, ...] = FINDINGS,
    change: ChangeSet = BASE,
    settings: Settings | None = None,
) -> ReportDocument:
    ledger = LedgerSummary(
        change=change,
        decisions=AggregateDecisions(
            problems=(PROBLEM,),
            unjustified=(("src/a.py", 12),),
            baseline_file="/srv/accepted.json",
            baseline_from_operator=True,
        ),
    )
    return build_report_document(make_scan(), findings, settings or Settings(), ledger)


def text_of(path: Path) -> str:
    """The words of a rendered report, without its markup."""
    if path.suffix in {".xlsx", ".docx"}:
        with zipfile.ZipFile(path) as bundle:
            parts = [
                n for n in bundle.namelist() if n.endswith(("sharedStrings.xml", "document.xml"))
            ]
            raw = " ".join(bundle.read(name).decode("utf-8") for name in parts)
        return unescape(re.sub(r"<[^>]+>", "", raw.replace("</w:p>", " ").replace("</si>", " ")))
    raw = path.read_text(encoding="utf-8")
    if path.suffix == ".html":
        return " ".join(unescape(re.sub(r"<[^>]+>", " ", raw)).split())
    return raw


@pytest.mark.parametrize("name", ["html", "markdown", "json", "sarif", "csv", "xlsx", "docx"])
def test_every_format_says_who_why_and_until_when(tmp_path: Path, name: str) -> None:
    if name in {"xlsx", "docx"}:
        pytest.importorskip({"xlsx": "xlsxwriter", "docx": "docx"}[name])
    renderer = renderer_registry().get(name)
    out = renderer.render(document(), tmp_path / f"report.{renderer.extension}")
    said = text_of(out)
    for word in ("Only the backup host", "Platform security", "2999-01-31"):
        assert word in said, word
    if name == "csv":
        return  # one row per finding, no sentences
    assert "names no rule" in said and "src/a.py:12" in said
    assert "/srv/accepted.json" in said
    assert "This change tries to suppress one finding" in said


def test_the_document_says_what_the_change_did() -> None:
    doc = document()
    assert doc.change.sentence == (
        "Compared with origin/main (abababababab), this change introduced one finding and exposed "
        "one finding in code it did not touch. 2 findings existed before."
    )
    overview = doc.executive[0].text
    assert doc.change.sentence in overview
    assert "suppressed or known from the baseline" in overview
    assert "closed by the reviewers" not in overview
    # What is settled needs no action and is no headline.
    assert {i for item in doc.roadmap for i in item.report_ids} == {
        view.report_id for view in doc.views if view.status == "open"
    }
    headline = next(block for block in doc.executive if block.id == "key_findings")
    assert "Weakness 3" not in headline.text and "Weakness 1" in headline.text


def test_a_state_that_is_not_known_is_said(tmp_path: Path) -> None:
    doc = document((finding(1, ChangeState.UNKNOWN), finding(2, ChangeState.EXISTING)))
    assert "One finding could not be compared with the base" in doc.change.sentence
    log = renderer_registry().get("sarif").render(doc, tmp_path / "r.sarif")
    results = json.loads(log.read_text("utf-8"))["runs"][0]["results"]
    assert all("baselineState" not in result for result in results)
    assert {result["properties"]["change"] for result in results} == {"unknown", "existing"}


def test_sarif_suppresses_only_what_is_in_effect(tmp_path: Path) -> None:
    log = renderer_registry().get("sarif").render(document(), tmp_path / "r.sarif")
    results = json.loads(log.read_text("utf-8"))["runs"][0]["results"]
    by_title = {result["message"]["text"].rsplit(" ", 1)[1]: result for result in results}
    assert [by_title[n].get("baselineState") for n in "1234"] == [
        "new", "new", "unchanged", "unchanged"]  # fmt: skip
    assert "suppressions" not in by_title["1"] and "suppressions" not in by_title["2"]
    assert by_title["2"]["properties"]["decision"]["state"] == "proposed"
    (entry,) = by_title["3"]["suppressions"]
    assert entry["kind"] == "external" and entry["status"] == "accepted"
    assert entry["justification"] == f"{WHY} (approved by: Platform security; until: 2999-01-31)"
    assert by_title["4"]["suppressions"][0]["justification"].startswith("Recorded in the baseline")


def test_a_reader_of_the_summary_alone_sees_suppressed_findings_below_the_threshold() -> None:
    settings = Settings.model_validate({"reporting": {"min_severity": "critical"}})
    doc = document(settings=settings)
    assert doc.views == ()
    assert len(doc.settled.rows) == 3


def test_a_plain_scan_says_nothing_of_a_change(tmp_path: Path) -> None:
    doc = build_report_document(make_scan(), (make_finding(),), Settings())
    assert not doc.change.asked and not doc.settled.shown
    for name in ("html", "markdown"):
        out = renderer_registry().get(name).render(doc, tmp_path / f"plain.{name}")
        said = out.read_text("utf-8")
        assert "What this change did" not in said and "Suppressed and known" not in said


def test_client_words_are_escaped_and_secrets_in_them_masked(tmp_path: Path) -> None:
    out = renderer_registry().get("html").render(document(), tmp_path / "r.html")
    assert "<b>may</b>" not in out.read_text("utf-8")
    key = "AKIAIOSFODNN7EXAMPLE"  # the example key of the vendor's documentation
    decision = FINDINGS[2].decision
    assert decision is not None
    leaky = FINDINGS[2].model_copy(
        update={"decision": decision.model_copy(update={"justification": f"uses {key} only"})}
    )
    doc = document((leaky,), ChangeSet())
    assert key not in doc.settled.rows[0].decision.justification
    assert key not in json.dumps(doc.views[0].model_dump(mode="json"))


@pytest.mark.parametrize("name", ["html", "markdown", "json", "sarif", "csv", "xlsx", "docx"])
def test_every_format_keeps_a_monitored_finding_and_says_who_decided(
    tmp_path: Path, name: str
) -> None:
    if name in {"xlsx", "docx"}:
        pytest.importorskip({"xlsx": "xlsxwriter", "docx": "docx"}[name])
    decision = AppliedDecision(
        id="dec_0123456789ab", kind="rule", effect="lowered", reason=DismissalReason.WRONG_RULE,
        scope="rule iac.open in infra/**, for CWE-284", author="asha", approver="ravi",
        expires=date(2999, 1, 31),
    )  # fmt: skip
    gate = FindingGate(
        mode=FindingMode.MONITOR, source="threshold", before=FindingMode.COMMENT, decision=decision
    )
    lowered = finding(5, ChangeState.INTRODUCED).model_copy(update={"gate": gate})
    renderer = renderer_registry().get(name)
    out = renderer.render(document((*FINDINGS, lowered)), tmp_path / f"report.{renderer.extension}")
    said = text_of(out)
    for word in ("Weakness 5", "dec_0123456789ab", "asha", "ravi", "2999-01-31"):
        assert word in said, word
