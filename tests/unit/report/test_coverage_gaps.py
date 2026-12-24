"""Every report of a project says what was not analysed; an empty one must not look clean (E31)."""

import zipfile
from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.core.models.enums import Language, Severity
from codekavach.core.models.summary import EgressTotals, ScanSummary
from codekavach.report.model import build_report_document
from codekavach.report.model.document import ReportDocument
from codekavach.report.render.html import render_html
from codekavach.report.render.json import build_json
from codekavach.report.render.markdown import build_markdown
from codekavach.report.render.sarif import build_sarif
from codekavach.report.render.xlsx import XlsxRenderer
from tests.support.factories import make_finding, make_scan

SAID = "no rules and no data-flow analysis for these files"


def document(without: tuple[tuple[str, int], ...], *languages: Language) -> ReportDocument:
    summary = ScanSummary.from_findings(
        (),
        files_scanned=5,
        lines_scanned=50,
        candidates_total=0,
        candidates_reviewed_by_llm=0,
        egress=EgressTotals.empty(),
        duration_seconds=0.0,
        files_without_rules=without,
    )
    scan = make_scan().model_copy(update={"summary": summary, "languages": languages})
    return build_report_document(scan, (), Settings())


@pytest.fixture(scope="module")
def uncovered() -> ReportDocument:
    return document((("Rust", 3), ("Swift", 1)), Language.GO, Language.PHP, Language.YAML)


def test_the_executive_summary_says_so_next_to_no_findings(uncovered: ReportDocument) -> None:
    overview = uncovered.executive[0].paragraphs
    assert "identified no findings" in overview[1]
    assert SAID in overview[2] and "Rust (3), Swift (1)" in overview[2]


def test_the_summary_names_the_languages_scanned_and_not_those_with_findings(
    uncovered: ReportDocument,
) -> None:
    assert "50 lines of Go, PHP code" in uncovered.executive[0].paragraphs[0]


def test_every_format_that_can_hold_a_sentence_says_it(
    uncovered: ReportDocument, tmp_path: Path
) -> None:
    assert SAID in render_html(uncovered)
    assert any(SAID in item["statement"] for item in build_json(uncovered)["limitations"])
    markdown = build_markdown(uncovered)
    assert SAID in markdown.partition("## What this scan did not cover")[2]
    book = XlsxRenderer().render(uncovered, tmp_path / "r.xlsx")
    with zipfile.ZipFile(book) as parts:
        assert 'name="Limitations"' in parts.read("xl/workbook.xml").decode()
        assert SAID in parts.read("xl/sharedStrings.xml").decode()
    (invocation,) = build_sarif(uncovered)["runs"][0]["invocations"]
    notes = [note["message"]["text"] for note in invocation["toolExecutionNotifications"]]
    assert any(SAID in note for note in notes)


def test_a_scan_without_gaps_adds_no_section() -> None:
    covered = document((), Language.PYTHON)
    assert covered.coverage_gaps() == ()
    assert "did not cover" not in build_markdown(covered)
    assert SAID not in str(covered.executive)
    (invocation,) = build_sarif(covered)["runs"][0]["invocations"]
    assert invocation == {"executionSuccessful": True, "toolExecutionNotifications": []}


def test_a_minimum_severity_does_not_turn_findings_into_a_clean_report() -> None:
    finding = make_finding().model_copy(update={"severity": Severity.HIGH})
    settings = Settings.model_validate({"reporting": {"min_severity": "critical"}})
    report = build_report_document(make_scan(), (finding,), settings)
    assert report.views == () and report.facts is not None
    assert report.facts.total == 1 and report.facts.count("high") == 1
    everything = build_report_document(make_scan(), (finding,), Settings()).facts
    assert everything is not None and report.facts.posture == everything.posture
    overview = " ".join(report.executive[0].paragraphs)
    assert "identified one finding (1 high)" in overview and "no findings" not in overview
    said = "1 finding (1 high) is counted in this report but is not described in it"
    assert said in overview
    assert any(said in gap for gap in report.coverage_gaps())
    assert said in build_markdown(report) and said in render_html(report)
