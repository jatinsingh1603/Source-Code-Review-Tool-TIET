"""Discoveries near hotspots: their own report section and counter, never findings (E23-02)."""

from codekavach.config import Settings
from codekavach.core.models.check import EvidenceCheck
from codekavach.core.models.discovery import DiscoveryResults
from codekavach.core.models.finding import Finding, ModelDiscovery
from codekavach.core.models.location import Location
from codekavach.core.models.summary import ScanSummary
from codekavach.report.model import build_report_document
from codekavach.report.model.build import LedgerSummary
from codekavach.report.render.html import render_html
from codekavach.report.render.json import build_json
from codekavach.report.render.markdown import build_markdown
from tests.support.factories import make_finding, make_scan

SUGGESTION = ModelDiscovery(
    title="<b>Missing ownership check</b>",
    reason="The record id comes from the path.",
    cwe=639,
    location=Location(path="app/views.py", start_line=12, end_line=12),
)


def finding_with_discovery() -> Finding:
    plain = make_finding()
    review = plain.provenance.llm_reviews[0].model_copy(update={"discovered": (SUGGESTION,)})
    provenance = plain.provenance.model_copy(update={"llm_reviews": (review,)})
    return plain.model_copy(update={"provenance": provenance})


def test_a_discovery_is_listed_apart_and_the_findings_are_unchanged() -> None:
    finding = finding_with_discovery()
    doc = build_report_document(make_scan(), (finding,), Settings())
    plain = build_report_document(make_scan(), (make_finding(),), Settings())
    assert [view.report_id for view in doc.views] == [view.report_id for view in plain.views]
    assert len(doc.discoveries) == 1
    item = doc.discoveries[0]
    assert (item.near, item.cwe, item.path, item.line) == (
        doc.views[0].report_id,
        639,
        "app/views.py",
        12,
    )
    assert build_json(doc)["discoveries"][0]["title"] == item.title
    assert plain.discoveries == () and build_json(plain)["discoveries"] == []


def test_the_html_and_markdown_reports_show_the_section_and_escape_the_model_text() -> None:
    doc = build_report_document(make_scan(), (finding_with_discovery(),), Settings())
    html = render_html(doc)
    assert 'id="discoveries-table"' in html and "app/views.py:12" in html
    assert "<b>Missing" not in html and "&lt;b&gt;Missing" in html
    assert "Issues suggested by the model (unconfirmed)" in build_markdown(doc)
    assert 'id="discoveries-table"' not in render_html(
        build_report_document(make_scan(), (make_finding(),), Settings())
    )


def test_suggestions_that_failed_their_line_check_are_counted_not_listed() -> None:
    plain = make_finding()
    checked = plain.provenance.llm_reviews[0].model_copy(
        update={"check": EvidenceCheck(rationale="supported", discoveries_dropped=2)}
    )
    provenance = plain.provenance.model_copy(update={"llm_reviews": (checked,)})
    finding = plain.model_copy(update={"provenance": provenance})
    ledger = LedgerSummary(discovery=DiscoveryResults(planned=1, reviewed=1, dropped=1))
    doc = build_report_document(make_scan(), (finding,), Settings(), ledger)
    assert (doc.discoveries, doc.discoveries_dropped) == ((), 3)
    said = "3 further suggestions were left out"
    assert said in render_html(doc) and said in build_markdown(doc)
    assert build_json(doc)["discoveries_dropped"] == 3
    nothing = build_report_document(make_scan(), (make_finding(),), Settings())
    assert "left out: the line" not in render_html(nothing) + build_markdown(nothing)


def test_the_scan_summary_counts_discoveries_apart_from_findings() -> None:
    summary = ScanSummary.from_findings(
        (finding_with_discovery(), make_finding()),
        files_scanned=1,
        lines_scanned=10,
        candidates_total=2,
        candidates_reviewed_by_llm=2,
        egress=make_scan().summary.egress,  # type: ignore[union-attr]
        duration_seconds=1.0,
    )
    assert summary.discovered_by_model == 1 and summary.findings_total == 2
