"""Time budgets of the report renderers and of the self-test (E13-03).

A report of 50 findings renders as HTML in under 5 s and as a PDF in under 20 s, and one of 500
findings (E31-02) as HTML in under 5 s within 12 MB and as a PDF in under 25 s; the whole self-test
runs in under 3 minutes on a CI runner. The budgets scale with ``CODEKAVACH_PERF_FACTOR`` and the
PDF case is skipped where WeasyPrint's system libraries are absent. Skipped with
``CODEKAVACH_SKIP_PERF=1``.
"""

import os
from pathlib import Path

import pytest

from codekavach.cli.selftest_runner import run_selftest
from codekavach.core.models.ids import new_finding_id
from codekavach.report.model.build import build_report_document
from codekavach.report.model.document import ReportDocument
from codekavach.report.render.html import HtmlRenderer
from codekavach.report.render.pdf import PdfRenderer, PdfUnavailableError
from tests.support.factories import make_finding, make_scan
from tests.support.kavachbank import FIXTURE_ROOT
from tests.support.perf import assert_within_budget, processor_seconds

pytestmark = [
    pytest.mark.perf,
    pytest.mark.skipif(
        os.environ.get("CODEKAVACH_SKIP_PERF") == "1", reason="CODEKAVACH_SKIP_PERF"
    ),
]
FINDINGS = 50
HTML_SECONDS = 5.0
PDF_SECONDS = 20.0
SELFTEST_SECONDS = 180.0


LARGE = 500
LARGE_HTML_SECONDS = 5.0
LARGE_PDF_SECONDS = 25.0
LARGE_HTML_BYTES = 12_000_000


def _document(count: int = FINDINGS) -> ReportDocument:
    findings = [make_finding(id=new_finding_id()) for _ in range(count)]
    return build_report_document(make_scan(), findings)


def test_fifty_findings_render_as_html_within_budget(tmp_path: Path) -> None:
    document = _document()
    started = processor_seconds()
    HtmlRenderer().render(document, tmp_path / "report.html")
    assert_within_budget(processor_seconds() - started, HTML_SECONDS, label="50-finding HTML")


def test_fifty_findings_render_as_pdf_within_budget(tmp_path: Path) -> None:
    document = _document()
    started = processor_seconds()
    try:
        PdfRenderer().render(document, tmp_path / "report.pdf")
    except PdfUnavailableError:
        pytest.skip("WeasyPrint or its system libraries are not installed")
    assert_within_budget(processor_seconds() - started, PDF_SECONDS, label="50-finding PDF")


def test_five_hundred_findings_stay_within_the_html_time_and_size_budget(tmp_path: Path) -> None:
    document = _document(LARGE)
    started = processor_seconds()
    out = HtmlRenderer().render(document, tmp_path / "report.html")
    assert_within_budget(
        processor_seconds() - started, LARGE_HTML_SECONDS, label="500-finding HTML"
    )
    assert out.stat().st_size < LARGE_HTML_BYTES


@pytest.mark.timeout(900)  # past the budget x factor, so that a slow run reports its figure
def test_five_hundred_findings_render_as_pdf_within_budget(tmp_path: Path) -> None:
    document = _document(LARGE)
    started = processor_seconds()
    try:
        PdfRenderer().render(document, tmp_path / "report.pdf")
    except PdfUnavailableError:
        pytest.skip("WeasyPrint or its system libraries are not installed")
    assert_within_budget(processor_seconds() - started, LARGE_PDF_SECONDS, label="500-finding PDF")


@pytest.mark.timeout(900)  # past the budget x factor, so that a slow run reports its figure
def test_the_selftest_runs_within_budget(tmp_path: Path) -> None:
    started = processor_seconds()
    run_selftest(str(FIXTURE_ROOT), tmp_path / "out")
    assert_within_budget(processor_seconds() - started, SELFTEST_SECONDS, label="the self-test")
