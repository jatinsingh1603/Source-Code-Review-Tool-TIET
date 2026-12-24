"""Every document format carries the sections of the report profile, and no others (E30-01)."""

import re
from pathlib import Path

import pytest

from codekavach.report.model.document import ReportDocument
from codekavach.report.render.docx import build_docx
from codekavach.report.render.html import render_html
from codekavach.report.render.markdown import build_markdown
from codekavach.report.render.theme import DEFAULT_THEME
from tests.unit.report.model.test_profiles_and_hash import build

CHAPTERS = {
    "full": ["Executive summary", "Scope and approach", "Methodology", "Risk rating method",
             "Summary of findings", "Detailed findings", "Remediation roadmap",
             "Privacy attestation", "Appendices"],
    "lean": ["Executive summary", "Summary of findings", "Detailed findings", "Appendices"],
    "executive": ["Executive summary", "Summary of findings", "Remediation roadmap",
                  "Privacy attestation", "Appendices"],
    "compliance": ["Executive summary", "Scope and approach", "Methodology", "Risk rating method",
                   "Summary of findings", "Privacy attestation", "Appendices"],
}  # fmt: skip


def _document(profile: str) -> ReportDocument:
    """A document with an attestation, so that every chapter has something to show."""
    from codekavach.config import Settings  # noqa: PLC0415
    from codekavach.report.model.build import LedgerSummary, build_report_document  # noqa: PLC0415
    from tests.support.factories import make_finding, make_scan  # noqa: PLC0415

    return build_report_document(
        make_scan(provider="mock", model="mock-1"),
        (make_finding(),),
        Settings.model_validate({"reporting": {"profile": profile}}),
        LedgerSummary(),
    )


@pytest.mark.parametrize("profile", CHAPTERS)
def test_word_and_html_have_the_same_chapters(profile: str, tmp_path: Path) -> None:
    docx = pytest.importorskip("docx")
    doc = _document(profile)
    page = render_html(doc)
    titles = re.findall(r'<h2><span class="num">\d+</span>([^<]+)</h2>', page)
    assert titles == CHAPTERS[profile]
    build_docx(doc, tmp_path / "r.docx", DEFAULT_THEME)
    word = docx.Document(str(tmp_path / "r.docx"))
    headings = [p.text for p in word.paragraphs if p.style.name == "Heading 1"]
    numbered = [re.sub(r"^\d+ ", "", h) for h in headings]
    assert [h for h in numbered if h not in {"Document control", "Contents"}] == CHAPTERS[profile]
    numbers = [int(h.split(" ", 1)[0]) for h in headings if h[0].isdigit()]
    assert numbers == list(range(1, len(CHAPTERS[profile])))


@pytest.mark.parametrize("profile", ["executive", "compliance"])
def test_a_report_without_the_details_says_where_they_are(profile: str) -> None:
    doc = _document(profile)
    [view] = doc.views
    where = "are in the technical report"
    page, text = render_html(doc), build_markdown(doc)
    for output in (page, text):
        assert view.report_id in output and where in output
    assert f'href="#{view.report_id}"' not in page  # nothing to jump to
    assert "## Finding details" not in text and "Compliance annex" in render_html(
        _document("compliance")
    )
    assert "Compliance annex" not in render_html(_document("executive"))
    assert where not in render_html(build()) and where not in build_markdown(build())
    assert ("## Remediation roadmap" in text) is (profile == "executive")
