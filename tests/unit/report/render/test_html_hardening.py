"""HTML report hardening: bidi controls, external references, the size-cap ladder (E31-02)."""

import itertools
import re

import pytest

from codekavach.config import Settings
from codekavach.report.model import build_report_document
from codekavach.report.model.document import ReportDocument
from codekavach.report.render.base import RenderError
from codekavach.report.render.html import (
    SHEDDING,
    _template_source,
    render_html,
    render_within,
    visible_bidi,
)
from tests.support.factories import make_finding, make_scan


def document() -> ReportDocument:
    return build_report_document(make_scan(), (make_finding(),), Settings())


def test_a_bidi_override_in_a_title_is_shown_as_a_visible_token() -> None:
    doc = document()
    view = doc.views[0].model_copy(update={"title": "safe\u202ecode"})
    page = render_html(doc.model_copy(update={"views": (view,)}))
    assert "\u202e" not in page
    assert "safe[U+202E]code" in page
    assert visible_bidi("plain") == "plain" and visible_bidi(3) == 3


def test_the_page_has_no_external_reference_and_the_script_no_dynamic_code() -> None:
    page = render_html(document())
    assert "<link" not in page and not re.search(r"<script[^>]+src=", page)
    assert "url(http" not in page and 'src="http' not in page
    script = _template_source("html/report.js")
    for banned in ("innerHTML", "eval(", "Function(", "document.write"):
        assert banned not in script


def test_a_snippet_with_markup_is_literal_text() -> None:
    doc = document()
    evidence = doc.views[0].evidence
    assert evidence
    line = evidence[0].lines[0].model_copy(update={"text": "<script>alert(1)</script>"})
    patched = evidence[0].model_copy(update={"lines": (line, *evidence[0].lines[1:])})
    view = doc.views[0].model_copy(update={"evidence": (patched, *evidence[1:])})
    page = render_html(doc.model_copy(update={"views": (view,)}))
    assert "<script>alert(1)</script>" not in page
    plain = re.sub(r"<span[^>]*>|</span>", "", page)
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in plain


def test_over_the_cap_detail_is_shed_step_by_step_and_no_finding_is_dropped() -> None:
    doc = document()
    full = len(render_html(doc).encode("utf-8"))
    with pytest.raises(RenderError) as raised:
        render_within(doc, 1000)
    assert raised.value.reason_code == "output_too_large"
    page = render_within(doc, full)
    assert page == render_html(doc)
    trimmed = render_within(doc, full - 1)
    assert doc.views[0].report_id in trimmed
    assert "under its size cap" in trimmed
    assert len(SHEDDING) == 3


def test_every_table_header_has_a_scope_and_findings_are_open_without_script() -> None:
    page = render_html(document())
    headers = re.findall(r"<th(?=[ >])[^>]*>", page)
    assert headers and all('scope="' in header for header in headers)
    assert re.search(r'<details open class="finding', page)
    assert '<div class="toolbar" role="search" hidden>' in page


def test_heading_levels_never_skip() -> None:
    levels = [int(n) for n in re.findall(r"<h([1-6])[ >]", render_html(document()))]
    assert all(later - earlier <= 1 for earlier, later in itertools.pairwise(levels))
