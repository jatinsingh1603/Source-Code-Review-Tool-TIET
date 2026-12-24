"""The access-control map in the reports: its words, its order, and where it is left out."""

import json
import zipfile
from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.core.models.access import AccessMap, Endpoint, RouteGuard
from codekavach.core.models.enums import Language
from codekavach.core.models.location import Location
from codekavach.report.model import build_report_document
from codekavach.report.model.access import MAX_PRINTED, AccessView
from codekavach.report.model.build import LedgerSummary
from codekavach.report.model.document import ReportDocument
from codekavach.report.render.html import render_html
from codekavach.report.render.registry import renderer_registry
from tests.support.factories import make_finding, make_scan


def endpoint(line: int, **more: object) -> Endpoint:
    given: dict[str, object] = {
        "method": "GET",
        "path": f"/crates/{line}",
        "handler": "crates.show",
        "location": Location(path="shop/crates.py", start_line=line, end_line=line),
        "framework": "flask",
        "group": "shop/crates.py:app",
        "protection": "guarded",
        "guards": (RouteGuard(name="signed_in", kind="decorator", status="verified"),),
        "ownership": "checked",
    }
    return Endpoint.model_validate(given | more)


MAP = AccessMap(
    endpoints=(
        endpoint(3),
        endpoint(5, protection="public", guards=(), ownership="not_applicable", note="health"),
        endpoint(9, method="DELETE", protection="unguarded", guards=(), changes_state=True),
        endpoint(
            12,
            path="/<b>crates</b>",
            protection="unverified",
            guards=(RouteGuard(name="require_login", kind="router", status="unverified"),),
        ),
        endpoint(15, ownership="missing"),
    ),
    omitted=2,
)


def document(access: AccessMap = MAP) -> ReportDocument:
    ledger = LedgerSummary(access=access)
    return build_report_document(make_scan(), (make_finding(),), Settings(), ledger_summary=ledger)


def test_what_needs_attention_comes_first_and_is_said_in_words() -> None:
    view = document().access
    assert [row.line for row in view.rows] == [9, 12, 15, 3, 5]
    assert [row.attention for row in view.rows] == [True, True, True, False, False]
    assert view.rows[0].protection_label == "No guard found"
    assert view.rows[1].guards == ("require_login (router, not verified)",)
    assert view.rows[2].ownership_label == "No owner check found"
    assert view.rows[4].protection_label == "Public (health)"
    assert dict(view.totals) == {
        "Guarded": 2,
        "Guard not verified": 1,
        "Public": 1,
        "No guard found": 1,
        "No owner check found": 1,
    }


def test_the_page_has_the_map_escaped_and_with_its_own_letter() -> None:
    page = render_html(document())
    assert 'id="access-map"' in page and "shop/crates.py:9" in page
    assert "/<b>crates" not in page and "/&lt;b&gt;crates" in page
    assert "Access-control map</h3>" in page and "2 more routes are not printed here." in page
    letters = [page.split(f'id="{name}">')[1][0] for name in (
        "appendix-compliance", "appendix-access", "appendix-limitations",
    )]  # fmt: skip
    assert letters == ["C", "D", "E"]
    brief = Settings.model_validate({"reporting": {"profile": "executive"}})
    summary = LedgerSummary(access=MAP)
    short = build_report_document(make_scan(), (make_finding(),), brief, ledger_summary=summary)
    assert 'id="access-map"' not in render_html(short)
    without = render_html(document(AccessMap()))
    assert 'id="access-map"' not in without
    assert without.split('id="appendix-limitations">')[1][0] == "D"


def test_a_scan_with_a_language_the_analysis_cannot_read_says_so() -> None:
    def said(*languages: Language) -> list[str]:
        scan = make_scan(languages=languages)
        doc = build_report_document(scan, (make_finding(),), Settings())
        return [item.statement for item in doc.limitations if "Access-control" in item.statement]

    assert said(Language.PYTHON, Language.TYPESCRIPT, Language.HTML) == []
    (statement,) = said(Language.PYTHON, Language.JAVA, Language.GO)
    assert "in the Java, Go code of this scan" in statement


def test_a_long_map_is_cut_in_print_and_says_so() -> None:
    view = AccessView.of(AccessMap(endpoints=tuple(endpoint(n + 1) for n in range(500))))
    assert (len(view.rows), len(view.printed), view.not_printed) == (500, MAX_PRINTED, 100)


def test_a_credential_in_a_route_text_is_masked() -> None:
    key = "AKIAIOSFODNN7EXAMPLE"
    view = AccessView.of(AccessMap(endpoints=(endpoint(3, path=f"/hooks/{key}"),)))
    assert key not in view.rows[0].route and view.rows[0].route.startswith("/hooks/")


@pytest.mark.parametrize("fmt", ["docx", "xlsx"])
def test_the_office_reports_have_the_map(tmp_path: Path, fmt: str) -> None:
    pytest.importorskip("docx" if fmt == "docx" else "xlsxwriter")
    out = renderer_registry().get(fmt).render(document(), tmp_path / f"r.{fmt}")
    with zipfile.ZipFile(out) as archive:
        text = "".join(
            archive.read(name).decode("utf-8")
            for name in archive.namelist()
            if name.endswith(".xml")
        )
    assert "crates.show" in text and "No guard found" in text


@pytest.mark.parametrize("fmt", ["sarif", "json", "csv", "markdown"])
def test_the_formats_that_are_passed_on_do_not_have_it(tmp_path: Path, fmt: str) -> None:
    """They go to code scanning, pull requests and trackers; the map stays with the client."""
    out = renderer_registry().get(fmt).render(document(), tmp_path / f"r.{fmt}")
    text = out.read_text(encoding="utf-8")
    assert "crates.show" not in text and "require_login" not in text
    if fmt == "json":
        assert "access" not in json.loads(text)
