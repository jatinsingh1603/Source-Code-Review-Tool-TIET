"""Every format shows only the selected frameworks, and a draft overlay without clause ids."""

import json
import re
import zipfile
from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.config.models.reporting import ComplianceFramework
from codekavach.core.models.finding import Finding
from codekavach.core.models.taxonomy import TaxonomyRef
from codekavach.report.model import build_report_document
from codekavach.report.model.compliance import DEFAULT_FRAMEWORKS, shown_clauses
from codekavach.report.model.document import ReportDocument
from codekavach.report.render import renderer_registry
from codekavach.report.render.base import render_document
from codekavach.risk.taxonomy.loader import load_knowledge_base
from codekavach.risk.taxonomy.mapper import StandardsAnnotator
from codekavach.server.db.models import FindingRow, utcnow
from codekavach.server.reports import render as render_on_server
from codekavach.server.results import finding_columns, finding_detail, shown_frameworks
from tests.support.factories import make_finding, make_scan

FORMATS = ("html", "docx", "csv", "json", "xlsx", "markdown", "sarif")
DRAFTS = ("rbi", "rbi-itgrca", "sebi", "cert-in")
INDIA = re.compile(r"\bRBI\b|\bSEBI\b|CERT-In|Annex 1|\bDE\.CM\b|\bID\.RA\b")


def logged_secret() -> Finding:
    """A log finding, which maps to every framework of the tables."""
    base = load_knowledge_base()
    assert base is not None
    notes = StandardsAnnotator(base).annotations((532,))
    assert set(DRAFTS) <= {ref.scheme for ref in notes.compliance}
    return make_finding(
        cwe=(532,), owasp=notes.owasp, taxonomy=notes.taxonomy, compliance=notes.compliance
    )


def document(*selected: str) -> ReportDocument:
    reporting = {"reporting": {"compliance": list(selected)}} if selected else {}
    return build_report_document(
        make_scan(), [logged_secret()], Settings.model_validate(reporting), project_name="Ledger"
    )


def text_of(doc: ReportDocument, fmt: str, folder: Path) -> str:
    path = renderer_registry().get(fmt).render(doc, folder / f"report.{fmt}")
    if fmt in {"docx", "xlsx"}:
        with zipfile.ZipFile(path) as archive:
            return " ".join(
                archive.read(name).decode("utf-8")
                for name in archive.namelist()
                if name.endswith(".xml")
            )
    return Path(path).read_text(encoding="utf-8")


@pytest.mark.parametrize("fmt", FORMATS)
def test_an_overlay_that_was_not_selected_is_in_no_format(tmp_path: Path, fmt: str) -> None:
    found = INDIA.search(text_of(document(), fmt, tmp_path))
    assert found is None, found


@pytest.mark.parametrize("fmt", ["html", "docx", "csv", "json", "xlsx"])
def test_a_selected_draft_shows_its_title_and_no_clause_id(tmp_path: Path, fmt: str) -> None:
    text = text_of(document("pci-dss", "cert-in"), fmt, tmp_path)
    assert "(draft mapping)" in text
    assert "Logs of ICT systems are maintained securely" in text
    assert "Directions 2022 (iv)" not in text
    assert "ISO/IEC 27001 2022" not in text  # the label on a finding; the annex writes ":2022"


def test_a_draft_row_has_no_clause_in_the_view() -> None:
    items = document("rbi").views[0].compliance
    assert items
    assert all(item.clause is None for item in items)
    assert all(str(item.title).endswith("(draft mapping)") for item in items)
    assert len({item.title for item in items}) == len(items)


def test_no_framework_selected_shows_none() -> None:
    settings = Settings.model_validate({"reporting": {"compliance": []}})
    doc = build_report_document(make_scan(), [logged_secret()], settings)
    assert doc.views[0].compliance == ()


def test_a_finding_without_a_mapping_gets_the_one_of_its_weakness() -> None:
    doc = build_report_document(make_scan(), [make_finding(cwe=(415,), compliance=())], Settings())
    frameworks = {item.framework for item in doc.views[0].compliance}
    assert frameworks == {"PCI DSS 4.0.1", "ISO/IEC 27001 2022", "NIST SSDF 1.1"}


def test_the_dashboard_follows_the_same_selection() -> None:
    row = FindingRow(scan_id="scan", updated_at=utcnow(), **finding_columns(logged_secret()))
    for selected, keys in (
        (None, {"pci-dss", "iso27001", "nist-ssdf", "cwe-top25"}),
        (("sebi",), {"sebi"}),
    ):
        detail = finding_detail(row, None, selected)
        shown = {item["framework"] for item in detail["compliance"]}
        assert shown <= keys
        assert shown == set(shown_frameworks(row.data, selected))
        text = json.dumps([detail["compliance"], detail["raw"]["compliance"]])
        if selected is None:
            assert INDIA.search(text) is None
        else:
            assert "(draft mapping)" in text
            assert "DE.CM" not in text


def test_a_mapping_is_a_draft_when_the_tables_are_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("codekavach.report.model.compliance.load_knowledge_base", lambda: None)
    (clause,) = shown_clauses((TaxonomyRef(scheme="rbi", id="Annex 1: X", title="X"),), ("rbi",))
    assert clause.clause is None


def test_every_framework_with_a_table_can_be_selected() -> None:
    base = load_knowledge_base()
    assert base is not None
    names = {item.value for item in ComplianceFramework}
    own = {"owasp-top10", "owasp-asvs", "cwe-top25", "capec", "cwe-1400"}
    assert names == set(base.frameworks) | set(base.standards) | own
    drafts = {key for key, item in base.frameworks.items() if item.review == "draft"}
    assert drafts == set(base.frameworks) - {"pci-dss", "iso27001", "nist-ssdf"}
    assert set(DRAFTS) < drafts
    assert tuple(item.value for item in Settings().reporting.compliance) == DEFAULT_FRAMEWORKS


@pytest.mark.parametrize("fmt", ["html", "docx", "annex"])
def test_the_annex_names_no_framework_when_none_is_selected(tmp_path: Path, fmt: str) -> None:
    settings = Settings.model_validate({"reporting": {"compliance": []}})
    doc = build_report_document(make_scan(), [logged_secret()], settings)
    renderer = renderer_registry().get(fmt)
    target = tmp_path / f"report.{renderer.extension}"
    path = render_document(renderer, doc, target, settings.reporting)
    if fmt == "docx":
        with zipfile.ZipFile(path) as archive:
            text = archive.read("word/document.xml").decode("utf-8")
    else:
        text = path.read_text(encoding="utf-8")
    assert "No compliance framework is selected for this report." in text
    assert "PCI DSS" not in text
    assert "ISO/IEC 27001" not in text


def test_a_report_of_the_server_has_the_annex_of_the_selection(tmp_path: Path) -> None:
    settings = Settings.model_validate({"reporting": {"compliance": ["sebi"]}})
    scan = make_scan()
    (tmp_path / "scan").mkdir()
    scan_json = tmp_path / "scan" / "scan.json"
    scan_json.write_text(scan.model_dump_json(), encoding="utf-8")
    for fmt in ("html", "compliance"):
        path = render_on_server(
            fmt,
            scan_json=scan_json,
            state_dir=tmp_path / "state",
            findings=[logged_secret()],
            settings=settings,
            out_dir=tmp_path / "reports",
            zero_leak=None,
            stem="report",
        )
        frameworks = re.findall(r'data-framework="([^"]+)"', path.read_text(encoding="utf-8"))
        assert frameworks == ["sebi"], fmt
