"""Compliance annex: statuses, draft overlays, wording from the model and one row set (E31-04)."""

import json
import re
from pathlib import Path

import pytest
from markupsafe import escape

from codekavach.config import Settings
from codekavach.core.models.finding import Finding
from codekavach.core.models.ids import new_finding_id
from codekavach.core.models.taxonomy import TaxonomyRef
from codekavach.report.model import build_report_document
from codekavach.report.model.annex import (
    ANNEX_DISCLAIMER,
    DRAFT_NOTE,
    ComplianceAnnex,
    build_annex,
)
from codekavach.report.model.document import ReportDocument
from codekavach.report.model.scope import Coverage
from codekavach.report.render.annex import (
    ComplianceAnnexRenderer,
    annex_data,
    annex_for,
    annex_frameworks,
    render_annex_html,
)
from codekavach.report.render.bundle import ComplianceRenderer
from codekavach.report.render.html import render_html
from tests.support.factories import make_finding, make_location, make_scan
from tests.support.perf import assert_within_budget, measure

GOLDEN = Path(__file__).parent / "golden" / "annex.json"
FOUR = ("pci-dss", "rbi", "owasp-top10", "owasp-asvs")


def finding(path: str, cwe: int, *refs: TaxonomyRef) -> Finding:
    return make_finding(
        id=new_finding_id(),
        cwe=(cwe,),
        title=f"CWE-{cwe} in {path}",
        locations=(make_location(path=path, start_line=10, end_line=10),),
        owasp=(TaxonomyRef(scheme="owasp-top10", id="A03", title="Injection", version="2021"),),
        taxonomy=(TaxonomyRef(scheme="owasp-asvs", id="5.3.4", version="4.0.3", basis="derived"),),
        compliance=refs,
    )


def doc(*findings: Finding, **settings: object) -> ReportDocument:
    return build_report_document(
        make_scan(),
        list(findings),
        Settings.model_validate(settings) if settings else Settings(),
        project_name="KavachBank",
    )


def fixture() -> ReportDocument:
    pci = TaxonomyRef(scheme="pci-dss", id="6.2.4", version="4.0.1", basis="derived")
    aslc = TaxonomyRef(scheme="rbi", id="Annex 1: ASLC", version="2016", basis="derived")
    return doc(
        finding("services/api/accounts.py", 89, pci, aslc),
        finding("services/api/search.py", 89, pci),
    )


def rows_of(annex: ComplianceAnnex) -> list[tuple[str, str | None, str, tuple[str, ...]]]:
    return [(key, row.clause, row.status, row.report_ids) for key, row in annex.rows]


def test_golden_rows_across_four_frameworks() -> None:
    data = annex_data(build_annex(fixture(), FOUR))
    text = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if not GOLDEN.exists():  # pragma: no cover - first run writes the golden for review
        GOLDEN.parent.mkdir(parents=True, exist_ok=True)
        GOLDEN.write_text(text, encoding="utf-8")
        pytest.fail("golden written; review and commit it")
    assert text == GOLDEN.read_text(encoding="utf-8")


def test_statuses_cover_evidence_no_findings_and_not_assessed() -> None:
    annex = build_annex(fixture(), FOUR)
    by_key = {framework.key: framework for framework in annex.frameworks}
    pci = {row.clause: row for row in by_key["pci-dss"].rows}
    assert pci["6.2.4"].status == "evidence_provided"
    assert pci["6.2.4"].report_ids == ("CK-2026-001", "CK-2026-002")
    assert pci["6.2.3"].status == "no_findings"
    owasp = {row.clause: row for row in by_key["owasp-top10"].rows}
    assert owasp["A03:2021"].status == "evidence_provided"
    assert owasp["A01:2021"].status == "no_findings"
    asvs = by_key["owasp-asvs"].rows
    assert [(row.clause, row.status) for row in asvs] == [
        ("5.3.4", "evidence_provided"),
        (None, "not_assessed"),
    ]


def test_a_draft_overlay_shows_the_section_title_without_a_clause_number() -> None:
    rbi = build_annex(fixture(), ["rbi"]).frameworks[0]
    assert rbi.review == "draft"
    assert rbi.note == DRAFT_NOTE
    assert all(row.clause is None for row in rbi.rows)
    aslc = next(row for row in rbi.rows if row.title.startswith("Application Security Life"))
    assert aslc.status == "evidence_provided"
    assert aslc.report_ids == ("CK-2026-001",)


def test_every_row_names_its_mapping_table_and_version() -> None:
    for _key, row in build_annex(fixture(), FOUR).rows:
        assert row.mapping_table
        assert row.mapping_version


def test_a_framework_that_was_not_selected_shows_nothing() -> None:
    annex = build_annex(fixture(), ["pci-dss"])
    assert [framework.key for framework in annex.frameworks] == ["pci-dss"]
    page = render_annex_html(annex, fixture())
    assert 'data-framework="iso27001"' not in page
    assert "RBI" not in page


def test_with_no_file_analysed_nothing_is_called_no_findings() -> None:
    empty = fixture().evolve(coverage=Coverage())
    annex = build_annex(empty, ["pci-dss"])
    assert not annex.assessed
    assert {row.status for row in annex.frameworks[0].rows} == {
        "evidence_provided",
        "not_assessed",
    }


def test_the_disclaimer_comes_from_the_model_and_never_claims_compliance() -> None:
    annex = build_annex(fixture(), FOUR)
    assert annex.disclaimer == ANNEX_DISCLAIMER
    assert "does not state that the client complies" in ANNEX_DISCLAIMER
    template = (
        Path(__file__).parents[4] / "src/codekavach/report/templates/html/annex_section.html.j2"
    ).read_text(encoding="utf-8")
    assert "complies" not in template
    assert "{{ annex.disclaimer }}" in template


def _html_rows(page: str, framework: str) -> list[str]:
    table = page.split(f'data-framework="{framework}"', 1)[1].split("</table>", 1)[0]
    return re.findall(r'<tr data-status="([a-z_]+)">', table)


def test_the_report_section_and_the_standalone_annex_list_the_same_rows() -> None:
    document = fixture()
    annex = build_annex(document, FOUR)
    report = render_html(document, annex=annex)
    standalone = render_annex_html(annex, document)
    assert escape(ANNEX_DISCLAIMER) in report
    assert escape(ANNEX_DISCLAIMER) in standalone
    for framework in annex.frameworks:
        expected = [row.status for row in framework.rows]
        assert _html_rows(report, framework.key) == expected
        assert _html_rows(standalone, framework.key) == expected


def test_the_word_annex_lists_the_same_rows(tmp_path: Path) -> None:
    docx = pytest.importorskip("docx")
    document = fixture()
    out = ComplianceAnnexRenderer().render(
        document, tmp_path / "report.annex.docx", context={"frameworks": FOUR}
    )
    tables = docx.Document(str(out)).tables
    annex = build_annex(document, FOUR)
    assert len(tables) == len(annex.frameworks)
    for table, framework in zip(tables, annex.frameworks, strict=True):
        statuses = [row.cells[2].text for row in table.rows[1:]]
        assert statuses == [row.status_label for row in framework.rows]
    text = "\n".join(p.text for p in docx.Document(str(out)).paragraphs)
    assert ANNEX_DISCLAIMER in text


def test_the_renderer_writes_html_and_the_old_name_matches(tmp_path: Path) -> None:
    document = fixture()
    new = ComplianceAnnexRenderer().render(document, tmp_path / "report.annex.html")
    old = ComplianceRenderer().render(document, tmp_path / "report.compliance.html")
    assert new.read_text(encoding="utf-8") == old.read_text(encoding="utf-8")
    assert ComplianceAnnexRenderer.format == "annex"


def test_the_context_selects_frameworks_from_a_dict_or_the_settings() -> None:
    assert annex_frameworks(None) is None
    assert annex_frameworks({"frameworks": ["rbi"]}) == ("rbi",)
    reporting = Settings.model_validate(
        {"reporting": {"compliance": ["pci-dss"], "annex": {"frameworks": ["sebi"]}}}
    ).reporting
    assert annex_frameworks(reporting) == ("sebi",)
    assert annex_frameworks(Settings().reporting) == (
        "owasp-top10",
        "cwe-top25",
        "pci-dss",
        "iso27001",
        "nist-ssdf",
    )
    assert [f.key for f in annex_for(fixture(), {"frameworks": ["rbi"]}).frameworks] == ["rbi"]


def test_two_runs_build_identical_annexes() -> None:
    document = fixture()
    assert annex_data(build_annex(document, FOUR)) == annex_data(build_annex(document, FOUR))
    assert render_annex_html(build_annex(document), document) == render_annex_html(
        build_annex(document), document
    )


def test_hostile_titles_are_escaped() -> None:
    hostile = TaxonomyRef(scheme="capec", id="<script>alert(1)</script>", basis="official")
    document = doc(finding("a.py", 89, hostile))
    page = render_annex_html(build_annex(document, ["capec"]), document)
    assert "<script>alert" not in page
    assert "&lt;script&gt;" in page


def test_the_annex_of_500_findings_builds_within_its_budget() -> None:
    pci = TaxonomyRef(scheme="pci-dss", id="6.2.4", version="4.0.1")
    document = doc(*(finding(f"src/m{i}.py", 89, pci) for i in range(500)))
    elapsed = measure(lambda: build_annex(document), repeat=3)
    assert_within_budget(elapsed, 1.0, label="annex of 500 findings")
