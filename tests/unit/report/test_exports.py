"""Audit model, masking, exports, annex, delta and manifest (E30, E31)."""

import csv
import json
import re
import zipfile
from pathlib import Path

import jsonschema
import pytest

from codekavach.config import Settings
from codekavach.core.models.enums import FindingStatus, Language, Severity
from codekavach.core.models.evidence import Evidence
from codekavach.core.models.finding import Finding
from codekavach.core.models.ids import new_finding_id
from codekavach.core.models.text import RawCode
from codekavach.report.model import build_report_document
from codekavach.report.model.delta import DeltaCoverage, build_delta
from codekavach.report.model.document import ReportDocument
from codekavach.report.model.ids import ReportIdScheme, assign_report_ids
from codekavach.report.model.masking import mask_lines, mask_text
from codekavach.report.render import renderer_registry
from codekavach.report.render.bundle import verify_manifest, write_manifest
from codekavach.report.render.csv import CSV_COLUMNS
from codekavach.report.render.delta import render_delta_html
from codekavach.report.render.exports import build_markdown, build_sarif, safe_cell
from codekavach.report.render.html import render_html
from tests.support.factories import make_finding as _make_finding
from tests.support.factories import make_location, make_scan
from tests.support.perf import assert_within_budget, measure

SCHEMA = Path(__file__).parents[2] / "fixtures" / "sarif" / "sarif-schema-2.1.0.json"
AWS_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"
FORMATS = ("html", "sarif", "json", "csv", "markdown", "md", "xlsx", "docx", "compliance")


_COUNTER = iter(range(1, 10_000))


def make_finding(**overrides: object) -> Finding:
    """A sample finding with its own id and fingerprint."""
    number = next(_COUNTER)
    overrides.setdefault("id", new_finding_id())
    overrides.setdefault("fingerprint", f"ckfp1:{number:032x}")
    return _make_finding(**overrides)


def _unreviewed(**overrides: object) -> Finding:
    """A sample finding no model reviewed, so its own text is reported as is."""
    finding = make_finding(**overrides)
    return finding.evolve(provenance=finding.provenance.model_copy(update={"llm_reviews": ()}))


def _doc(*findings: object) -> ReportDocument:
    items = findings or (
        make_finding(severity=Severity.HIGH, title="SQL built from input", cwe=(89,)),
        make_finding(severity=Severity.LOW, title="Weak hash", cwe=(327,)),
    )
    return build_report_document(
        make_scan(provider="mock", model="mock-1"),
        items,  # type: ignore[arg-type]
        Settings(),
        project_name="KavachBank",
        prepared_for="Example Bank",
    )


def _secret_finding() -> object:
    location = make_location(start_line=2, end_line=2)
    source = RawCode(f'x = 1\naws_key = "{AWS_EXAMPLE}"\npassword = "hunter2-secret"\n')
    evidence = Evidence.from_source(source, location, language=Language.PYTHON)
    return make_finding(evidence=(evidence,), title="Hard-coded credential", cwe=(798,))


def test_docx_renders_xml_invalid_control_characters(tmp_path: Path) -> None:
    pytest.importorskip("docx")
    location = make_location(start_line=2, end_line=2)
    source = RawCode("x = 1\n\x0cq = run('\x1b[31m' + v)\x0b\ny = 2\n")
    evidence = Evidence.from_source(source, location, language=Language.PYTHON)
    doc = _doc(
        make_finding(evidence=(evidence,), title="Ctrl\x1b title", remediation="Fix\x0c now")
    )
    out = renderer_registry().get("docx").render(doc, tmp_path / "r.docx")
    with zipfile.ZipFile(out) as archive:
        body = archive.read("word/document.xml").decode("utf-8")
    assert "Ctrl\ufffd title" in body and "\ufffd[31m" in body
    assert not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", body)


def test_docx_contents_lists_the_sections_before_word_updates_it(tmp_path: Path) -> None:
    docx = pytest.importorskip("docx")
    out = renderer_registry().get("docx").render(_doc(), tmp_path / "r.docx")
    paragraphs = docx.Document(str(out)).paragraphs
    at = next(i for i, p in enumerate(paragraphs) if p.text == "Contents")
    contents = paragraphs[at + 1]
    assert 'TOC \\o "1-3"' in contents._p.xml
    assert contents.text.startswith("1 Executive summary\n2 Scope and approach")
    assert "Update Field" not in contents.text and "Contents" not in contents.text


def test_report_ids_are_stable_and_ordered() -> None:
    findings = [make_finding(severity=Severity.HIGH), make_finding(severity=Severity.LOW)]
    ids = assign_report_ids(findings, year=2026)
    assert sorted(ids.values()) == ["CK-2026-001", "CK-2026-002"]
    again = assign_report_ids(findings[::-1], year=2026, previous=ids)
    assert again == ids
    scheme = ReportIdScheme(prefix="ACME", width=4, round_component="R2")
    assert scheme.format(7, 2026) == "ACME-2026-R2-0007"


def test_the_document_has_every_audit_section() -> None:
    doc = _doc()
    assert doc.control is not None and doc.scope is not None
    assert [v.report_id for v in doc.views] == ["CK-2026-001", "CK-2026-002"]
    assert doc.executive and doc.roadmap and doc.limitations and doc.methodology.steps
    view = doc.views[0]
    assert view.description and view.impact and view.remediation_short_term
    assert view.compliance and view.references


def test_secrets_never_reach_any_format(tmp_path: Path) -> None:
    doc = _doc(_secret_finding())
    lines = [line.text for e in doc.views[0].evidence for line in e.lines]
    assert not any(AWS_EXAMPLE in line or "hunter2-secret" in line for line in lines)
    registry = renderer_registry()
    for fmt in FORMATS:
        renderer = registry.get(fmt)
        out = renderer.render(doc, tmp_path / f"r.{fmt}.{renderer.extension}")
        data = out.read_bytes()
        if out.suffix in {".xlsx", ".docx"}:
            with zipfile.ZipFile(out) as archive:
                data = b"".join(archive.read(name) for name in archive.namelist())
        assert AWS_EXAMPLE.encode() not in data, fmt
        assert b"hunter2-secret" not in data, fmt


def test_masking_keeps_a_prefix_and_counts() -> None:
    masked, count = mask_lines([f"key = '{AWS_EXAMPLE}'", "plain = 1"])
    assert count >= 1 and masked[0].startswith("key = 'AK") and masked[1] == "plain = 1"


@pytest.mark.parametrize(
    "line",
    [
        "x." * 20_000,
        "token" * 8_000 + " " * 8_000 + "!",
        "<SECRET" + ":" * 40_000,
        "password" + " " * 40_000 + "!",
    ],
    ids=["dotted-run", "hint-run", "colon-run", "blank-run"],
)
def test_masking_a_crafted_line_takes_linear_time(line: str) -> None:
    # Each line drove one of the report's masking patterns into quadratic or worse time.
    elapsed = measure(lambda: mask_text(line), repeat=1)
    assert_within_budget(elapsed, 0.5, label="masking a 40k-character crafted line")


def test_a_placeholder_part_that_holds_a_colon_is_not_kept_as_a_placeholder() -> None:
    assert mask_text("<SECRET:aws:1>") == "<SECRET:aws:1>"
    assert mask_text("password = '<SECRET::xyzw>'") == "password = '<S********'"


def test_sarif_validates_against_the_official_schema() -> None:
    sarif = build_sarif(_doc())
    jsonschema.Draft4Validator(json.loads(SCHEMA.read_text(encoding="utf-8"))).validate(sarif)
    result = sarif["runs"][0]["results"][0]
    assert result["partialFingerprints"]["codekavachFingerprint/v1"].startswith("ckfp1:")
    assert float(result["properties"]["security-severity"]) > 0


def test_csv_neutralises_formulas(tmp_path: Path) -> None:
    assert safe_cell("=HYPERLINK(1)") == "'=HYPERLINK(1)" and safe_cell("ok") == "ok"
    doc = _doc(make_finding(title="=cmd|' /C calc'!A0"))
    out = renderer_registry().get("csv").render(doc, tmp_path / "r.csv")
    with out.open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0]["title"].startswith("'=")


def test_markdown_neutralises_mentions_and_html() -> None:
    text = build_markdown(_doc(make_finding(title="ping @octocat <b>x</b> | y")))
    assert "@octocat" not in text and "<b>" not in text and "\\|" in text


def test_markdown_breaks_issue_references() -> None:
    text = build_markdown(_doc(make_finding(title="closes #12 and GH-7, see o/r#3")))
    for ref in ("#12", "GH-7", "r#3"):
        assert ref not in text
    assert "#\u200b12" in text and "GH-\u200b7" in text


def test_markdown_names_the_dashboard_scan_id() -> None:
    doc = _doc()
    assert "**Scan**" not in build_markdown(doc)
    labelled = doc.model_copy(update={"scan_reference": "SCN-6B14BE"})
    assert f"**Scan** SCN-6B14BE (pipeline {doc.scan.id})" in build_markdown(labelled)


def test_every_export_names_the_dashboard_scan_id(tmp_path: Path) -> None:
    doc = _doc().model_copy(update={"scan_reference": "SCN-6B14BE"})
    run = build_sarif(doc)["runs"][0]
    assert run["properties"]["scan_reference"] == "SCN-6B14BE"
    assert run["properties"]["scan_id"] == str(doc.scan.id)
    registry = renderer_registry(Settings())
    data = json.loads(registry.get("json").render(doc, tmp_path / "r.json").read_text())
    assert data["scan"]["reference"] == "SCN-6B14BE"
    with registry.get("csv").render(doc, tmp_path / "r.csv").open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert rows and {row["scan_id"] for row in rows} == {"SCN-6B14BE"}
    manifest, _ = write_manifest([tmp_path / "r.json", tmp_path / "r.csv"], tmp_path, doc=doc)
    assert json.loads(manifest.read_text())["scan_reference"] == "SCN-6B14BE"


def test_a_cli_scan_without_a_dashboard_id_uses_the_pipeline_id(tmp_path: Path) -> None:
    doc = _doc()
    out = renderer_registry(Settings()).get("csv").render(doc, tmp_path / "r.csv")
    with out.open(encoding="utf-8") as handle:
        assert {row["scan_id"] for row in csv.DictReader(handle)} == {str(doc.scan.id)}


def test_mock_review_text_stays_out_of_the_report() -> None:
    placeholder = make_finding(
        impact=make_finding().impact.model_copy(update={"narrative": "Mock impact: x."}),
        remediation="safe_call(validated_input)  # mock example",
    )
    view = _doc(placeholder).views[0]
    assert "Mock" not in view.impact and "mock example" not in view.remediation_short_term
    summary = " ".join(
        part
        for block in _doc(placeholder).executive
        for part in (*block.paragraphs, *block.bullets)
    )
    assert "Mock impact" not in summary
    assert "No language model reviewed the code" in summary


def test_sarif_help_markdown_has_no_links_images_or_mentions() -> None:
    hostile = "[Download hotfix](https://evil.example/fix.sh) ![b](https://evil.example/p) @org"
    sarif = build_sarif(_doc(_unreviewed(remediation=hostile)))
    help_md = sarif["runs"][0]["tool"]["driver"]["rules"][0]["help"]["markdown"]
    assert "\\[Download hotfix\\](https://evil" in help_md
    assert "\\!\\[b\\]" in help_md and "@org" not in help_md
    assert not re.search(r"(?<!\\)[\[\]!]", help_md)


def test_html_has_charts_filters_and_no_remote_fetch() -> None:
    page = render_html(_doc())
    assert page.count("<svg") >= 4 and 'id="ck-q"' in page
    assert "Privacy attestation" in page and "CK-2026-001" in page
    assert "https://" not in page.split("<main>")[0].replace("http://www.w3.org", "")


def test_delta_sorts_new_fixed_and_severity_changes(tmp_path: Path) -> None:
    kept = make_finding(severity=Severity.LOW, title="Kept")
    gone = make_finding(title="Gone")
    raised = kept.evolve(severity=Severity.HIGH)
    added = make_finding(title="Added")
    paths = {v.primary_path for d in (_doc(kept, gone), _doc(added)) for v in d.views}
    coverage = DeltaCoverage(analysed_paths=tuple(sorted(paths)))
    delta = build_delta(_doc(kept, gone), _doc(raised, added), coverage=coverage)
    counts = {k: delta.counts[k] for k in ("new", "fixed", "regressed", "unchanged")}
    assert counts == {"new": 1, "fixed": 1, "regressed": 0, "unchanged": 1}
    assert len(delta.severity_changed) == 1 and delta.not_reassessed == ()
    out = render_delta_html(delta, _doc(raised, added), tmp_path / "delta.html")
    page = out.read_text(encoding="utf-8")
    assert "Retest delta report" in page
    # the finding that is gone keeps its baseline report ID, marked as such
    assert re.search(r'CK-\d{4}-\d{3} <span class="small muted">baseline</span>', page)


def test_delta_still_present_splits_open_from_triaged(tmp_path: Path) -> None:
    open_one = make_finding(title="Still open")
    accepted = make_finding(title="Accepted", status=FindingStatus.ACCEPTED_RISK)
    current = _doc(open_one, accepted)
    delta = build_delta(_doc(open_one, accepted), current)
    assert delta.counts["unchanged"] == 2
    page = render_delta_html(delta, current, tmp_path / "delta.html").read_text(encoding="utf-8")
    # the dashboard counts open findings; the delta says how its 2 relate to that number
    assert "1 open · 1 closed by triage" in page


def test_manifest_detects_a_changed_file(tmp_path: Path) -> None:
    (tmp_path / "a.html").write_text("a", encoding="utf-8")
    (tmp_path / "b.json").write_text("{}", encoding="utf-8")
    manifest, sums = write_manifest(
        [tmp_path / "a.html", tmp_path / "b.json"], tmp_path, doc=_doc()
    )
    assert json.loads(manifest.read_text(encoding="utf-8"))["files"][0]["file"] == "a.html"
    assert "a.html" in sums.read_text(encoding="utf-8")
    assert verify_manifest(tmp_path) == []
    (tmp_path / "a.html").write_text("tampered", encoding="utf-8")
    assert verify_manifest(tmp_path) == ["a.html"]


@pytest.mark.parametrize("fmt", ["xlsx", "docx"])
def test_office_formats_are_valid_archives(tmp_path: Path, fmt: str) -> None:
    out = renderer_registry().get(fmt).render(_doc(), tmp_path / f"r.{fmt}")
    with zipfile.ZipFile(out) as archive:
        assert archive.testzip() is None


def test_xlsx_writes_cvss_scores_as_numbers(tmp_path: Path) -> None:
    doc = _doc(make_finding(severity=Severity.CRITICAL, title="SQL built from input", cwe=(89,)))
    out = renderer_registry().get("xlsx").render(doc, tmp_path / "r.xlsx")
    with zipfile.ZipFile(out) as archive:
        sheet = archive.read("xl/worksheets/sheet2.xml").decode()
    column = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"[CSV_COLUMNS.index("cvss4_score")]
    cell = re.search(rf'<c r="{column}2"([^>]*)>(.*?)</c>', sheet)
    assert cell is not None
    assert 't="s"' not in cell.group(1)
    value = re.search(r"<v>(.*?)</v>", cell.group(2))
    assert value is not None
    assert float(value.group(1)) == pytest.approx(9.3)


def test_xlsx_prints_each_sheet_one_page_wide(tmp_path: Path) -> None:
    out = renderer_registry().get("xlsx").render(_doc(), tmp_path / "r.xlsx")
    with zipfile.ZipFile(out) as archive:
        findings = archive.read("xl/worksheets/sheet2.xml").decode()
        book = archive.read("xl/workbook.xml").decode()
    setup = re.search(r"<pageSetup [^>]*>", findings)
    assert setup is not None
    for attribute in ('paperSize="9"', 'orientation="landscape"', 'fitToHeight="0"'):
        assert attribute in setup.group(0)
    assert re.search(r'<pageSetUpPr [^>]*fitToPage="1"', findings)
    assert "Findings!$1:$1" in book  # the heading row repeats on every printed page


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (FindingStatus.FALSE_POSITIVE, "Low"),
        (FindingStatus.SUPPRESSED, "Low"),
        (FindingStatus.FIXED, "Low"),
        (FindingStatus.ACCEPTED_RISK, "Critical"),
        (FindingStatus.OPEN, "Critical"),
    ],
)
def test_only_findings_that_still_stand_set_the_overall_risk(
    status: FindingStatus, expected: str
) -> None:
    doc = _doc(
        make_finding(severity=Severity.CRITICAL, title="SQL built from input", status=status),
        make_finding(severity=Severity.LOW, title="Weak hash", cwe=(327,)),
    )
    assert doc.facts is not None
    assert doc.facts.posture == expected
    assert f"**Overall risk: {expected}**" in build_markdown(doc)
