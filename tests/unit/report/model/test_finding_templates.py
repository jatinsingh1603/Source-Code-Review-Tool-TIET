"""Finding templates, the secure-example switch and the view table helpers (E30-02)."""

import pytest

from codekavach.config import Settings
from codekavach.core.models.summary import ScanSummary
from codekavach.report.model import build_report_document
from codekavach.report.model.finding_view import (
    FindingView,
    build_flow_table,
    build_summary_table,
    severity_series,
)
from codekavach.report.model.templates import (
    MAX_EXAMPLE_CHARS,
    FindingTemplateError,
    load_templates,
    parse_template,
)
from tests.support.factories import make_finding, make_scan


def test_every_shipped_template_loads_and_names_its_cwe() -> None:
    templates = load_templates()
    assert {89, 79, 78, 22, 798} <= set(templates)
    assert all(
        t.secure_example and len(t.secure_example) <= MAX_EXAMPLE_CHARS for t in templates.values()
    )


@pytest.mark.parametrize(
    ("text", "key"),
    [
        ("cwe = 89\nsurprise = 1\n", "surprise"),
        ('language = "python"\n', "cwe"),
        ('cwe = "89"\n', "cwe"),
        (f'cwe = 89\nsecure_example = "{"x" * (MAX_EXAMPLE_CHARS + 1)}"\n', "secure_example"),
    ],
)
def test_a_malformed_template_names_the_file_and_the_key(text: str, key: str) -> None:
    with pytest.raises(FindingTemplateError, match=rf"cwe-x\.toml: .*{key}"):
        parse_template("cwe-x.toml", text)


def test_the_secure_example_can_be_switched_off_without_changing_anything_else() -> None:
    finding = make_finding()
    on = build_report_document(make_scan(), (finding,), Settings())
    off = build_report_document(
        make_scan(),
        (finding,),
        Settings.model_validate({"reporting": {"include_secure_examples": False}}),
    )
    assert on.views[0].secure_example and on.views[0].secure_example_language == "python"
    assert off.views[0].secure_example == ""
    keep = {"secure_example", "secure_example_language"}
    assert on.views[0].model_dump(exclude=keep) == off.views[0].model_dump(exclude=keep)


def test_the_flow_table_keeps_path_order_and_is_empty_without_a_path() -> None:
    finding = make_finding()
    rows = build_flow_table(finding)
    assert finding.taint_path is not None
    assert [row.role for row in rows] == [step.role.value for step in finding.taint_path.steps]
    assert [row.index for row in rows] == list(range(1, len(rows) + 1))
    assert build_flow_table(finding.model_copy(update={"taint_path": None})) == ()


def test_the_summary_helpers_match_the_scan_summary() -> None:
    findings = [make_finding()]
    views = [
        FindingView.from_finding(f, report_id=f"CK-2026-{n:03d}") for n, f in enumerate(findings, 1)
    ]
    summary = ScanSummary.from_findings(
        findings,
        files_scanned=1,
        lines_scanned=1,
        candidates_total=1,
        candidates_reviewed_by_llm=0,
        egress=build_report_document(make_scan(), findings).summary.egress,
        duration_seconds=0.0,
    )
    series = dict(severity_series(views))
    assert series == {s.value: n for s, n in summary.by_severity}
    table = build_summary_table(views)
    assert [row[0] for row in table] == ["CK-2026-001"]


def test_business_impact_is_local_and_empty_by_default() -> None:
    view = FindingView.from_finding(
        make_finding(), report_id="CK-2026-001", business_impact="payments"
    )
    assert view.business_impact == "payments"
    assert FindingView.from_finding(make_finding(), report_id="CK-2026-001").business_impact == ""
