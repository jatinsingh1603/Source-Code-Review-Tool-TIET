"""Maturity table, roadmap clusters and SLA, summary validation, facts boundary (E30-03)."""

import pytest

from codekavach.config import Settings
from codekavach.report.model import build_report_document
from codekavach.report.model.finding_view import FindingView
from codekavach.report.narrative.base import TEMPLATE_HASH, AggregatedFacts, NarrativeBlock
from codekavach.report.narrative.maturity import build_maturity
from codekavach.report.narrative.roadmap import CLUSTER_SIZE, build_roadmap
from codekavach.report.narrative.validate import validate_summary
from codekavach.report.render.html import render_html
from tests.support.factories import make_finding, make_scan


def views(count: int) -> list[FindingView]:
    return [
        FindingView.from_finding(make_finding(), report_id=f"CK-2026-{n:03d}")
        for n in range(1, count + 1)
    ]


def test_a_family_without_findings_is_missing_never_strong() -> None:
    rows = {row.family: row for row in build_maturity(views(1), files_analysed=10)}
    assert rows["Input validation and output encoding"].status in {"weak", "partial"}
    others = [row for name, row in rows.items() if name != "Input validation and output encoding"]
    assert {row.status for row in others} == {"missing"}
    empty = build_maturity([], files_analysed=0)
    assert all("not observed" in row.note for row in empty)


def test_the_maturity_section_can_be_switched_off_alone() -> None:
    on = build_report_document(make_scan(), (make_finding(),), Settings())
    off = build_report_document(
        make_scan(),
        (make_finding(),),
        Settings.model_validate({"reporting": {"narrative": {"include_maturity": False}}}),
    )
    assert on.maturity and off.maturity == ()
    assert on.roadmap == off.roadmap and on.views == off.views
    assert 'id="maturity"' in render_html(on) and 'id="maturity"' not in render_html(off)


def test_a_cluster_of_five_sharing_a_cwe_adds_one_long_term_item_naming_all() -> None:
    items = build_roadmap(views(CLUSTER_SIZE))
    long_term = [item for item in items if item.lane == "Long term"]
    assert len(long_term) == 1
    assert long_term[0].report_ids == tuple(f"CK-2026-{n:03d}" for n in range(1, 6))
    assert not [item for item in build_roadmap(views(CLUSTER_SIZE - 1)) if item.lane == "Long term"]


def test_the_sla_column_is_omitted_unless_configured() -> None:
    assert all(item.sla_days is None for item in build_roadmap(views(1)))
    severity = views(1)[0].severity
    with_sla = build_roadmap(views(1), sla_days={severity: 14})
    assert with_sla[0].sla_days == 14
    page = render_html(build_report_document(make_scan(), (make_finding(),), Settings()))
    assert "<th>SLA</th>" not in page


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("See https://example.test for details.", "summary_has_url"),
        ("The flaw is in src/app/views.py.", "summary_has_path"),
        ("It calls execute(query) directly.", "summary_has_call"),
        ("CK-2026-099 is the worst.", "summary_names_unknown_finding"),
        ("There are 17 critical findings.", "summary_has_unknown_count"),
    ],
)
def test_a_summary_with_client_detail_or_invented_facts_is_rejected(text: str, reason: str) -> None:
    assert reason in validate_summary(text, allowed_numbers={3, 12}, report_ids={"CK-2026-001"})


def test_a_summary_using_only_the_facts_passes() -> None:
    text = "The 2026 review found 12 findings, 3 of them high; CK-2026-001 comes first."
    assert validate_summary(text, allowed_numbers={3, 12}, report_ids={"CK-2026-001"}) == ()


def test_the_facts_field_set_is_fixed_and_blocks_carry_the_template_hash() -> None:
    assert set(AggregatedFacts.model_fields) == {
        "total",
        "by_severity",
        "top_cwes",
        "top_owasp",
        "languages",
        "files_analysed",
        "lines_analysed",
        "reviewed_by_model",
        "confirmed_by_model",
        "taint_confirmed",
        "closed",
        "settled",
        "privacy_level",
        "posture",
    }
    doc = build_report_document(make_scan(), (make_finding(),), Settings())
    assert doc.executive and all(b.template_hash == TEMPLATE_HASH for b in doc.executive)
    assert len(TEMPLATE_HASH) == 64
    assert NarrativeBlock(id="x", heading="h").template_hash == TEMPLATE_HASH
