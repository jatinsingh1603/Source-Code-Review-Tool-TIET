"""Report profiles, the posture field and the content hash (E30-01)."""

import json

import pytest

from codekavach.config import Settings
from codekavach.report.model import build_report_document
from codekavach.report.model.document import (
    SECTION_ORDER,
    ReportDocument,
    ReportProfile,
    ReportProfileError,
    compute_content_hash,
)
from codekavach.report.render.html import render_html
from codekavach.risk.posture import compute_posture
from tests.support.factories import make_finding, make_scan


def build(**reporting: object) -> ReportDocument:
    settings = Settings.model_validate({"reporting": reporting}) if reporting else Settings()
    return build_report_document(
        make_scan(provider="mock", model="mock-1"), (make_finding(),), settings
    )


@pytest.mark.parametrize("profile", ["full", "lean", "assurance", "executive", "compliance"])
def test_each_profile_has_its_sections_and_keeps_every_finding(profile: str) -> None:
    doc = build(profile=profile)
    assert doc.sections == SECTION_ORDER[ReportProfile(profile)]
    assert doc.findings == build().findings


def test_a_lean_report_renders_only_its_chapters_numbered_in_order() -> None:
    page = render_html(build(profile="lean"))
    assert 'id="executive"' in page and 'id="findings"' in page
    assert 'id="methodology"' not in page and 'id="roadmap"' not in page
    numbers = [int(n) for n in __import__("re").findall(r'<span class="num">(\d+)</span>', page)]
    assert numbers == sorted(numbers) and numbers[0] == 1


def test_cert_in_names_what_is_missing() -> None:
    with pytest.raises(ReportProfileError, match="compliance annex"):
        build(profile="cert_in", compliance=[])
    with pytest.raises(ReportProfileError, match="artefact-hash"):
        build(profile="cert_in", integrity={"write_manifest": False})
    doc = build(profile="cert_in", integrity={"write_manifest": True})
    assert "annex" in doc.sections and doc.control is not None


def test_the_posture_comes_from_compute_posture() -> None:
    doc = build()
    assert doc.posture == compute_posture(doc.summary, doc.findings)
    assert "posture" not in type(doc.summary).model_fields


def test_the_content_hash_ignores_build_time_and_tracks_content() -> None:
    first, second = build(), build()
    assert first.generated_at != second.generated_at or first.content_hash == second.content_hash
    assert first.content_hash == second.content_hash == compute_content_hash(first)
    again = ReportDocument.model_validate(json.loads(first.model_dump_json()))
    assert compute_content_hash(again) == first.content_hash
    finding = first.findings[0]
    changed = first.model_copy(
        update={
            "findings": (
                finding.model_copy(
                    update={"cvss4_score": 9.4 if finding.cvss4_score != 9.4 else 9.3}
                ),
            )
        }
    )
    assert compute_content_hash(changed) != first.content_hash


def test_techniques_not_performed_names_fuzzing_and_dynamic_testing() -> None:
    names = " ".join(build().methodology.techniques_not_performed).lower()
    assert "fuzzing" in names and "dynamic" in names


def test_findings_below_the_minimum_are_counted_but_not_detailed() -> None:
    from codekavach.core.models.enums import Severity  # noqa: PLC0415

    low = make_finding().model_copy(update={"severity": Severity.LOW})
    settings = Settings.model_validate({"reporting": {"min_severity": "medium"}})
    doc = build_report_document(make_scan(), (low,), settings)
    assert doc.views == () and doc.summarised_only == 1 and len(doc.findings) == 1
