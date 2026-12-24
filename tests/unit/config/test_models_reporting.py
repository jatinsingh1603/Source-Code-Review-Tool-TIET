from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from codekavach.config import Settings
from codekavach.config.models.reporting import (
    ComplianceFramework,
    ReportFormat,
    ReportingSettings,
)
from codekavach.core.models import Severity


def message(error: ValidationError) -> str:
    details = error.errors()[0]
    return str(details.get("ctx", {}).get("error", details["msg"]))


def test_the_annex_and_the_delta_are_formats() -> None:
    reporting = ReportingSettings.model_validate({"formats": "annex,delta"})
    assert reporting.formats == [ReportFormat.annex, ReportFormat.delta]


def test_defaults() -> None:
    reporting = Settings().reporting
    assert reporting.formats == [ReportFormat.html, ReportFormat.sarif, ReportFormat.json]
    assert reporting.output_dir == Path("codekavach-report")
    assert reporting.title is None
    assert reporting.classification == "Confidential"
    assert reporting.auditor is None
    assert reporting.logo is None
    assert reporting.template_dir is None
    assert reporting.min_severity is Severity.INFO
    assert reporting.snippet_context_lines == 3
    assert reporting.include_privacy_attestation is True
    assert reporting.compliance == [
        ComplianceFramework.owasp_top10,
        ComplianceFramework.cwe_top25,
        ComplianceFramework.pci_dss,
        ComplianceFramework.iso27001,
        ComplianceFramework.nist_ssdf,
    ]


def test_example_input() -> None:
    settings = Settings.model_validate(
        {"reporting": {"formats": "html,pdf", "snippet_context_lines": 5}}
    )
    assert settings.reporting.formats == [ReportFormat.html, ReportFormat.pdf]
    assert settings.reporting.snippet_context_lines == 5


def test_duplicates_removed_in_order() -> None:
    reporting = ReportingSettings.model_validate(
        {"formats": "html,pdf,html", "compliance": ["rbi", "sebi", "rbi"]}
    )
    assert reporting.formats == [ReportFormat.html, ReportFormat.pdf]
    assert reporting.compliance == [ComplianceFramework.rbi, ComplianceFramework.sebi]


def test_enum_member_names_follow_values() -> None:
    for enum in (ReportFormat, ComplianceFramework):
        for member in enum:
            assert member.name == member.value.replace("-", "_")


@pytest.mark.parametrize(
    "data",
    [
        {"formats": []},
        {"formats": ""},
        {"formats": ["png"]},
        {"compliance": ["hipaa"]},
        {"snippet_context_lines": 21},
        {"snippet_context_lines": -1},
        {"logo": "cover.jpg"},
        {"logo": "cover"},
        {"classification": ""},
        {"classification": "x" * 61},
        {"title": "x" * 201},
        {"auditor": ""},
        # annex and delta are renderer names, reachable with --format, not settings values (E31-04)
        {"docx": {"template": "client.dotm"}},
        {"annex": {"frameworks": ["hipaa"]}},
        {"delta": {"previous_scan": ""}},
    ],
)
def test_invalid_values(data: dict[str, Any]) -> None:
    with pytest.raises(ValidationError) as error:
        ReportingSettings.model_validate(data)
    assert message(error.value).startswith("[CK-CFG-003]")


@pytest.mark.parametrize("logo", ["cover.png", "COVER.SVG", "img/logo.Png"])
def test_logo_suffix_case_insensitive(logo: str) -> None:
    assert ReportingSettings.model_validate({"logo": logo}).logo == Path(logo)


def test_every_enum_value_round_trips() -> None:
    reporting = ReportingSettings.model_validate(
        {"formats": list(ReportFormat), "compliance": list(ComplianceFramework)}
    )
    dumped = reporting.model_dump(mode="json")
    assert dumped["formats"] == [member.value for member in ReportFormat]
    assert dumped["compliance"] == [member.value for member in ComplianceFramework]
    assert ReportingSettings.model_validate(dumped) == reporting


def test_markers_in_json_schema() -> None:
    schema = Settings.model_json_schema()
    properties = schema["$defs"]["ReportingSettings"]["properties"]
    assert properties["template_dir"]["x-ck-restricted"] is True
    assert properties["output_dir"]["x-ck-volatile"] is True


def test_report_extras_defaults_and_markers() -> None:
    reporting = Settings().reporting
    assert reporting.docx.template is None and reporting.docx.template_fallback is False
    assert reporting.docx.include_toc_field is True
    assert reporting.annex.standalone is False and reporting.annex.frameworks == []
    assert reporting.delta.previous_scan is None
    assert reporting.integrity.write_manifest is True
    assert reporting.integrity.signing_key_ref is None
    defs = Settings.model_json_schema()["$defs"]
    assert defs["DocxSettings"]["properties"]["template"]["x-ck-restricted"] is True
    integrity = defs["IntegritySettings"]["properties"]
    assert integrity["signing_key_ref"]["x-ck-restricted"] is True
    assert defs["DeltaSettings"]["properties"]["previous_scan"]["x-ck-volatile"] is True


def test_the_signing_key_is_a_secret_reference_not_a_path() -> None:
    ok = ReportingSettings.model_validate({"integrity": {"signing_key_ref": "env:CK_SIGNING_KEY"}})
    assert ok.integrity.signing_key_ref is not None
    with pytest.raises(ValidationError):
        ReportingSettings.model_validate({"integrity": {"signing_key_ref": "/home/me/key.pem"}})


def test_the_certificate_is_a_reference_and_never_the_key_itself() -> None:
    integrity = {"sign_pdf": True, "certificate_ref": "env:P12"}
    assert ReportingSettings.model_validate({"integrity": integrity}).integrity.sign_pdf
    for name in ("certificate_ref", "certificate_passphrase_ref"):
        with pytest.raises(ValidationError, match="CK-CFG-011"):
            ReportingSettings.model_validate({"integrity": {name: "MIIKagIBAzCCCi"}})


def test_no_image_evidence_fields() -> None:
    for name in ReportingSettings.model_fields:
        assert not any(word in name for word in ("screenshot", "video", "image_evidence"))


text = st.text(st.characters(codec="ascii", categories=("L", "N")), min_size=1, max_size=60)


@given(
    formats=st.lists(st.sampled_from(list(ReportFormat)), min_size=1, unique=True),
    compliance=st.lists(st.sampled_from(list(ComplianceFramework)), unique=True),
    lines=st.integers(0, 20),
    title=st.none() | text,
    classification=text,
    severity=st.sampled_from(list(Severity)),
    attestation=st.booleans(),
    logo=st.none() | st.sampled_from(["a.png", "b/c.svg"]),
)
def test_property_json_round_trip(  # noqa: PLR0917 - one argument per strategy
    formats: list[ReportFormat],
    compliance: list[ComplianceFramework],
    lines: int,
    title: str | None,
    classification: str,
    severity: Severity,
    attestation: bool,
    logo: str | None,
) -> None:
    reporting = ReportingSettings.model_validate(
        {
            "formats": formats,
            "compliance": compliance,
            "snippet_context_lines": lines,
            "title": title,
            "classification": classification,
            "min_severity": severity,
            "include_privacy_attestation": attestation,
            "logo": logo,
        }
    )
    assert ReportingSettings.model_validate(reporting.model_dump(mode="json")) == reporting
