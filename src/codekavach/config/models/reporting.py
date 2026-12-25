"""The ``[reporting]`` section: which reports are written, where and how.

Owning epic: E03.

Evidence is text with line numbers (requirement R9); this section has no screenshot, video or
image-evidence switch, and a test keeps it that way. ``template_dir`` is restricted because a
template is code run by the template engine (CWE-1336). Enum values are part of the file format
and change only with a ``config_version`` bump.
"""

from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BeforeValidator, Field, field_validator

from codekavach.config.keys import SecretRef
from codekavach.config.models.base import (
    INVALID,
    SectionModel,
    bounds,
    in_range,
    restricted,
    split_csv,
    volatile,
)
from codekavach.core.models import Severity

MAX_TEXT_LENGTH = 200
MAX_CLASSIFICATION_LENGTH = 60
LOGO_SUFFIXES = frozenset({".png", ".svg"})


class ReportFormat(StrEnum):
    """Report output formats (requirement R8)."""

    html = "html"
    pdf = "pdf"
    docx = "docx"
    sarif = "sarif"
    json = "json"
    csv = "csv"
    xlsx = "xlsx"
    markdown = "markdown"
    annex = "annex"
    delta = "delta"


class ComplianceFramework(StrEnum):
    """Frameworks a report maps findings to."""

    owasp_top10 = "owasp-top10"
    owasp_asvs = "owasp-asvs"
    cwe_top25 = "cwe-top25"
    capec = "capec"
    pci_dss = "pci-dss"
    iso27001 = "iso27001"
    nist_ssdf = "nist-ssdf"
    rbi = "rbi"
    rbi_itgrca = "rbi-itgrca"
    sebi = "sebi"
    cert_in = "cert-in"
    dpdp = "dpdp"
    nist_800_53 = "nist-800-53"
    soc2 = "soc2"
    cis_controls = "cis-controls"
    gdpr = "gdpr"
    dora = "dora"
    nis2 = "nis2"
    mas_trm = "mas-trm"
    nydfs = "nydfs"
    owasp_api_top10 = "owasp-api-top10"
    owasp_masvs = "owasp-masvs"
    owasp_mobile_top10 = "owasp-mobile-top10"
    owasp_cicd_top10 = "owasp-cicd-top10"
    owasp_llm_top10 = "owasp-llm-top10"
    owasp_bla_top10 = "owasp-bla-top10"
    owasp_wstg = "owasp-wstg"
    owasp_proactive_controls = "owasp-proactive-controls"
    sei_cert = "sei-cert"
    cwe_1400 = "cwe-1400"
    cwe_kev_top10 = "cwe-kev-top10"
    opencre = "opencre"


def _enum_list(enum: type[StrEnum], key: str) -> BeforeValidator:
    """Split comma-separated input, reject unknown values with CK-CFG-003, drop duplicates."""
    allowed = {member.value for member in enum}

    def check(value: Any) -> Any:
        value = split_csv(value)
        if not isinstance(value, list):
            return value
        result: list[Any] = []
        for item in value:
            text = item.value if isinstance(item, StrEnum) else item
            if not isinstance(text, str) or text.strip().lower() not in allowed:
                raise ValueError(f"{INVALID} {key} entries must be one of {sorted(allowed)}")
            if (normalised := text.strip().lower()) not in result:
                result.append(normalised)
        return result

    return BeforeValidator(check)


def _check_length(key: str, value: str, high: int) -> str:
    if not 1 <= len(value) <= high:
        raise ValueError(f"{INVALID} {key} must be 1 to {high} characters")
    return value


CSV_COLUMN_NAMES: tuple[str, ...] = (
    "report_id",
    "title",
    "severity",
    "confidence",
    "status",
    "cwe",
    "cwe_name",
    "owasp",
    "asvs",
    "cvss4_vector",
    "cvss4_score",
    "cvss4_nomenclature",
    "cvss31_vector",
    "epss",
    "kev",
    "ssvc_decision",
    "file",
    "start_line",
    "symbol",
    "component",
    "language",
    "detected_by",
    "first_seen_scan",
    "fingerprint",
    "compliance",
    "recommendation_short_term",
    "recommendation_long_term",
    "scan_id",
    "change",
    "decision",
    "decision_reason",
    "decision_approved_by",
    "decision_expires",
    "gate_mode",
    "gate_reason",
)
"""Every CSV column a client may name in ``reporting.csv.columns``, in the default order."""

TRACKER_COLUMN_NAMES: tuple[str, ...] = ("owner", "due_date", "target_sprint", "notes")
"""The writable tracker columns the XLSX ``Findings`` sheet can add."""


class ChartStyle(StrEnum):
    """How report charts are coloured."""

    colour = "colour"
    monochrome = "monochrome"


class SarifSettings(SectionModel):
    """GitHub code scanning limits and snippet text of the SARIF export."""

    max_results: Annotated[int, in_range(1, 25_000, "reporting.sarif.max_results")] = Field(
        default=25_000,
        description="Most results in one run; GitHub accepts at most 25,000.",
        json_schema_extra=bounds(1, 25_000),
    )
    keep_top: Annotated[int, in_range(1, 25_000, "reporting.sarif.keep_top")] = Field(
        default=5_000,
        description="Results kept, highest ranked first; GitHub keeps the top 5,000 of a run.",
        json_schema_extra=bounds(1, 25_000),
    )
    include_snippets: bool = Field(
        default=True,
        description="Write the masked evidence lines as region.snippet.text.",
    )


class CsvSettings(SectionModel):
    """Encoding and column set of the CSV export."""

    bom: bool = Field(default=False, description="Start the file with a UTF-8 BOM for Excel.")
    columns: Annotated[list[str], BeforeValidator(split_csv)] = Field(
        default_factory=lambda: list(CSV_COLUMN_NAMES),
        description="CSV columns in order; a subset or reordering of the documented set.",
    )

    @field_validator("columns")
    @classmethod
    def _known_columns(cls, value: list[str]) -> list[str]:
        unknown = [name for name in value if name not in CSV_COLUMN_NAMES]
        if unknown or not value:
            raise ValueError(
                f"{INVALID} reporting.csv.columns has unknown or no columns {unknown}; "
                f"entries must be one of {list(CSV_COLUMN_NAMES)}"
            )
        return list(dict.fromkeys(value))


class XlsxSettings(SectionModel):
    """Tracker columns and sheets of the XLSX workbook."""

    tracker_columns: Annotated[list[str], BeforeValidator(split_csv)] = Field(
        default_factory=lambda: list(TRACKER_COLUMN_NAMES),
        description="Writable columns added to the Findings sheet for a tracking team.",
    )
    include_compliance_sheet: bool = Field(
        default=True, description="Write the Compliance sheet of clauses and findings."
    )

    @field_validator("tracker_columns")
    @classmethod
    def _known_tracker_columns(cls, value: list[str]) -> list[str]:
        if any(name not in TRACKER_COLUMN_NAMES for name in value):
            raise ValueError(
                f"{INVALID} reporting.xlsx.tracker_columns entries must be one of "
                f"{list(TRACKER_COLUMN_NAMES)}"
            )
        return list(dict.fromkeys(value))


class MarkdownSettings(SectionModel):
    """Size cap of the Markdown summary."""

    max_bytes: Annotated[int, in_range(4_096, 1_000_000, "reporting.markdown.max_bytes")] = Field(
        default=60_000,
        description=(
            "Byte cap of the summary: below the 65,536-character pull-request comment limit "
            "and the one-mebibyte job summary limit."
        ),
        json_schema_extra=bounds(4_096, 1_000_000),
    )


class HtmlSettings(SectionModel):
    """``[reporting.html]``: the interactive HTML report (E31-02)."""

    max_bytes: Annotated[int, in_range(1_000_000, 500_000_000, "reporting.html.max_bytes")] = Field(
        default=50_000_000,
        description=(
            "Byte cap of the HTML report. Over it, snippet context, flow notes and secure "
            "examples are dropped in that order, each recorded as a limitation; a finding is "
            "never dropped, and the render fails only if the cap is still exceeded."
        ),
        json_schema_extra=bounds(1_000_000, 500_000_000),
    )


class PdfSettings(SectionModel):
    """``[reporting.pdf]``: the paginated PDF report (E31-02)."""

    tagged: bool = Field(
        default=True,
        description=(
            "Ask the PDF engine for tagged, accessible output (PDF/UA-1). When the installed "
            "engine cannot produce it, the PDF is written untagged and the report says so."
        ),
    )
    page_size: Literal["A4", "Letter"] = Field(default="A4", description="Paper size of the PDF.")


class DocxSettings(SectionModel):
    """``[reporting.docx]``: the Word document (E31-04)."""

    template: Path | None = Field(
        default=None,
        description=(
            "Client Word template (.docx) filled through the optional "
            "report-docx-template extra; unset builds the document programmatically."
        ),
        json_schema_extra=restricted(),
    )
    template_fallback: bool = Field(
        default=False,
        description=(
            "Build the document programmatically when the template extra is not installed, "
            "instead of failing the docx format."
        ),
    )
    include_toc_field: bool = Field(
        default=True,
        description="Insert a table-of-contents field that Word fills when the document opens.",
    )

    @field_validator("template")
    @classmethod
    def _check_template(cls, value: Path | None) -> Path | None:
        if value is not None and value.suffix.lower() != ".docx":
            raise ValueError(f"{INVALID} reporting.docx.template must be a .docx file")
        return value


class AnnexSettings(SectionModel):
    """``[reporting.annex]``: the compliance annex (E31-04)."""

    standalone: bool = Field(
        default=False,
        description="Also write the annex as its own document beside the report.",
    )
    frameworks: Annotated[
        list[ComplianceFramework], _enum_list(ComplianceFramework, "reporting.annex.frameworks")
    ] = Field(
        default_factory=list,
        description="Frameworks the annex covers; empty uses reporting.compliance.",
    )


class NarrativeSettings(SectionModel):
    """``[reporting.narrative]``: the executive summary, maturity table and roadmap (E30-03)."""

    mode: Literal["template", "llm_assisted"] = Field(
        default="template",
        description=(
            "template composes every sentence locally with no model; llm_assisted also asks the "
            "summarise task for an executive summary of code-free counts, sent through the egress "
            "guard and ledger, and keeps the template summary when the answer fails a check."
        ),
    )
    max_words: int = Field(
        default=250,
        ge=50,
        le=1000,
        description="Longest model-assisted executive summary, in words, before it is rejected.",
    )
    include_maturity: bool = Field(
        default=True, description="Include the security-maturity table in the executive summary."
    )
    sla_days: dict[Literal["critical", "high", "medium", "low", "info"], int] = Field(
        default_factory=dict,
        description=(
            "Days to fix by severity under the client's SLA; empty leaves the SLA column out "
            "of the roadmap rather than showing a default."
        ),
    )

    @field_validator("sla_days")
    @classmethod
    def _check_sla(cls, value: dict[str, int]) -> dict[str, int]:
        if any(not 1 <= days <= 3650 for days in value.values()):
            raise ValueError("reporting.narrative.sla_days values must be between 1 and 3650")
        return value


class DeltaSettings(SectionModel):
    """``[reporting.delta]``: the retest delta report (E31-04)."""

    previous_scan: str | None = Field(
        default=None,
        description=(
            "Scan id of the earlier scan the delta compares against; --baseline overrides it."
        ),
        json_schema_extra=volatile(),
    )

    @field_validator("previous_scan")
    @classmethod
    def _check_previous(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _check_length("reporting.delta.previous_scan", value, MAX_TEXT_LENGTH)


class IntegritySettings(SectionModel):
    """``[reporting.integrity]``: the SHA-256 manifest, its signature and the one of the PDF."""

    write_manifest: bool = Field(
        default=True,
        description="Write report.manifest.json and SHA256SUMS over every rendered file.",
    )
    signing_key_ref: SecretRef | None = Field(
        default=None,
        description=(
            "Secret reference to the Ed25519 private key (PEM PKCS#8, no passphrase) that signs "
            "the integrity manifest and the privacy attestation; a server without one uses a key "
            "it made for itself."
        ),
        json_schema_extra=restricted(),
    )

    sign_pdf: bool = Field(
        default=False,
        description=(
            "Sign the PDF report with the certificate of certificate_ref, through the optional "
            "report-signing extra. No time-stamping service is asked."
        ),
        json_schema_extra=restricted(),
    )
    certificate_ref: SecretRef | None = Field(
        default=None,
        description=(
            "Secret reference to the PKCS#12 file with the signing key and its certificate: "
            "file:/path/signer.p12, or an environment variable or keyring entry that holds the "
            "file in Base64."
        ),
        json_schema_extra=restricted(),
    )
    certificate_passphrase_ref: SecretRef | None = Field(
        default=None,
        description="Secret reference to the passphrase of certificate_ref, when it has one.",
        json_schema_extra=restricted(),
    )


class ReportingSettings(SectionModel):
    """Which reports are written, where, and how much context they show."""

    formats: Annotated[list[ReportFormat], _enum_list(ReportFormat, "reporting.formats")] = Field(
        default_factory=lambda: [ReportFormat.html, ReportFormat.sarif, ReportFormat.json],
        description=(
            "Report formats to write. annex is the compliance annex on its own; delta compares "
            "with the scan that reporting.delta.previous_scan names."
        ),
    )
    output_dir: Path = Field(
        # A string default keeps the JSON Schema serialisable; validate_default makes it a Path.
        default="codekavach-report",  # type: ignore[assignment]  # converted by validate_default
        description="Directory for reports, relative to the project root.",
        json_schema_extra=volatile(),
    )
    title: str | None = Field(
        default=None,
        description="Report title; defaults to 'Secure Source Code Review: <project name>'.",
    )
    classification: str = Field(
        default="Confidential", description="Classification printed in header and footer."
    )
    auditor: str | None = Field(
        default=None, description="Reviewing person or firm, for document control."
    )
    logo: Path | None = Field(default=None, description="PNG or SVG image for the cover.")
    theme: str = Field(
        default="codekavach",
        min_length=1,
        max_length=4096,
        description=(
            "Report theme: a built-in name (codekavach, high-contrast) or a path to a TOML theme "
            "file inside the project or the template directory."
        ),
    )
    chart_style: ChartStyle = Field(
        default=ChartStyle.colour,
        description="Chart palette: colour, or monochrome for print and fax-quality copies.",
    )
    template_dir: Path | None = Field(
        default=None,
        description="Override directory for report templates.",
        json_schema_extra=restricted(),
    )
    min_severity: Severity = Field(
        default=Severity.INFO, description="Findings below this are summarised, not detailed."
    )
    include_secure_examples: bool = Field(
        default=True,
        description="Show CodeKavach's secure code example for each weakness class.",
    )
    profile: Literal["full", "lean", "assurance", "cert_in", "executive", "compliance"] = Field(
        default="full",
        description=(
            "Which sections the report carries: full, lean (summary and findings), assurance "
            "(no roadmap), cert_in (needs document control, the compliance annex and the "
            "integrity manifest), executive (summary, roadmap and attestation, without the "
            "details of each finding) or compliance (scope, method, summary, attestation and "
            "annex). Findings are never filtered by the profile."
        ),
    )
    snippet_context_lines: Annotated[int, in_range(0, 20, "reporting.snippet_context_lines")] = (
        Field(
            default=3,
            description="Lines shown around each evidence line.",
            json_schema_extra=bounds(0, 20),
        )
    )
    include_privacy_attestation: bool = Field(
        default=True, description="Include the section showing what left the environment."
    )
    compliance: Annotated[
        list[ComplianceFramework], _enum_list(ComplianceFramework, "reporting.compliance")
    ] = Field(
        default_factory=lambda: [
            ComplianceFramework.owasp_top10,
            ComplianceFramework.cwe_top25,
            ComplianceFramework.pci_dss,
            ComplianceFramework.iso27001,
            ComplianceFramework.nist_ssdf,
        ],
        description=(
            "Compliance frameworks shown with each finding and in the annex: owasp-top10, "
            "owasp-asvs, cwe-top25, capec, pci-dss, iso27001, nist-ssdf; the lists of weaknesses "
            "owasp-api-top10, owasp-masvs, owasp-mobile-top10, owasp-cicd-top10, "
            "owasp-llm-top10, owasp-bla-top10, owasp-wstg, owasp-proactive-controls, sei-cert, "
            "cwe-1400, cwe-kev-top10, opencre; "
            "and rbi, rbi-itgrca, sebi, cert-in, dpdp, nist-800-53, soc2, cis-controls, gdpr, "
            "dora, nis2, mas-trm, nydfs, which are draft mappings, shown by title without a "
            "clause number."
        ),
    )

    sarif: SarifSettings = Field(
        default_factory=SarifSettings, description="SARIF export limits and snippets."
    )
    csv: CsvSettings = Field(default_factory=CsvSettings, description="CSV export options.")
    xlsx: XlsxSettings = Field(default_factory=XlsxSettings, description="XLSX workbook options.")
    markdown: MarkdownSettings = Field(
        default_factory=MarkdownSettings, description="Markdown summary options."
    )
    html: HtmlSettings = Field(default_factory=HtmlSettings, description="HTML report options.")
    pdf: PdfSettings = Field(default_factory=PdfSettings, description="PDF report options.")
    docx: DocxSettings = Field(default_factory=DocxSettings, description="The Word document.")
    annex: AnnexSettings = Field(default_factory=AnnexSettings, description="The compliance annex.")
    narrative: NarrativeSettings = Field(
        default_factory=NarrativeSettings,
        description="The executive summary, maturity table and roadmap.",
    )
    delta: DeltaSettings = Field(
        default_factory=DeltaSettings, description="The retest delta report."
    )
    integrity: IntegritySettings = Field(
        default_factory=IntegritySettings,
        description="The integrity manifest and the optional PDF signature.",
    )

    @field_validator("formats")
    @classmethod
    def _formats_not_empty(cls, value: list[ReportFormat]) -> list[ReportFormat]:
        if not value:
            raise ValueError(f"{INVALID} reporting.formats must name at least one format")
        return value

    @field_validator("title")
    @classmethod
    def _check_title(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _check_length("reporting.title", value, MAX_TEXT_LENGTH)

    @field_validator("auditor")
    @classmethod
    def _check_auditor(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _check_length("reporting.auditor", value, MAX_TEXT_LENGTH)

    @field_validator("classification")
    @classmethod
    def _check_classification(cls, value: str) -> str:
        return _check_length("reporting.classification", value, MAX_CLASSIFICATION_LENGTH)

    @field_validator("logo")
    @classmethod
    def _check_logo(cls, value: Path | None) -> Path | None:
        if value is not None and value.suffix.lower() not in LOGO_SUFFIXES:
            raise ValueError(f"{INVALID} reporting.logo must be a .png or .svg file")
        return value
