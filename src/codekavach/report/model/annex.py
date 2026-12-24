"""The compliance annex: a clause-by-clause matrix of the evidence this review produced.

Owning epic: E31 (E31-04). ``build_annex`` turns the mapping tables of the knowledge base (E29-02)
and the findings of one document into rows of clause, title, what CodeKavach contributed, the
covering report identifiers and a status of ``evidence_provided``, ``no_findings`` or
``not_assessed``. The HTML, PDF and DOCX reports and the standalone annex all render this one
model, so they cannot disagree, and the wording a compliance officer may quote (the disclaimer,
the status labels, the contribution sentences) lives here rather than in a template.

The annex presents evidence against a clause; it never states that the client complies. Every
row names the mapping table and its version, and a framework whose overlay is still in draft
review shows its section titles without clause numbers. A framework that was not selected is not
shown at all. Only identifiers and titles of a standard are reproduced, never its text.
"""

from collections.abc import Iterable, Sequence
from typing import ClassVar, Final, Literal

from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.finding import Finding
from codekavach.core.models.taxonomy import TaxonomyRef, format_cwe
from codekavach.report.model.compliance import DEFAULT_FRAMEWORKS
from codekavach.report.model.document import ReportDocument
from codekavach.risk.taxonomy.loader import Editions, KnowledgeBase, load_knowledge_base
from codekavach.risk.taxonomy.mapper import CATEGORY_SCHEME, StandardsAnnotator
from codekavach.risk.taxonomy.standards import APPLIES_TO, StandardTable

AnnexStatus = Literal["evidence_provided", "no_findings", "not_assessed"]
Review = Literal["reviewed", "draft"]

ANNEX_DISCLAIMER: Final = (
    "This annex lists the findings of this review as evidence against the clauses of each "
    "selected framework. It is not an opinion of compliance and does not state that the client "
    "complies with any framework. A clause marked no findings means that no finding of this "
    "review maps to it in the code that was analysed; it does not mean that the control was "
    "tested or is met. Mappings are CodeKavach's interpretation of the cited documents unless "
    "the table marks them official, and only clause identifiers and titles are reproduced."
)

DRAFT_NOTE: Final = (
    "This overlay is still in draft review, so its rows give the section title without a clause "
    "number and must not be cited as a reviewed mapping."
)

NO_FRAMEWORK_NOTE: Final = "No compliance framework is selected for this report."

STATUS_LABELS: Final[dict[str, str]] = {
    "evidence_provided": "Evidence provided",
    "no_findings": "No findings",
    "not_assessed": "Not assessed",
}

OWASP_TOP10: Final = "owasp-top10"
CWE_TOP25: Final = "cwe-top25"
CONTROLS_TABLE: Final = "compliance/controls.yaml"
CWE_TABLE: Final = "cwe/mitre.json"
FINDINGS_ONLY: Final = "findings"

_UNTABLED_TITLES: Final[dict[str, str]] = {
    "owasp-asvs": "OWASP ASVS",
    "capec": "CAPEC",
}


class AnnexRow(KavachModel):
    """One clause of one framework and the evidence this review produced against it."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    clause: str | None
    """The clause identifier; None for a draft overlay or a framework-level row."""
    title: str
    contribution: str
    report_ids: tuple[str, ...] = ()
    status: AnnexStatus
    basis: str = "derived"
    mapping_table: str
    mapping_version: str

    @property
    def status_label(self) -> str:
        """The reader-facing label of the status."""
        return STATUS_LABELS[self.status]


class AnnexFramework(KavachModel):
    """The rows of one selected framework."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    key: str
    title: str
    version: str
    review: Review = "reviewed"
    mapping_table: str
    mapping_version: str
    rows: tuple[AnnexRow, ...] = ()
    note: str | None = None

    @property
    def counts(self) -> dict[str, int]:
        """How many rows carry each status."""
        counts = dict.fromkeys(STATUS_LABELS, 0)
        for row in self.rows:
            counts[row.status] += 1
        return counts


class ComplianceAnnex(KavachModel):
    """The annex of one document."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    report_id: str
    project: str
    frameworks: tuple[AnnexFramework, ...] = ()
    disclaimer: str = ANNEX_DISCLAIMER
    draft_note: str = DRAFT_NOTE
    no_framework_note: str = NO_FRAMEWORK_NOTE
    assessed: bool = True
    """False when the scan analysed no file, so no clause can be called free of findings."""

    @property
    def rows(self) -> tuple[tuple[str, AnnexRow], ...]:
        """Every row with its framework key, in display order."""
        return tuple(
            (framework.key, row) for framework in self.frameworks for row in framework.rows
        )


def _refs(finding: Finding, annotator: StandardsAnnotator | None) -> tuple[TaxonomyRef, ...]:
    """The finding's taxonomy and compliance references, else the knowledge base's."""
    refs = (*finding.owasp, *finding.taxonomy, *finding.compliance)
    if refs or annotator is None or not finding.cwe:
        return refs
    notes = annotator.annotations(tuple(int(cwe) for cwe in finding.cwe))
    return (*notes.owasp, *notes.taxonomy, *notes.compliance)


def _clause_id(ref: TaxonomyRef) -> str:
    """The clause id as the tables spell it: OWASP categories carry their edition (A03:2021)."""
    if ref.scheme == OWASP_TOP10 and ":" not in ref.id and ref.version:
        return f"{ref.id}:{ref.version}"
    return ref.id


def _evidence(
    doc: ReportDocument, kb: KnowledgeBase | None
) -> dict[tuple[str, str], tuple[list[str], str]]:
    """``(scheme, clause id) -> ([report ids in report order], basis)`` over the document."""
    annotator = StandardsAnnotator(kb) if kb is not None else None
    findings = {str(finding.id): finding for finding in doc.findings}
    evidence: dict[tuple[str, str], tuple[list[str], str]] = {}
    for view in doc.views:
        finding = findings.get(str(view.finding_id))
        if finding is None:
            continue
        for ref in _refs(finding, annotator):
            key = (ref.scheme, _clause_id(ref))
            ids, basis = evidence.setdefault(key, ([], ref.basis or "derived"))
            if view.report_id not in ids:
                ids.append(view.report_id)
            if ref.basis == "official" and basis != "official":
                evidence[key] = (ids, "official")
    return evidence


def _contribution(status: AnnexStatus, count: int, *, reason: str = "") -> str:
    if status == "evidence_provided":
        noun = "finding" if count == 1 else "findings"
        return f"{count} {noun} of this review are evidence against this clause."
    if status == "no_findings":
        return "No finding of this review maps to this clause in the analysed code."
    return reason or "This review produced no evidence that can be weighed against this clause."


def _row(
    clause: str | None,
    title: str,
    ids: Sequence[str],
    *,
    basis: str,
    table: str,
    version: str,
    assessed: bool,
    reason: str = "",
) -> AnnexRow:
    status: AnnexStatus = (
        "evidence_provided" if ids else ("no_findings" if assessed else "not_assessed")
    )
    return AnnexRow(
        clause=clause,
        title=title,
        contribution=_contribution(status, len(ids), reason=reason),
        report_ids=tuple(ids),
        status=status,
        basis=basis,
        mapping_table=table,
        mapping_version=version,
    )


def _controls_framework(
    key: str,
    kb: KnowledgeBase,
    evidence: dict[tuple[str, str], tuple[list[str], str]],
    *,
    assessed: bool,
) -> AnnexFramework:
    framework = kb.frameworks[key]
    version = f"{kb.controls_version} ({framework.title} {framework.version})"
    draft = framework.review == "draft"
    seen: set[str] = set()
    rows: list[AnnexRow] = []
    for controls in kb.groups.values():
        for control in controls:
            if control.framework != key or control.id in seen:
                continue
            seen.add(control.id)
            ids, basis = evidence.get((key, control.id), ([], control.basis))
            rows.append(
                _row(
                    None if draft else control.id,
                    control.title,
                    ids,
                    basis=basis,
                    table=CONTROLS_TABLE,
                    version=version,
                    assessed=assessed,
                )
            )
    return AnnexFramework(
        key=key,
        title=framework.title,
        version=framework.version,
        review=framework.review,
        mapping_table=CONTROLS_TABLE,
        mapping_version=version,
        rows=tuple(rows),
        note=DRAFT_NOTE if draft else None,
    )


def _owasp_framework(
    kb: KnowledgeBase,
    evidence: dict[tuple[str, str], tuple[list[str], str]],
    *,
    assessed: bool,
) -> AnnexFramework:
    version = kb.owasp_version
    rows = []
    for key in sorted(kb.owasp):
        clause = f"{key}:{version}"
        ids, basis = evidence.get((OWASP_TOP10, clause), ([], "derived"))
        rows.append(
            _row(
                clause,
                kb.owasp[key].title,
                ids,
                basis=basis,
                table=kb.owasp_table,
                version=version,
                assessed=assessed,
            )
        )
    return AnnexFramework(
        key=OWASP_TOP10,
        title="OWASP Top 10",
        version=version,
        mapping_table=kb.owasp_table,
        mapping_version=version,
        rows=tuple(rows),
    )


def _top25_framework(
    kb: KnowledgeBase,
    evidence: dict[tuple[str, str], tuple[list[str], str]],
    *,
    assessed: bool,
) -> AnnexFramework:
    rows = []
    for entry in kb.top25_ranks():
        clause = f"#{entry.top25}"
        ids, _basis = evidence.get((CWE_TOP25, clause), ([], "official"))
        rows.append(
            _row(
                clause,
                f"{format_cwe(entry.id)}: {entry.name}",
                ids,
                basis="official",
                table=CWE_TABLE,
                version=kb.catalogue_version,
                assessed=assessed,
            )
        )
    return AnnexFramework(
        key=CWE_TOP25,
        title="CWE Top 25",
        version=kb.top25_version,
        mapping_table=CWE_TABLE,
        mapping_version=kb.catalogue_version,
        rows=tuple(rows),
    )


MAX_FULL_TABLE: Final = 100
"""A longer list is printed with the entries that have a finding only."""


def _standard_framework(
    table: StandardTable,
    evidence: dict[tuple[str, str], tuple[list[str], str]],
    *,
    assessed: bool,
) -> AnnexFramework:
    """The entries of a list of weaknesses.

    A list about one kind of code, of which no finding is in such code, was not assessed: the
    review cannot tell "no mobile code" from "mobile code without a finding".
    """
    path = f"standards/{table.framework}.yaml"
    found = {row.id for row in table.rows if (table.framework, row.id) in evidence}
    weighed = assessed and (table.applies == "all" or bool(found))
    whole = len(table.rows) <= MAX_FULL_TABLE
    rows = []
    for row in {row.id: row for row in table.rows if whole or row.id in found}.values():
        basis = "official" if row.cwe else "derived"
        ids, basis = evidence.get((table.framework, row.id), ([], basis))
        rows.append(
            _row(
                row.id,
                row.title,
                ids,
                basis=basis,
                table=path,
                version=table.version,
                assessed=weighed,
                reason=""
                if not assessed
                else f"The list is about {APPLIES_TO[table.applies]}, and no finding is in such "
                "code.",
            )
        )
    if not whole:
        rows.append(
            _row(
                None,
                f"The other {len(table.rows) - len(found)} entries of the list",
                (),
                basis="official",
                table=path,
                version=table.version,
                assessed=False,
                reason="Only entries with a finding are printed. The review does not look for "
                "every entry of this list.",
            )
        )
    return AnnexFramework(
        key=table.framework,
        title=table.title,
        version=table.version,
        mapping_table=path,
        mapping_version=table.version,
        rows=tuple(rows),
    )


def _category_framework(
    kb: KnowledgeBase,
    evidence: dict[tuple[str, str], tuple[list[str], str]],
    *,
    assessed: bool,
) -> AnnexFramework:
    """MITRE's categories of all weaknesses (view CWE-1400)."""
    rows = []
    for number in sorted({entry.group for entry in kb.weaknesses.values() if entry.group}):
        clause = format_cwe(number)
        ids, _basis = evidence.get((CATEGORY_SCHEME, clause), ([], "official"))
        rows.append(
            _row(
                clause,
                kb.weaknesses[number].name,
                ids,
                basis="official",
                table=CWE_TABLE,
                version=kb.catalogue_version,
                assessed=assessed,
            )
        )
    return AnnexFramework(
        key=CATEGORY_SCHEME,
        title="CWE Comprehensive Categorization",
        version=kb.catalogue_version,
        mapping_table=CWE_TABLE,
        mapping_version=kb.catalogue_version,
        rows=tuple(rows),
    )


def _untabled_framework(
    key: str, evidence: dict[tuple[str, str], tuple[list[str], str]]
) -> AnnexFramework:
    """A framework with no clause table: its evidence rows, then one ``not_assessed`` row."""
    rows = [
        _row(
            clause,
            clause,
            ids,
            basis=basis,
            table=FINDINGS_ONLY,
            version="-",
            assessed=True,
        )
        for (scheme, clause), (ids, basis) in sorted(evidence.items())
        if scheme == key
    ]
    rows.append(
        _row(
            None,
            "Every other clause of the framework",
            (),
            basis="derived",
            table=FINDINGS_ONLY,
            version="-",
            assessed=False,
            reason="CodeKavach has no complete clause table for this framework, so clauses "
            "without a finding were not assessed.",
        )
    )
    return AnnexFramework(
        key=key,
        title=_UNTABLED_TITLES.get(key, key),
        version="-",
        mapping_table=FINDINGS_ONLY,
        mapping_version="-",
        rows=tuple(rows),
    )


def build_annex(
    doc: ReportDocument,
    frameworks: Iterable[str] | None = None,
    *,
    knowledge_base: KnowledgeBase | None = None,
) -> ComplianceAnnex:
    """The annex of ``doc`` over ``frameworks`` (``reporting.compliance`` keys), in their order.

    None means the default selection; an empty selection gives an annex without a framework.

    Without a knowledge base (the data tables are missing), every selected framework is shown
    as findings-only, so the annex still says what it found and what it could not assess.
    """
    selected = DEFAULT_FRAMEWORKS if frameworks is None else frameworks
    keys = list(dict.fromkeys(str(key) for key in selected))
    kb = (
        knowledge_base
        if knowledge_base is not None
        else load_knowledge_base(
            editions=Editions(
                doc.rating_method.owasp_edition or None,
                doc.rating_method.cwe_top25_edition or None,
            )
        )
    )
    evidence = _evidence(doc, kb)
    assessed = doc.coverage.files_analysed > 0 or bool(doc.coverage.files_reviewed)
    built: list[AnnexFramework] = []
    for key in keys:
        if kb is not None and key in kb.frameworks:
            built.append(_controls_framework(key, kb, evidence, assessed=assessed))
        elif kb is not None and key == OWASP_TOP10:
            built.append(_owasp_framework(kb, evidence, assessed=assessed))
        elif kb is not None and key == CWE_TOP25:
            built.append(_top25_framework(kb, evidence, assessed=assessed))
        elif kb is not None and key == CATEGORY_SCHEME:
            built.append(_category_framework(kb, evidence, assessed=assessed))
        elif kb is not None and key in kb.standards:
            built.append(_standard_framework(kb.standards[key], evidence, assessed=assessed))
        else:
            built.append(_untabled_framework(key, evidence))
    return ComplianceAnnex(
        report_id=doc.report_id,
        project=doc.project_name,
        frameworks=tuple(built),
        assessed=assessed,
    )


__all__ = [
    "ANNEX_DISCLAIMER",
    "DEFAULT_FRAMEWORKS",
    "DRAFT_NOTE",
    "NO_FRAMEWORK_NOTE",
    "STATUS_LABELS",
    "AnnexFramework",
    "AnnexRow",
    "AnnexStatus",
    "ComplianceAnnex",
    "build_annex",
]
