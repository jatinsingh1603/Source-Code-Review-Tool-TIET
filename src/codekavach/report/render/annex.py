"""The compliance annex as a standalone HTML, PDF or Word document, and as a report section.

Owning epic: E31 (E31-04). Every output renders the one ``ComplianceAnnex`` model that
``build_annex`` makes, so the section inside the report and the standalone annex list the same
rows. The renderer is registered as ``annex``; ``reporting.formats`` cannot list it yet because
that setting is typed by the ``ReportFormat`` enum, so it is reached through
``codekavach report --format annex``. The output follows the suffix of the target path:
``.pdf`` writes a PDF through WeasyPrint, ``.docx`` a Word document, anything else HTML.

Which frameworks appear comes from the render context: ``{"frameworks": [...]}``, or the
``reporting`` settings (``reporting.annex.frameworks``, else ``reporting.compliance``), or the
default of ``reporting.compliance`` when there is no context. A framework that was not selected is
not shown at all, so an empty ``reporting.compliance`` gives an annex that says none was selected.
"""

from collections.abc import Iterable
from pathlib import Path
from typing import Any, Final

from markupsafe import Markup

from codekavach.report.model.annex import NO_FRAMEWORK_NOTE, ComplianceAnnex, build_annex
from codekavach.report.model.document import ReportDocument
from codekavach.report.render.base import RenderError
from codekavach.report.render.theme import DEFAULT_THEME, Theme

ANNEX_TEMPLATE: Final = "html/annex.html.j2"
ANNEX_SCHEMA: Final = "codekavach.compliance-annex/v1"
STATUS_SEVERITY: Final[dict[str, str]] = {
    "evidence_provided": "high",
    "no_findings": "info",
    "not_assessed": "low",
}


def _values(items: Iterable[Any]) -> tuple[str, ...]:
    return tuple(str(getattr(item, "value", item)) for item in items)


def annex_frameworks(context: Any) -> tuple[str, ...] | None:
    """The framework keys a render context selects, or None when it says nothing about them."""
    if isinstance(context, dict):
        chosen = context.get("frameworks")
        return _values(chosen) if chosen else None
    annex = getattr(context, "annex", None)
    chosen = getattr(annex, "frameworks", None) or getattr(context, "compliance", None)
    return _values(chosen) if chosen is not None else None


def annex_for(doc: ReportDocument, context: Any = None) -> ComplianceAnnex:
    """The annex of ``doc`` for the frameworks ``context`` selects."""
    return build_annex(doc, annex_frameworks(context))


def annex_data(annex: ComplianceAnnex) -> dict[str, Any]:
    """The annex as plain data, for the golden file and machine readers."""
    return {
        "schema": ANNEX_SCHEMA,
        "report_id": annex.report_id,
        "assessed": annex.assessed,
        "disclaimer": annex.disclaimer,
        "frameworks": [
            {
                "key": framework.key,
                "title": framework.title,
                "version": framework.version,
                "review": framework.review,
                "mapping_table": framework.mapping_table,
                "mapping_version": framework.mapping_version,
                "note": framework.note,
                "rows": [
                    {
                        "clause": row.clause,
                        "title": row.title,
                        "status": row.status,
                        "report_ids": list(row.report_ids),
                        "basis": row.basis,
                        "contribution": row.contribution,
                        "mapping_table": row.mapping_table,
                        "mapping_version": row.mapping_version,
                    }
                    for row in framework.rows
                ],
            }
            for framework in annex.frameworks
        ],
    }


def render_annex_html(
    annex: ComplianceAnnex, doc: ReportDocument, *, theme: Theme | None = None, pdf: bool = False
) -> str:
    """The standalone annex page."""
    from codekavach.report.render.html import (  # noqa: PLC0415 - avoids an import cycle
        REPORT_CSP,
        _css_source,
        report_environment,
        running_header,
    )

    chosen = theme or DEFAULT_THEME
    css = _css_source("html/report.css", chosen)
    if pdf:
        header = running_header(doc.classification).upper()
        footer = running_header(f"{doc.report_id} {doc.project_name}")
        css += _css_source("html/pdf.css", chosen, header=header, footer=footer)
    else:
        css += _css_source("html/screen.css", chosen)
    return (
        report_environment()
        .get_template(ANNEX_TEMPLATE)
        .render(
            doc=doc,
            annex=annex,
            status_severity=STATUS_SEVERITY,
            csp=REPORT_CSP,
            css=Markup(css),  # noqa: S704 - generated from validated theme values
            header=running_header(doc.classification),
        )
    )


def add_annex_docx(builder: Any, annex: ComplianceAnnex, *, heading: str, level: int) -> None:
    """Append the annex to a python-docx builder of ``render.docx`` under ``heading``."""
    theme = builder.theme
    builder.doc.add_heading(heading, level=level)
    builder.para(annex.disclaimer, size=8.5, colour=theme.muted)
    if not annex.assessed:
        builder.para(
            "The scan analysed no file, so no clause is marked as having no findings.",
            size=8.5,
            colour=theme.muted,
        )
    if not annex.frameworks:
        builder.para(NO_FRAMEWORK_NOTE, size=8.5, colour=theme.muted)
    for framework in annex.frameworks:
        builder.doc.add_heading(f"{framework.title} {framework.version}".strip(), level=level + 1)
        builder.para(
            f"Mapping table {framework.mapping_table}, version {framework.mapping_version}.",
            size=8,
            colour=theme.muted,
        )
        if framework.note:
            builder.para(framework.note, size=8, colour=theme.muted)
        builder.table(
            ["Clause", "Title", "Status", "Findings", "What CodeKavach contributed"],
            [
                [
                    row.clause or "(section)",
                    row.title,
                    row.status_label,
                    ", ".join(row.report_ids),
                    row.contribution,
                ]
                for row in framework.rows
            ],
            [20, 46, 22, 30, 56],
        )


class ComplianceAnnexRenderer:
    """Writes the compliance annex as a standalone document (HTML, PDF or Word by suffix)."""

    format = "annex"
    extension = "annex.html"
    binary = False

    def render(
        self, doc: ReportDocument, out: Path, *, theme: Theme | None = None, context: Any = None
    ) -> Path:
        """Write the annex of ``doc`` to ``out``.

        Raises:
            RenderError: the PDF engine or python-docx is not installed
                (``missing_system_library``, ``missing_optional_extra``).
        """
        annex = annex_for(doc, context)
        out.parent.mkdir(parents=True, exist_ok=True)
        suffix = out.suffix.lower()
        if suffix == ".pdf":
            self._pdf(annex, doc, out, theme)
        elif suffix == ".docx":
            self._docx(annex, doc, out, theme)
        else:
            page = render_annex_html(annex, doc, theme=theme)
            out.write_text(page, encoding="utf-8", newline="\n")
        return out

    @staticmethod
    def _pdf(annex: ComplianceAnnex, doc: ReportDocument, out: Path, theme: Theme | None) -> None:
        from codekavach.report.render import pdf  # noqa: PLC0415 - optional engine

        try:
            weasyprint = pdf._import_weasyprint()
        except (ImportError, OSError) as error:
            raise RenderError(
                "the PDF engine is not available", reason_code="missing_system_library"
            ) from error
        page = render_annex_html(annex, doc, theme=theme, pdf=True)
        weasyprint.HTML(string=page, url_fetcher=pdf._refuse).write_pdf(str(out))

    @staticmethod
    def _docx(annex: ComplianceAnnex, doc: ReportDocument, out: Path, theme: Theme | None) -> None:
        from codekavach.report.render.docx import _Builder, _xml  # noqa: PLC0415 - import cycle

        try:
            builder = _Builder(theme or DEFAULT_THEME)
        except ImportError as error:
            raise RenderError(
                "install the reports extra for DOCX output", reason_code="missing_optional_extra"
            ) from error
        builder.doc.add_heading(_xml(f"Compliance annex: {doc.project_name}"), level=1)
        builder.para(
            _xml(f"{doc.title} · {doc.report_id} · prepared for {doc.prepared_for}"),
            size=9,
            colour=builder.theme.muted,
        )
        add_annex_docx(builder, annex, heading="Frameworks", level=2)
        props = builder.doc.core_properties
        props.title = _xml(f"Compliance annex: {doc.project_name}")
        props.subject = _xml(doc.report_id)
        props.keywords = _xml(doc.classification)
        builder.doc.save(str(out))


__all__ = [
    "ANNEX_SCHEMA",
    "ComplianceAnnexRenderer",
    "add_annex_docx",
    "annex_data",
    "annex_for",
    "annex_frameworks",
    "render_annex_html",
]
