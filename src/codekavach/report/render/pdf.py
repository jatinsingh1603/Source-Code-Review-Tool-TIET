"""The PDF report, produced from the HTML template through its paged-media styles.

Owning epic: E13. MVP; extended by E31 (E31-02): full-bleed cover, linked table of contents with
page numbers, running header with the classification, footer with the report id and page x of y,
and PDF bookmarks from the headings. ``reporting.pdf.tagged`` asks for tagged PDF/UA-1 output;
when the installed engine cannot produce it the PDF is written untagged, with a note on the
renderer and a limitation in the document. ``SOURCE_DATE_EPOCH`` fixes the metadata dates, so
two untagged renders of the same document are byte-identical; WeasyPrint does not yet write the
PDF/UA structure tree in a reproducible order, so tagged renders agree in text and pages only.

WeasyPrint is an optional dependency (the ``reports`` extra) and needs the Pango system libraries.
When either is missing the renderer raises ``PdfUnavailableError`` (a ``RenderError`` with reason
code ``missing_optional_extra`` or ``missing_system_library``) and the report command lists the
format as not written; ``PdfRenderer.check_prerequisites()`` says so beforehand without raising; the
HTML report is the same document and stays available. The fetcher given to WeasyPrint refuses every
URL, so rendering can never make a network request or read a file.
"""

import contextlib
import datetime as dt
import io
import os
from pathlib import Path
from types import ModuleType
from typing import Any

from codekavach.config.models.reporting import ReportingSettings
from codekavach.core.log import get_logger
from codekavach.report.model.document import ReportDocument
from codekavach.report.model.scope import Limitation
from codekavach.report.render.annex import annex_for
from codekavach.report.render.base import RenderError
from codekavach.report.render.html import render_html
from codekavach.report.render.signing import check_signing, signed
from codekavach.report.render.theme import Theme

_log = get_logger("codekavach.report")


class PdfUnavailableError(RenderError, RuntimeError):
    """The PDF engine or its system libraries are not installed."""

    def __init__(self, message: str, *, reason_code: str = "missing_system_library") -> None:
        super().__init__(message, reason_code=reason_code)


def _refuse(url: str, *args: Any, **kwargs: Any) -> Any:
    raise ValueError("the report references no external resource")


def _import_weasyprint() -> ModuleType:
    """The ``weasyprint`` module, imported without letting it write to standard output.

    When the Pango libraries are missing, WeasyPrint prints an installation banner to standard
    output before it raises, which would corrupt ``--json`` output. The banner is kept for the
    debug log and the caller reports the missing engine in its own words.

    Raises:
        ImportError: WeasyPrint is not installed.
        OSError: its system libraries cannot be loaded.
    """
    banner = io.StringIO()
    try:
        with contextlib.redirect_stdout(banner):
            import weasyprint  # type: ignore[import-untyped]  # noqa: PLC0415 - optional
    finally:
        if banner.getvalue().strip():
            _log.debug("weasyprint_import_output", output=banner.getvalue().strip())
    return weasyprint  # type: ignore[no-any-return]


def check_prerequisites() -> tuple[str, ...]:
    """What is missing for the PDF renderer, empty when it can render."""
    try:
        _import_weasyprint()
    except (ImportError, OSError):
        return ("weasyprint (pip install 'codekavach[reports]') and the Pango libraries",)
    return ()


class PdfRenderer:
    """Writes the report as a paginated A4 PDF."""

    format = "pdf"
    extension = "pdf"
    binary = True
    requires: tuple[str, ...] = ("weasyprint",)

    def __init__(self) -> None:
        self.notes: list[str] = []

    def check_prerequisites(self) -> tuple[str, ...]:
        """What is missing to write a PDF, empty when it can; never raises."""
        return check_prerequisites()

    def render(
        self,
        doc: ReportDocument,
        out: Path,
        *,
        theme: Theme | None = None,
        context: Any = None,
        project_root: Path | None = None,
    ) -> Path:
        """Write ``doc`` to ``out``, signed when ``reporting.integrity.sign_pdf`` asks for it.

        Raises:
            PdfUnavailableError: WeasyPrint or its system libraries cannot be loaded.
            RenderError: a signature was asked for and cannot be made (``signed``).
        """
        integrity = getattr(context, "integrity", None)
        check_signing(integrity, project_root=project_root)
        try:
            weasyprint = _import_weasyprint()
        except ImportError as error:
            raise PdfUnavailableError(
                "the PDF engine is not installed", reason_code="missing_optional_extra"
            ) from error
        except OSError as error:
            raise PdfUnavailableError(
                "the PDF engine's system libraries are missing",
                reason_code="missing_system_library",
            ) from error
        out.parent.mkdir(parents=True, exist_ok=True)
        settings = context if isinstance(context, ReportingSettings) else ReportingSettings()
        created = source_date()
        annex = annex_for(doc, context)

        def page(document: ReportDocument) -> Any:
            html = render_html(
                document, pdf=True, theme=theme, annex=annex,
                page_size=settings.pdf.page_size, created=created,
            )  # fmt: skip
            return weasyprint.HTML(string=html, url_fetcher=_refuse)

        self.notes = []
        if settings.pdf.tagged:
            try:
                pdf = page(doc).write_pdf(pdf_variant=PDF_UA, pdf_tags=True)
            except (ValueError, TypeError, KeyError, NotImplementedError, AttributeError) as error:
                _log.warning("report_pdf_untagged", reason=type(error).__name__)
                self.notes.append(UNTAGGED_NOTE)
                doc = doc.model_copy(
                    update={"limitations": (*doc.limitations, UNTAGGED_LIMITATION)}
                )
                pdf = page(doc).write_pdf()
        else:
            pdf = page(doc).write_pdf()
        out.write_bytes(signed(pdf, integrity, project_root=project_root))
        return out


PDF_UA = "pdf/ua-1"
UNTAGGED_NOTE = "the PDF engine could not produce tagged PDF/UA output; the PDF is untagged"
UNTAGGED_LIMITATION = Limitation(
    id="pdf-untagged",
    kind="accessibility",
    statement=(
        "The PDF is untagged: the installed PDF engine could not produce PDF/UA output, so "
        "screen readers get less structure than the HTML report offers."
    ),
)


def source_date() -> str | None:
    """``SOURCE_DATE_EPOCH`` as an ISO date-time for the PDF metadata, or ``None``.

    With it set, two renders of the same document produce byte-identical files.
    """
    raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if not raw.isdigit():
        return None
    return dt.datetime.fromtimestamp(int(raw), tz=dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
