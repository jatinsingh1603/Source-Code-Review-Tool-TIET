"""One CSV row per finding, for trackers and regulator-facing finding tables.

Owning epic: E31 (E31-03).

Named ``csv.py`` to match the renderer list of docs/ARCHITECTURE.md section 3 (repository
layout); ``import csv`` below is still the standard library, because Python 3 imports are
absolute. The column set follows the observation table of SEBI's CSCRF Annexure-A and CERT-In's
audit guidelines (docs/research/REFERENCE.md section 12.4); ``reporting.csv.columns`` reorders or
subsets it. Every cell goes through :func:`codekavach.report.render.cells.neutralise_cell`,
lines end with CRLF as RFC 4180 has it, and a BOM is written only when asked for. Snippet text
is not a column: a multi-line code block in a cell is unusable and is where an injection hides.
"""

import csv
import io
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Final

from codekavach.config.models.reporting import CSV_COLUMN_NAMES, ReportingSettings
from codekavach.report.model.document import ReportDocument
from codekavach.report.model.finding_view import FindingView
from codekavach.report.render.cells import cell_text, neutralise_cell
from codekavach.report.render.markdown import write_text
from codekavach.report.render.theme import Theme

CSV_COLUMNS: Final = CSV_COLUMN_NAMES


def safe_cell(value: object) -> str:
    """A cell value a spreadsheet will not evaluate as a formula (CWE-1236)."""
    return cell_text(value)


def scan_display_id(doc: ReportDocument) -> str:
    """The scan id a reader knows: the dashboard's ``SCN-6B14BE``, else the pipeline id."""
    return doc.scan_reference or str(doc.scan.id)


def _optional(value: object) -> object:
    """An absent rating is an empty cell, never a zero or a false."""
    return "" if value is None else value


def _kev(value: bool | None) -> str:
    return "" if value is None else ("yes" if value else "no")


_CELLS: Final[dict[str, Callable[[FindingView, str], object]]] = {
    "report_id": lambda v, _: v.report_id,
    "title": lambda v, _: v.title,
    "severity": lambda v, _: v.severity,
    "confidence": lambda v, _: v.confidence,
    "status": lambda v, _: v.status,
    "cwe": lambda v, _: "; ".join(f"CWE-{c}" for c in v.cwe),
    "cwe_name": lambda v, _: "; ".join(v.cwe_names),
    "owasp": lambda v, _: "; ".join(o.clause or "" for o in v.owasp),
    "asvs": lambda v, _: "; ".join(v.asvs),
    "cvss4_vector": lambda v, _: _optional(v.rating.cvss4_vector),
    "cvss4_score": lambda v, _: _optional(v.rating.cvss4_score),
    "cvss4_nomenclature": lambda v, _: _optional(v.rating.cvss4_nomenclature),
    "cvss31_vector": lambda v, _: _optional(v.rating.cvss31_vector),
    "epss": lambda v, _: _optional(v.rating.epss),
    "kev": lambda v, _: _kev(v.rating.kev),
    "ssvc_decision": lambda v, _: _optional(v.rating.ssvc_decision),
    "file": lambda v, _: v.primary_path,
    "start_line": lambda v, _: v.primary_line,
    "symbol": lambda v, _: _optional(v.symbol),
    "component": lambda v, _: v.primary_path.split("/", 1)[0] if "/" in v.primary_path else "",
    "language": lambda v, _: v.language,
    "detected_by": lambda v, _: "; ".join(v.detected_by),
    "first_seen_scan": lambda v, _: _optional(v.first_seen_scan_id),
    "fingerprint": lambda v, _: v.fingerprint,
    "compliance": lambda v, _: "; ".join(c.label for c in v.compliance),
    "recommendation_short_term": lambda v, _: v.remediation_short_term,
    "recommendation_long_term": lambda v, _: v.remediation_long_term,
    "scan_id": lambda _, scan_id: scan_id,
    "change": lambda v, _: _optional(v.change),
    "decision": lambda v, _: v.decision.state if v.decision else "",
    "decision_reason": lambda v, _: (v.decision.reason or v.decision.why) if v.decision else "",
    "decision_approved_by": lambda v, _: _optional(v.decision and v.decision.approved_by),
    "decision_expires": lambda v, _: _optional(v.decision and v.decision.expires),
    "gate_mode": lambda v, _: _optional(v.gate_mode),
    "gate_reason": lambda v, _: _optional(v.gate_label),
}


def finding_row(
    view: FindingView, scan_id: str = "", columns: Sequence[str] = CSV_COLUMNS
) -> list[str]:
    """One neutralised row of ``columns`` for ``view`` found by the scan ``scan_id``."""
    return [cell_text(_CELLS[name](view, scan_id)) for name in columns]


def build_csv(doc: ReportDocument, settings: ReportingSettings | None = None) -> str:
    """The CSV text of ``doc``: a header row, then one row per finding in report order."""
    columns = tuple(settings.csv.columns) if settings else CSV_COLUMNS
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\r\n")
    writer.writerow([neutralise_cell(name) for name in columns])
    scan_id = scan_display_id(doc)
    for view in doc.views:
        writer.writerow(finding_row(view, scan_id, columns))
    return buffer.getvalue()


class CsvRenderer:
    """One row per finding, for trackers and regulator finding tables."""

    format = "csv"
    extension = "csv"
    binary = False

    def render(
        self, doc: ReportDocument, out: Path, *, theme: Theme | None = None, context: Any = None
    ) -> Path:
        """Write ``doc`` to ``out``."""
        settings = context if isinstance(context, ReportingSettings) else None
        return write_text(out, build_csv(doc, settings), bom=bool(settings and settings.csv.bom))
