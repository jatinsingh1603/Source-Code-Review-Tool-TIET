"""Machine-readable exports: SARIF 2.1.0, JSON, CSV and Markdown, by their old import path.

Owning epic: E31 (E31-03).

The renderers live in :mod:`codekavach.report.render.sarif`, :mod:`~codekavach.report.render.json`,
:mod:`~codekavach.report.render.csv` and :mod:`~codekavach.report.render.markdown`; this module
keeps the names that callers and plugins already import from here.
"""

from codekavach.report.render.cells import neutralise_cell
from codekavach.report.render.csv import (
    CSV_COLUMNS,
    CsvRenderer,
    build_csv,
    finding_row,
    safe_cell,
    scan_display_id,
)
from codekavach.report.render.json import JSON_SCHEMA_ID, JsonRenderer, build_json
from codekavach.report.render.markdown import (
    MARKDOWN_LIMIT,
    TRUNCATION_MARKER,
    MarkdownRenderer,
    MdRenderer,
    build_markdown,
    md,
    md_prose,
)
from codekavach.report.render.sarif import (
    INFORMATION_URI,
    MAX_SARIF_RESULTS,
    SARIF_SCHEMA,
    SarifRenderer,
    build_sarif,
)

__all__ = [
    "CSV_COLUMNS",
    "INFORMATION_URI",
    "JSON_SCHEMA_ID",
    "MARKDOWN_LIMIT",
    "MAX_SARIF_RESULTS",
    "SARIF_SCHEMA",
    "TRUNCATION_MARKER",
    "CsvRenderer",
    "JsonRenderer",
    "MarkdownRenderer",
    "MdRenderer",
    "SarifRenderer",
    "build_csv",
    "build_json",
    "build_markdown",
    "build_sarif",
    "finding_row",
    "md",
    "md_prose",
    "neutralise_cell",
    "safe_cell",
    "scan_display_id",
]
