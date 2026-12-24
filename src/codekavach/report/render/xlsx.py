"""The XLSX tracker: formatted sheets a GRC team can work in.

Owning epic: E31 (E31-03).

Sheets: Summary (KPIs, severity table and a native chart), Findings (one row per finding with a
frozen header, filters, severity fills, and Owner, Due date and Status columns with validation),
Roadmap, Compliance and Privacy. XlsxWriter is told never to turn a string into a formula or a
URL, and every cell value passes through the same formula guard as the CSV export.
"""

import os
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from codekavach.config.models.reporting import ReportingSettings, XlsxSettings
from codekavach.core.models.enums import FindingStatus
from codekavach.report.model.document import ReportDocument
from codekavach.report.render.cells import cell_text as safe_cell
from codekavach.report.render.charts import severity_colour
from codekavach.report.render.csv import CSV_COLUMNS, finding_row, scan_display_id
from codekavach.report.render.html import compliance_rows, disclosure_label
from codekavach.report.render.theme import DEFAULT_THEME, Theme

_DUE_DAYS: Final = {"critical": 7, "high": 30, "medium": 90, "low": 180, "info": 365}


def _is_number(value: str) -> bool:
    try:
        float(value)
    except ValueError:
        return False
    return True


_STATUSES: Final = [status.value for status in FindingStatus]
_NUMBERS: Final = frozenset({"start_line", "cvss4_score", "epss"})
_MONO: Final = frozenset({"fingerprint", "cvss4_vector", "cvss31_vector", "file"})
# Findings sheet headings; any other column is its CSV name in sentence case.
_HEADINGS: Final = {
    "report_id": "Report ID",
    "cwe": "CWE",
    "owasp": "OWASP",
    "asvs": "ASVS",
    "cvss4_score": "CVSS 4.0 score",
    "cvss4_vector": "CVSS 4.0 vector",
    "cvss31_vector": "CVSS 3.1 vector",
    "cvss4_nomenclature": "CVSS 4.0 nomenclature",
    "cwe_name": "CWE name",
    "epss": "EPSS",
    "kev": "KEV",
    "ssvc_decision": "SSVC decision",
    "due_date": "Due date",
}


def created_at(doc: ReportDocument) -> datetime:
    """The workbook's creation date: ``SOURCE_DATE_EPOCH`` when set, else the report's own.

    XlsxWriter stamps the creation time into ``docProps/core.xml``; a fixed date is what makes
    two runs over one document byte-identical (reproducible-builds.org's convention).
    """
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if epoch.isdigit():
        return datetime.fromtimestamp(int(epoch), tz=UTC).replace(tzinfo=None)
    return doc.generated_at.astimezone(UTC).replace(tzinfo=None)


def due_date(doc: ReportDocument, severity: str) -> str:
    """A suggested due date from the severity's remediation window, as ISO-8601 text.

    Text, not an Excel date, so no locale-dependent serial number appears in the file.
    """
    base = doc.generated_at.astimezone(UTC).date()
    return (base + timedelta(days=_DUE_DAYS.get(severity, 90))).isoformat()


class XlsxUnavailableError(RuntimeError):
    """XlsxWriter is not installed."""

    reason_code = "missing_optional_extra"


class XlsxRenderer:
    """Writes the report as an Excel workbook."""

    format = "xlsx"
    extension = "xlsx"
    binary = True

    def render(  # noqa: PLR0912, PLR0915 - one workbook, written sheet by sheet
        self, doc: ReportDocument, out: Path, *, theme: Theme | None = None, context: Any = None
    ) -> Path:
        """Write ``doc`` to ``out``."""
        try:
            import xlsxwriter  # type: ignore[import-untyped]  # noqa: PLC0415 - optional extra
        except ImportError as error:
            raise XlsxUnavailableError("install the reports extra for XLSX output") from error
        t = theme or DEFAULT_THEME
        options = context.xlsx if isinstance(context, ReportingSettings) else XlsxSettings()
        out.parent.mkdir(parents=True, exist_ok=True)
        book = xlsxwriter.Workbook(
            str(out),
            {
                "strings_to_formulas": False,
                "strings_to_urls": False,
                "strings_to_numbers": False,
            },
        )
        book.set_properties(
            {
                "title": f"{doc.title}: {doc.project_name}",
                "subject": doc.report_id,
                "author": doc.organisation,
                "company": doc.organisation,
                "comments": f"Classification: {doc.classification}",
                "created": created_at(doc),
            }
        )
        title = book.add_format({"bold": True, "font_size": 18, "font_color": t.brand})
        sub = book.add_format({"font_color": t.muted, "italic": True})
        head = book.add_format(
            {
                "bold": True,
                "font_color": "#FFFFFF",
                "bg_color": t.brand_dark,
                "border": 1,
                "text_wrap": True,
                "valign": "top",
            }
        )
        cell = book.add_format({"text_wrap": True, "valign": "top", "border": 1})
        mono = book.add_format(
            {"font_name": "Consolas", "font_size": 9, "valign": "top", "border": 1}
        )
        score = book.add_format({"num_format": "0.0", "valign": "top", "border": 1})
        sev_fmt = {
            name: book.add_format(
                {
                    "bold": True,
                    "font_color": "#FFFFFF",
                    "bg_color": t.severity(name),
                    "align": "center",
                    "valign": "top",
                    "border": 1,
                }
            )
            for name in ("critical", "high", "medium", "low", "info")
        }
        kpi = book.add_format({"bold": True, "font_size": 20, "align": "center"})
        kpi_label = book.add_format({"font_color": t.muted, "align": "center"})

        # Summary
        ws = book.add_worksheet("Summary")
        ws.hide_gridlines(2)
        ws.set_column(0, 0, 26)
        ws.set_column(1, 6, 16)
        ws.write(0, 0, safe_cell(f"{doc.title}: {doc.project_name}"), title)
        ws.write(1, 0, safe_cell(f"{doc.report_id} · {doc.classification}"), sub)
        rows = [
            ("Prepared for", doc.prepared_for),
            *([("Prepared by", doc.organisation)] if doc.organisation else []),
            (
                "Scan",
                f"{doc.scan_reference} ({doc.scan.id})" if doc.scan_reference else str(doc.scan.id),
            ),
            ("Generated", doc.generated_at.strftime("%Y-%m-%d %H:%M UTC")),
            ("Overall risk", doc.facts.posture if doc.facts else "n/a"),
            *([("Change", doc.change.sentence)] if doc.change.asked else []),
            ("Privacy level", str(doc.scan.privacy_level.value)),
            ("Provider / model", f"{doc.scan.provider or 'none'} / {doc.scan.model or 'none'}"),
        ]
        for index, (key, value) in enumerate(rows, start=3):
            ws.write(index, 0, key, book.add_format({"bold": True}))
            ws.write(index, 1, safe_cell(value))
        counts = list(doc.facts.by_severity) if doc.facts else []
        base = 3 + len(rows) + 1
        for col, (name, count) in enumerate(counts, start=1):
            ws.write(base, col, count, kpi)
            ws.write(base + 1, col, name.title(), kpi_label)
        table = base + 3
        ws.write(table, 0, "Severity", head)
        ws.write(table, 1, "Findings", head)
        for index, (name, count) in enumerate(counts, start=1):
            ws.write(table + index, 0, name.title(), sev_fmt[name])
            ws.write(table + index, 1, count, cell)
        if counts:
            chart = book.add_chart({"type": "bar"})
            chart.add_series(
                {
                    "name": "Findings",
                    "categories": ["Summary", table + 1, 0, table + len(counts), 0],
                    "values": ["Summary", table + 1, 1, table + len(counts), 1],
                    "points": [{"fill": {"color": severity_colour(t, name)}} for name, _ in counts],
                    "data_labels": {"value": True},
                }
            )
            chart.set_title({"name": "Findings by severity"})
            chart.set_legend({"none": True})
            chart.set_y_axis({"reverse": True})
            ws.insert_chart(table, 3, chart, {"x_scale": 1.1, "y_scale": 0.9})

        breakdowns = (
            ("Status", Counter(v.status for v in doc.views)),
            ("Language", Counter(v.language for v in doc.views)),
            ("CWE", Counter(v.cwe_label for v in doc.views)),
        )
        row_at = table + max(len(counts), 1) + 2
        for label, counter in breakdowns:
            ws.write(row_at, 0, label, head)
            ws.write(row_at, 1, "Findings", head)
            for offset, (name, count) in enumerate(sorted(counter.items()), start=1):
                ws.write_string(row_at + offset, 0, safe_cell(name or "unknown"), cell)
                ws.write_number(row_at + offset, 1, count, cell)
            row_at += len(counter) + 2

        # Findings
        wf = book.add_worksheet("Findings")
        trackers = list(options.tracker_columns)
        columns = [*CSV_COLUMNS, *trackers]
        widths = {
            "title": 48,
            "cwe_name": 30,
            "recommendation_short_term": 60,
            "recommendation_long_term": 60,
            "compliance": 40,
            "file": 34,
            "fingerprint": 30,
            "cvss4_vector": 30,
            "cvss31_vector": 30,
            "owner": 18,
            "due_date": 12,
            "target_sprint": 14,
            "decision_reason": 48,
            "gate_reason": 48,
            "notes": 30,
        }
        for col, name in enumerate(columns):
            wf.write(0, col, _HEADINGS.get(name, name.replace("_", " ").capitalize()), head)
            wf.set_column(col, col, widths.get(name, 13))
        wf.freeze_panes(1, 2)
        wf.set_row(0, 30)
        scan_id = scan_display_id(doc)
        for row, view in enumerate(doc.views, start=1):
            values = finding_row(view, scan_id)
            for col, (name, value) in enumerate(zip(CSV_COLUMNS, values, strict=True)):
                if name in _NUMBERS and _is_number(value):
                    # A number, not text, so the column sorts and filters as a score.
                    number = float(value)
                    fmt = score if name == "cvss4_score" else cell
                    wf.write_number(row, col, int(number) if name == "start_line" else number, fmt)
                else:
                    wf.write_string(row, col, value, mono if name in _MONO else cell)
            for offset, name in enumerate(trackers, start=len(CSV_COLUMNS)):
                text = due_date(doc, view.severity) if name == "due_date" else ""
                wf.write_string(row, offset, text, cell)
        last = max(len(doc.views), 1)
        wf.autofilter(0, 0, last, len(columns) - 1)
        severity_col = CSV_COLUMNS.index("severity")
        for name, fmt in sev_fmt.items():
            wf.conditional_format(
                1,
                severity_col,
                last,
                severity_col,
                {"type": "cell", "criteria": "==", "value": f'"{name}"', "format": fmt},
            )
        status_col = CSV_COLUMNS.index("status")
        wf.data_validation(
            1, status_col, last, status_col, {"validate": "list", "source": _STATUSES}
        )

        # Roadmap
        wr = book.add_worksheet("Roadmap")
        for col, (name, width) in enumerate(
            (("Priority", 10), ("Lane", 14), ("Window", 16), ("Weakness", 32), ("Action", 70),
             ("Effort", 10), ("Findings", 40))
        ):  # fmt: skip
            wr.write(0, col, name, head)
            wr.set_column(col, col, width)
        wr.freeze_panes(1, 0)
        for row, item in enumerate(doc.roadmap, start=1):
            for col, value in enumerate(
                (item.priority, item.lane, item.window, item.theme, item.action, item.effort,
                 ", ".join(item.report_ids))
            ):  # fmt: skip
                wr.write_string(row, col, safe_cell(value), cell)

        # What a suppression or the baseline names, in effect or not
        if doc.settled.shown:
            wd = book.add_worksheet("Suppressed and known")
            for col, (name, width) in enumerate(
                (("Finding", 18), ("Severity", 10), ("Title", 44), ("Location", 40),
                 ("Decision", 30), ("Why", 60), ("Approved by", 24), ("Until", 12),
                 ("Entry", 40), ("Without effect because", 44))
            ):  # fmt: skip
                wd.write(0, col, name, head)
                wd.set_column(col, col, width)
            wd.freeze_panes(1, 0)
            lines = [
                (item.report_id, item.severity, item.title, item.location,
                 item.decision.label, item.decision.why, item.decision.who, item.decision.until,
                 item.decision.place, item.decision.reason or "")
                for item in doc.settled.rows
            ]  # fmt: skip
            lines += [
                ("", "", text, "", "", "", "", "", "", "")
                for text in (*doc.settled.sentences, *doc.settled.problems)
            ]
            for row, line in enumerate(lines, start=1):
                for col, value in enumerate(line):
                    wd.write_string(row, col, safe_cell(value), cell)

        # What the review did not look at, so that an empty list of findings is not misread
        if doc.limitations:
            wl = book.add_worksheet("Limitations")
            for col, (name, width) in enumerate((("Id", 8), ("Kind", 16), ("Statement", 120))):
                wl.write(0, col, name, head)
                wl.set_column(col, col, width)
            wl.freeze_panes(1, 0)
            for row, limit in enumerate(doc.limitations, start=1):
                for col, value in enumerate((limit.id, limit.kind, limit.statement)):
                    wl.write_string(row, col, safe_cell(value), cell)

        # Suggestions of the model: apart from the findings, and only when there are any
        if doc.discoveries:
            wu = book.add_worksheet("Suggestions")
            for col, (name, width) in enumerate(
                (("Near", 18), ("Suggested issue", 44), ("Reason", 60), ("Status", 40),
                 ("CWE", 10), ("File", 40), ("Line", 8))
            ):  # fmt: skip
                wu.write(0, col, name, head)
                wu.set_column(col, col, width)
            wu.freeze_panes(1, 0)
            for row, each in enumerate(doc.discoveries, start=1):
                for col, value in enumerate(
                    (each.near or "no finding", each.title, each.reason, each.status,
                     f"CWE-{each.cwe}", each.path, str(each.line))
                ):  # fmt: skip
                    wu.write_string(row, col, safe_cell(value), cell)

        # Access-control map: every route, not only those with a finding
        if doc.access.rows:
            wm = book.add_worksheet("Access control")
            for col, (name, width) in enumerate(
                (("Method", 10), ("Route", 44), ("Needs attention", 16), ("Who may call it", 30),
                 ("Guards", 50), ("Record it names", 28), ("Changes something", 18),
                 ("Handler", 36), ("File", 40), ("Line", 8))
            ):  # fmt: skip
                wm.write(0, col, name, head)
                wm.set_column(col, col, width)
            wm.freeze_panes(1, 0)
            for row, route in enumerate(doc.access.rows, start=1):
                for col, value in enumerate(
                    (route.method, route.route, "yes" if route.attention else "no",
                     route.protection_label, "; ".join(route.guards), route.ownership_label,
                     "yes" if route.changes_state else "no", route.handler, route.path,
                     str(route.line))
                ):  # fmt: skip
                    wm.write_string(row, col, safe_cell(value), cell)
            wm.autofilter(0, 0, len(doc.access.rows), 9)

        # Compliance
        wc = book.add_worksheet("Compliance") if options.include_compliance_sheet else None
        if wc is not None:
            for col, (name, width) in enumerate(
                (("Framework", 24), ("Control", 16), ("Title", 44), ("Findings", 60))
            ):
                wc.write(0, col, name, head)
                wc.set_column(col, col, width)
            wc.freeze_panes(1, 0)
            for row, annex in enumerate(compliance_rows(doc), start=1):
                wc.write_string(row, 0, safe_cell(annex.framework), cell)
                wc.write_string(row, 1, safe_cell(annex.clause), cell)
                wc.write_string(row, 2, safe_cell(annex.title or ""), cell)
                wc.write_string(row, 3, safe_cell(", ".join(annex.ids)), cell)

        # Privacy
        att = doc.privacy_attestation
        if att is not None:
            wp = book.add_worksheet("Privacy")
            wp.set_column(0, 0, 32)
            wp.set_column(1, 1, 80)
            wp.write(0, 0, "Privacy attestation", title)
            facts = [
                ("Privacy level", att.default_level),
                ("Provider / model", f"{att.provider or 'none'} / {att.model or 'none'}"),
                *((("Recipient of payloads", att.provider_terms),) if att.provider_terms else ()),
                ("Ledger entries", str(att.ledger_entries)),
                ("Payloads sent / blocked", f"{att.requests_sent} / {att.requests_blocked}"),
                *(
                    (("Told to coding assistants", att.assistant_answers),)
                    if att.assistant_answers
                    else ()
                ),
                *((f"Requests to {name}", asked) for name, asked in att.recipients),
                ("Tokens (prompt)", str(att.tokens_prompt)),
                ("Ledger head hash", att.ledger_head_hash or "none"),
                ("Chain verification", att.chain_text),
                ("Zero-leak check", att.zero_leak.text),
                (
                    "Placeholders",
                    ", ".join(f"{k}: {v}" for k, v in att.placeholders_by_type) or "none",
                ),
                *((disclosure_label(name), value) for name, value in att.disclosure),
                ("Not covered", att.not_covered),
            ]
            for row, (key, value) in enumerate(facts, start=2):
                wp.write_string(row, 0, key, head)
                wp.write_string(row, 1, safe_cell(value), cell)
        # Printed or saved as PDF, each sheet is one page wide (the Findings sheet spread over
        # 160 portrait pages), with the heading row repeated and the report id in the footer.
        for sheet in book.worksheets():
            sheet.set_paper(9)  # A4
            sheet.set_landscape()
            sheet.fit_to_pages(1, 0)
            sheet.set_footer(f"&L{_footer_text(doc.report_id)}&RPage &P of &N")
            if sheet.name != "Summary":
                sheet.repeat_rows(0)
        book.close()
        return out


def _footer_text(text: str) -> str:
    """``text`` for an Excel header or footer, where ``&`` starts a control code."""
    return text.replace("&", "&&")
