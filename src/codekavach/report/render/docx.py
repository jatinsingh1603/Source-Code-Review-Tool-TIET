"""The Word report, built programmatically with python-docx.

Owning epic: E31 (E31-04).

The document carries the same sections as the HTML and PDF: cover, document control, a table of
contents field, executive summary, scope, methodology, rating method, findings summary, detailed
findings with highlighted, line-numbered evidence, roadmap, privacy attestation and appendices.
Headers carry the classification, footers the report id and a page-number field. Word fills the
table of contents when the document is opened and fields are updated (F9); the placeholder says
so rather than pretending the page numbers are already there.

A client Word template (``reporting.docx.template``) is filled through docxtpl, the
optional ``report-docx-template`` extra (LGPL-2.1-only, ADR-0048), in a sandboxed, autoescaping
Jinja environment. Without it the format fails with ``missing_optional_extra``, unless
``template_fallback`` asks for the programmatic document instead.

Evidence is kept readable and inert: each snippet row is marked so Word does not split it across
pages, a snippet of up to ``KEEP_TOGETHER_LINES`` lines is kept on one page, every code run names
the monospace font for all four scripts as well as through the code style (Word substitutes fonts
silently otherwise) and has proofing switched off. Text never becomes a field: field braces and
formula prefixes stay literal run text, and bidirectional control characters are shown as their
code point so they cannot reorder what the reader sees.
"""

import importlib
import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Final

from codekavach.report.model.access import ACCESS_NOTE
from codekavach.report.model.annex import ComplianceAnnex, build_annex
from codekavach.report.model.decisions import SETTLED_NOTE, SETTLED_TITLE
from codekavach.report.model.document import ReportDocument
from codekavach.report.model.finding_view import (
    DISCOVERY_NOTE,
    EvidenceView,
    FindingView,
    VerdictView,
    dropped_sentence,
)
from codekavach.report.model.scope import Target
from codekavach.report.render.annex import add_annex_docx, annex_data, annex_for
from codekavach.report.render.base import RenderError
from codekavach.report.render.html import disclosure_label
from codekavach.report.render.snippets import token_rows
from codekavach.report.render.theme import DEFAULT_THEME, Theme

MONO: Final = "Consolas"
CODE_STYLE: Final = "CodeKavach Code"
KEEP_TOGETHER_LINES: Final = 40  # a longer snippet may break across pages, row by row
TEMPLATE_EXTRA: Final = "report-docx-template"
# Characters XML 1.0 cannot carry (lxml refuses them): C0 controls other than tab, LF and CR,
# lone surrogates and U+FFFE/U+FFFF. A form feed in scanned source is common.
_XML_INVALID: Final = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")
# Bidirectional controls (Trojan Source): marks, embeddings, overrides and isolates.
_BIDI: Final = re.compile(r"[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def _xml(text: object) -> str:
    """``text`` safe for a Word run.

    Every XML-invalid character becomes U+FFFD and every bidirectional control its visible code
    point, such as ``[U+202E]``.
    """
    cleaned = _XML_INVALID.sub("\ufffd", str(text))
    return _BIDI.sub(lambda match: f"[U+{ord(match.group()):04X}]", cleaned)


class DocxUnavailableError(RuntimeError):
    """python-docx is not installed."""

    reason_code = "missing_optional_extra"


def _hex(value: str) -> str:
    return value.lstrip("#").upper()


class _Builder:
    """Small helpers over one python-docx document."""

    def __init__(self, theme: Theme) -> None:
        import docx  # noqa: PLC0415 - optional extra
        from docx.enum.text import WD_ALIGN_PARAGRAPH  # noqa: PLC0415
        from docx.oxml import OxmlElement  # noqa: PLC0415
        from docx.oxml.ns import qn  # noqa: PLC0415
        from docx.shared import Mm, Pt, RGBColor  # noqa: PLC0415
        from docx.table import _Cell  # noqa: PLC0415

        self.docx, self.align, self.Oxml, self.qn = docx, WD_ALIGN_PARAGRAPH, OxmlElement, qn
        self.Cell = _Cell
        self.Pt, self.Mm, self.RGB = Pt, Mm, RGBColor
        self.theme = theme
        self.doc = docx.Document()
        section = self.doc.sections[0]
        section.page_height, section.page_width = Mm(297), Mm(210)
        section.left_margin = section.right_margin = Mm(18)
        section.top_margin, section.bottom_margin = Mm(20), Mm(18)
        styles = self.doc.styles
        normal = styles["Normal"]
        normal.font.name = "Calibri"
        normal.font.size = Pt(10)
        for level, size in ((1, 18), (2, 14), (3, 12)):
            style = styles[f"Heading {level}"]
            style.font.name = "Calibri"
            style.font.size = Pt(size)
            style.font.color.rgb = RGBColor.from_string(_hex(theme.brand))
        from docx.enum.style import WD_STYLE_TYPE  # noqa: PLC0415

        code = styles.add_style(CODE_STYLE, WD_STYLE_TYPE.CHARACTER)
        code.font.name, code.font.no_proof = MONO, True
        self.mono(code.element.get_or_add_rPr())
        self.code_style_id: str = code.style_id
        self.grid_id: str = styles["Table Grid"].style_id

    def mono(self, rpr: Any) -> None:
        """Name the monospace font for every script in the run properties ``rpr``."""
        fonts = rpr.get_or_add_rFonts()
        for script in ("ascii", "hAnsi", "eastAsia", "cs"):
            fonts.set(self.qn(f"w:{script}"), MONO)

    def code_run(
        self,
        paragraph: Any,
        text: str,
        size: float,
        *,
        bold: bool = False,
        italic: bool = False,
        colour: str | None = None,
    ) -> None:
        """Append a monospace run in the code style with proofing off to ``paragraph``.

        The run is written as XML in one pass: python-docx's property setters search the run
        properties on every call, which made a 500-finding report miss its budget.
        """
        qn = self.qn

        def sub(parent: Any, tag: str) -> Any:
            child = parent.makeelement(tag, {})
            parent.append(child)
            return child

        run = sub(paragraph._p, qn("w:r"))
        props = sub(run, qn("w:rPr"))
        sub(props, qn("w:rStyle")).set(qn("w:val"), self.code_style_id)
        fonts = sub(props, qn("w:rFonts"))
        for script in ("ascii", "hAnsi", "eastAsia", "cs"):
            fonts.set(qn(f"w:{script}"), MONO)
        if bold:
            sub(props, qn("w:b"))
        if italic:
            sub(props, qn("w:i"))
        sub(props, qn("w:noProof"))
        if colour:
            sub(props, qn("w:color")).set(qn("w:val"), _hex(colour))
        sub(props, qn("w:sz")).set(qn("w:val"), str(round(size * 2)))
        body = sub(run, qn("w:t"))
        body.set(qn("xml:space"), "preserve")
        body.text = _xml(text)

    def keep_row(self, row: Any) -> None:
        """Ask Word not to split ``row`` across a page break."""
        props = row._tr.get_or_add_trPr()
        if props.find(self.qn("w:cantSplit")) is None:
            props.insert(0, self.Oxml("w:cantSplit"))

    def rgb(self, value: str) -> Any:
        return self.RGB.from_string(_hex(value))

    def shade(self, cell: Any, colour: str) -> None:
        props = cell._tc.get_or_add_tcPr()
        shd = self.Oxml("w:shd")
        shd.set(self.qn("w:val"), "clear")
        shd.set(self.qn("w:color"), "auto")
        shd.set(self.qn("w:fill"), _hex(colour))
        props.append(shd)

    def field(self, paragraph: Any, instruction: str, placeholder: str = "") -> None:
        run = paragraph.add_run()
        begin = self.Oxml("w:fldChar")
        begin.set(self.qn("w:fldCharType"), "begin")
        run._r.append(begin)
        instr = self.Oxml("w:instrText")
        instr.set(self.qn("xml:space"), "preserve")
        instr.text = instruction
        run._r.append(instr)
        sep = self.Oxml("w:fldChar")
        sep.set(self.qn("w:fldCharType"), "separate")
        run._r.append(sep)
        paragraph.add_run(placeholder)
        end_run = paragraph.add_run()
        end = self.Oxml("w:fldChar")
        end.set(self.qn("w:fldCharType"), "end")
        end_run._r.append(end)

    def para(
        self,
        text: str = "",
        *,
        bold: bool = False,
        size: float | None = None,
        colour: str | None = None,
        italic: bool = False,
        style: str | None = None,
    ) -> Any:
        paragraph = self.doc.add_paragraph(style=style)
        if text:
            run = paragraph.add_run(_xml(text))
            run.bold, run.italic = bold, italic
            if size:
                run.font.size = self.Pt(size)
            if colour:
                run.font.color.rgb = self.rgb(colour)
        return paragraph

    def grid(self, table: Any) -> Any:
        """Give ``table`` the grid style by id (a lookup by name scans every style)."""
        table._tbl.tblPr.style = self.grid_id
        return table

    def cells(self, row: Any, table: Any) -> list[Any]:
        """The cells of ``row`` alone: _Row.cells walks the whole table on every call."""
        return [self.Cell(tc, table) for tc in row._tr.tc_lst]

    def table(
        self, header: list[str], rows: list[list[str]], widths: list[float] | None = None
    ) -> Any:
        table = self.grid(self.doc.add_table(rows=1, cols=len(header)))
        mm = [self.Mm(width) for width in widths] if widths else []
        head = self.cells(table.rows[0], table)
        for index, name in enumerate(header):
            run = head[index].paragraphs[0].add_run(_xml(name))
            run.bold = True
            run.font.size = self.Pt(8.5)
            run.font.color.rgb = self.rgb("#ffffff")
            self.shade(head[index], self.theme.brand_dark)
        for index, width in enumerate(mm):
            head[index].width = width
        for values in rows:
            cells = self.cells(table.add_row(), table)
            for index, value in enumerate(values):
                run = cells[index].paragraphs[0].add_run(_xml(value))
                run.font.size = self.Pt(8.5)
            for index, width in enumerate(mm):
                cells[index].width = width
        return table

    def kv(self, rows: list[tuple[str, str]]) -> Any:
        table = self.grid(self.doc.add_table(rows=0, cols=2))
        for key, value in rows:
            cells = self.cells(table.add_row(), table)
            run = cells[0].paragraphs[0].add_run(_xml(key))
            run.bold = True
            run.font.size = self.Pt(9)
            self.shade(cells[0], self.theme.panel)
            cells[1].paragraphs[0].add_run(_xml(value)).font.size = self.Pt(9)
            cells[0].width, cells[1].width = self.Mm(50), self.Mm(124)
        return table

    def severity_cell(self, cell: Any, severity: str) -> None:
        cell.text = ""
        run = cell.paragraphs[0].add_run(_xml(severity.upper()))
        run.bold = True
        run.font.size = self.Pt(8)
        run.font.color.rgb = self.rgb("#ffffff")
        self.shade(cell, self.theme.severity(severity))


def _cover(b: _Builder, doc: ReportDocument) -> None:
    b.para()
    b.para(doc.classification.upper(), bold=True, size=9, colour=b.theme.critical)
    for _ in range(4):
        b.para()
    b.para("SECURITY ASSESSMENT REPORT", bold=True, size=10, colour=b.theme.muted)
    b.para(doc.title, bold=True, size=28, colour=b.theme.brand_dark)
    b.para(doc.project_name, size=18, colour=b.theme.brand)
    b.para()
    b.kv(
        [
            ("Prepared for", doc.prepared_for),
            *([("Prepared by", doc.organisation)] if doc.organisation else []),
            ("Report ID", doc.report_id),
            ("Version", doc.version),
            ("Issue date", doc.control.issue_date if doc.control else ""),
            ("Overall risk", doc.facts.posture if doc.facts else "n/a"),
        ]
    )
    b.doc.add_page_break()  # type: ignore[no-untyped-call]


def _snippet(b: _Builder, evidence: EvidenceView) -> None:
    """One evidence snippet: unsplittable rows, kept on one page when short, inert code runs."""
    rows = token_rows(evidence)
    together = len(rows) <= KEEP_TOGETHER_LINES
    caption = b.para(
        f"Evidence: {evidence.path}, line {evidence.start_line}"
        + (" (secrets masked)" if evidence.masked_values else ""),
        bold=True,
        colour=b.theme.brand,
    )
    caption.paragraph_format.keep_with_next = together
    table = b.grid(b.doc.add_table(rows=0, cols=2))
    for index, row in enumerate(rows, start=1):
        line = table.add_row()
        b.keep_row(line)
        cells = b.cells(line, table)
        cells[0].width, cells[1].width = b.Mm(12), b.Mm(162)
        b.code_run(cells[0].paragraphs[0], str(row.number), 7.5, colour=b.theme.muted)
        paragraph = cells[1].paragraphs[0]
        for run in row.runs:
            b.code_run(
                paragraph, run.text, 7.5, bold=run.bold, italic=run.italic, colour=run.colour
            )
        if together and index < len(rows):
            for cell in cells:
                cell.paragraphs[0].paragraph_format.keep_with_next = True
        fill = "#fff4cc" if row.marked else "#f7f8fb"
        b.shade(cells[0], fill)
        b.shade(cells[1], fill)


def _verdict(b: _Builder, verdict: VerdictView) -> None:
    b.para(
        f"Model assessment: {verdict.label}"
        f"{'' if verdict.undecided else f' ({verdict.confidence} confidence)'}, "
        f"{verdict.provider} / {verdict.model}",
        bold=True,
        colour=b.theme.accent,
    )
    if verdict.injection:
        b.para(f"Possible prompt injection: {verdict.injection}.", bold=True)
    if verdict.reasoning:
        b.para(verdict.reasoning, italic=True)
    if verdict.votes:
        b.para(f"How the model voted: {verdict.votes}.")
    for judge in verdict.judges:
        b.para(f"{judge.provider} / {judge.model}: {judge.decision}.", bold=True)
        if judge.reasoning:
            b.para(judge.reasoning, italic=True)
    if verdict.evidence:
        b.para(f"Evidence check: {verdict.evidence}.")
    if verdict.needs:
        b.para("To decide, the model still needed to see: " + "; ".join(verdict.needs))


def _finding(b: _Builder, v: FindingView) -> None:
    heading = b.doc.add_heading(level=3)
    heading.add_run(_xml(f"{v.report_id}  ")).font.color.rgb = b.rgb(b.theme.muted)
    heading.add_run(_xml(v.title))
    facts = b.doc.add_table(rows=1, cols=4)
    b.grid(facts)
    first = b.cells(facts.rows[0], facts)
    b.severity_cell(first[0], v.severity)
    values = [
        f"Risk {v.likelihood} x {v.impact_level} = {v.risk_score} ({v.risk_band})",
        f"Confidence {v.confidence} · {v.status.replace('_', ' ')}",
        f"{v.priority} · {v.lane}",
    ]
    for index, value in enumerate(values, start=1):
        cell = first[index]
        cell.paragraphs[0].add_run(_xml(value)).font.size = b.Pt(8.5)
    b.kv(
        [
            ("CWE", "; ".join(f"CWE-{c} {n}" for c, n in zip(v.cwe, v.cwe_names, strict=False))
             or "n/a"),
            *([("CWE mapping", " ".join(v.cwe_notes))] if v.cwe_notes else []),
            ("OWASP Top 10", v.owasp_label),
            ("ASVS / CAPEC", f"{', '.join(v.asvs) or 'n/a'} / {', '.join(v.capec) or 'n/a'}"),
            ("CVSS v4.0", f"{v.rating.cvss4_score} {v.rating.cvss4_vector}"
             if v.rating.cvss4_vector else "Not scored"),
            ("CVSS v3.1", f"{v.rating.cvss31_score or ''} {v.rating.cvss31_vector}".strip()
             if v.rating.cvss31_vector else "Not scored"),
            *([("Exploitation", v.rating.exploitation)] if v.rating.exploitation else []),
            ("Location", ", ".join(v.locations) + (f" in {v.symbol}" if v.symbol else "")),
            ("Detected by", ", ".join(v.detected_by) or v.origin),
            *([("Gate", v.gate_label)] if v.gate_label else []),
        ]
    )  # fmt: skip
    b.para("Description", bold=True, colour=b.theme.brand)
    b.para(v.description)
    for evidence in v.evidence:
        _snippet(b, evidence)
    if v.flow:
        b.para("Data flow", bold=True, colour=b.theme.brand)
        b.table(
            ["#", "Role", "Location", "Note"],
            [
                [str(s.index), s.role, f"{s.path}:{s.line}", s.note or s.symbol or ""]
                for s in v.flow
            ],
            [10, 24, 70, 70],
        )
    if v.verdict:
        _verdict(b, v.verdict)
    b.para("Impact", bold=True, colour=b.theme.brand)
    b.para(v.impact)
    b.para("Remediation", bold=True, colour=b.theme.brand)
    b.para(f"Fix now: {v.remediation_short_term}")
    b.para(f"Prevent recurrence: {v.remediation_long_term}")
    if v.compliance:
        b.para(
            "Compliance: " + "; ".join(c.label for c in v.compliance),
            size=8.5,
            colour=b.theme.muted,
        )
    if v.references:
        b.para(
            "References: " + "; ".join(f"{t} ({u})" if u else t for t, u in v.references),
            size=8,
            colour=b.theme.muted,
        )


def _fill_contents(b: _Builder, toc: Any) -> None:
    """Write the main headings as the contents field's current result.

    Word fills a TOC field only when its fields are updated; until then a reader saw a "press
    F9" note under Contents. The headings stand in until Word adds the page numbers.
    """
    skip = {"Document control", "Contents"}
    heading = b.doc.styles["Heading 1"].style_id
    names = [p.text for p in b.doc.paragraphs if p._p.style == heading and p.text not in skip]
    result = toc.runs[1]  # begin and separate, the result, then end (see _Builder.field)
    for index, name in enumerate(names):
        if index:
            result.add_break()
        result.add_text(name)


def _target(target: Target) -> str:
    """One code base in scope with its revision, as the HTML report states it."""
    if not target.commit:
        return target.repository
    changed = ", with uncommitted changes" if target.dirty else ""
    return f"{target.repository} @ {target.commit[:12]}{changed}"


def _executive(b: _Builder, doc: ReportDocument) -> None:
    """The counts by severity, the posture and the narrative."""
    if doc.facts:
        table = b.doc.add_table(rows=2, cols=5)
        table.style = "Table Grid"
        for index, (name, count) in enumerate(doc.facts.by_severity):
            top = table.rows[0].cells[index]
            top.text = ""
            run = top.paragraphs[0].add_run(str(count))
            run.bold, run.font.size = True, b.Pt(18)
            b.severity_cell(table.rows[1].cells[index], name)
        band = doc.facts.posture.lower().replace("moderate", "medium")
        b.para(
            f"Overall risk: {doc.facts.posture}", bold=True, size=13, colour=b.theme.severity(band)
        )
        if doc.posture is not None:
            b.para(
                f"Posture score {doc.posture.score} of 100, grade {doc.posture.grade} "
                f"({doc.posture.method_version})."
            )
    for block in doc.executive:
        if block.id != "overview":
            b.doc.add_heading(_xml(block.heading), level=2)
        for paragraph in block.paragraphs:
            b.para(paragraph)
        for item in block.bullets:
            b.para(item, style="List Bullet")


def _scope(b: _Builder, doc: ReportDocument) -> None:
    """What was reviewed."""
    if doc.scope:
        b.kv(
            [
                ("Client", doc.scope.client_name),
                ("Engagement", f"{doc.scope.engagement_id}: {doc.scope.engagement_type}"),
                ("Period", f"{doc.scope.period_start} to {doc.scope.period_end}"),
                *(("Target", _target(t)) for t in doc.scope.targets),
                ("Files analysed", f"{doc.coverage.files_analysed} files, "
                 f"{doc.coverage.lines_analysed:,} lines"),
            ]
        )  # fmt: skip
        for objective in doc.scope.objectives:
            b.para(objective, style="List Bullet")


def _methodology(b: _Builder, doc: ReportDocument) -> None:
    """The steps of the review and what each privacy level sends."""
    b.table(
        ["Phase", "Step", "Description"],
        [[s.phase.value.title(), s.title, s.description] for s in doc.methodology.steps],
        [24, 34, 116],
    )
    b.doc.add_heading("Privacy levels", level=2)
    b.table(
        ["Level", "Name", "What is sent"],
        [[p.level, p.name, p.sends] for p in doc.methodology.privacy_levels],
        [16, 40, 118],
    )


def _rating(b: _Builder, doc: ReportDocument) -> None:
    """How severity, likelihood and impact are rated."""
    b.table(
        ["Severity", "CVSS", "Meaning"],
        [[n.title(), band, m] for n, band, m in doc.rating_method.severity_scale],
        [24, 24, 126],
    )
    b.para(doc.rating_method.cvss_nomenclature, size=8.5)
    b.table(
        ["#", "Likelihood", "Impact"],
        [
            [str(n), lt, it]
            for (n, lt), (_, it) in zip(
                doc.rating_method.likelihood_scale, doc.rating_method.impact_scale, strict=False
            )
        ],
        [10, 82, 82],
    )


def _summary(b: _Builder, doc: ReportDocument) -> None:
    """Every finding in one row, what the change did, and what is suppressed or known."""
    if doc.change.asked:
        b.para(doc.change.sentence)
    table = b.table(
        ["ID", "Severity", "Title", "CWE", "Location", "Status"],
        [
            [v.report_id, "", v.title, v.cwe_label, v.location_label, v.status.replace("_", " ")]
            for v in doc.views
        ],
        [24, 18, 60, 18, 40, 14],
    )
    for index, v in enumerate(doc.views, start=1):
        b.severity_cell(b.cells(table.rows[index], table)[1], v.severity)
    if doc.details_elsewhere and doc.views:
        b.para(doc.details_elsewhere, size=8.5, colour=b.theme.muted)
    if not doc.settled.shown:
        return
    b.doc.add_heading(SETTLED_TITLE, level=2)
    b.para(SETTLED_NOTE, size=8.5)
    for text in doc.settled.sentences:
        b.para(text)
    if doc.settled.rows:
        b.table(
            ["Finding", "Decision", "Why", "Approved by", "Until"],
            [
                [
                    f"{row.report_id} ({row.severity}): {row.title}, {row.location}",
                    f"{row.decision.label}, {row.decision.source_label} {row.decision.place}",
                    row.decision.why
                    + (
                        f" Without effect because: {row.decision.reason}."
                        if row.decision.reason
                        else ""
                    ),
                    row.decision.who,
                    row.decision.until,
                ]
                for row in doc.settled.rows
            ],
            [50, 40, 44, 22, 18],
        )
    for text in doc.settled.problems:
        b.para(text, size=8.5)


def _findings(b: _Builder, doc: ReportDocument) -> None:
    """Each finding in full, then what the model suggested apart from them."""
    for v in doc.views:
        _finding(b, v)
    if doc.discoveries or doc.discoveries_dropped:
        b.doc.add_heading("Issues suggested by the model (unconfirmed)", level=2)
        b.para(DISCOVERY_NOTE)
    if doc.discoveries_dropped:
        b.para(dropped_sentence(doc.discoveries_dropped))
    if doc.discoveries:
        b.table(
            ["Near", "Suggested issue", "Status", "CWE", "Location"],
            [
                [
                    d.near or "no finding",
                    f"{d.title}. {d.reason}" if d.reason else d.title,
                    d.status,
                    f"CWE-{d.cwe}",
                    f"{d.path}:{d.line}",
                ]
                for d in doc.discoveries
            ],
            [24, 58, 40, 18, 34],
        )


def _roadmap(b: _Builder, doc: ReportDocument) -> None:
    """What to do, by priority."""
    b.table(
        ["Priority", "Timeline", "Weakness", "Action", "Findings"],
        [
            [r.priority, f"{r.lane} ({r.window})", r.theme, r.action, ", ".join(r.report_ids)]
            for r in doc.roadmap
        ],
        [14, 28, 30, 70, 32],
    )


def _privacy(b: _Builder, doc: ReportDocument) -> None:
    """What left the environment, from the egress ledger."""
    att = doc.privacy_attestation
    if att is None:
        return
    if att.offline_notice:
        b.para(att.offline_notice, italic=True, colour=b.theme.high)
    b.kv(
        [
            ("Privacy level", att.default_level),
            ("Provider / model", f"{att.provider or 'none'} / {att.model or 'none'}"),
            *((("Recipient of payloads", att.provider_terms),) if att.provider_terms else ()),
            ("Ledger entries", str(att.ledger_entries)),
            ("Payloads sent / blocked", f"{att.requests_sent} / {att.requests_blocked}"),
            *((("Told to coding assistants", att.assistant_answers),)
              if att.assistant_answers else ()),
            *((f"Requests to {name}", asked) for name, asked in att.recipients),
            ("Tokens (prompt / completion)", f"{att.tokens_prompt} / {att.tokens_completion}"),
            ("Placeholders", ", ".join(f"{k}: {n}" for k, n in att.placeholders_by_type)
             or ("none" if att.placeholders_counted else "not counted")),
            *((disclosure_label(k), v) for k, v in att.disclosure),
            ("Ledger head hash", att.ledger_head_hash or "none"),
            ("Chain verification", att.chain_text),
            ("Zero-leak check", att.zero_leak.text),
            ("Retention", att.retention),
        ]
    )  # fmt: skip
    b.para(att.not_covered, size=8.5, colour=b.theme.muted)


def _appendix(b: _Builder, doc: ReportDocument, annex: ComplianceAnnex | None) -> None:
    """Tools, the compliance annex, the files reviewed and the limitations."""
    b.doc.add_heading("A. Tools and versions", level=2)
    b.table(
        ["Tool", "Version", "Role"],
        [[t.name, t.version, t.role] for t in doc.methodology.tools],
        [50, 30, 94],
    )
    if not doc.brief:
        add_annex_docx(
            b,
            annex if annex is not None else build_annex(doc),
            heading="B. Compliance annex",
            level=2,
        )
        if doc.coverage.files_reviewed:
            b.doc.add_heading("C. Files reviewed", level=2)
            for path in doc.coverage.files_reviewed:
                b.para(path, size=8)
    if doc.access.rows and not doc.brief:
        b.doc.add_heading("Access-control map", level=2)
        b.para(ACCESS_NOTE)
        b.para("; ".join(f"{label}: {count}" for label, count in doc.access.totals))
        b.table(
            ["Route", "Handler", "Who may call it", "Record it names"],
            [
                [
                    f"{row.method} {row.route}",
                    f"{row.handler}\n{row.path}:{row.line}",
                    "\n".join((row.protection_label, *row.guards)),
                    row.ownership_label,
                ]
                for row in doc.access.printed
            ],
            [48, 48, 46, 32],
        )
        if doc.access.not_printed:
            b.para(f"{doc.access.not_printed} more routes are not printed here.")
    b.doc.add_heading("Limitations", level=2)
    for limitation in doc.limitations:
        b.para(f"{limitation.id} ({limitation.kind}): {limitation.statement}", style="List Bullet")


_CHAPTERS: Final[dict[str, Callable[[_Builder, ReportDocument], None]]] = {
    "executive": _executive,
    "scope": _scope,
    "methodology": _methodology,
    "rating": _rating,
    "summary": _summary,
    "findings": _findings,
    "roadmap": _roadmap,
    "privacy": _privacy,
}


def build_docx(
    doc: ReportDocument,
    out: Path,
    theme: Theme,
    *,
    annex: ComplianceAnnex | None = None,
    include_toc: bool = True,
) -> None:
    """Write the Word document for ``doc`` to ``out``.

    ``annex`` defaults to the default framework set; ``include_toc`` adds the contents field.
    """
    b = _Builder(theme)
    section = b.doc.sections[0]
    header = section.header.paragraphs[0]
    header.text = _xml(f"{doc.classification.upper()}    {doc.report_id}")
    header.runs[0].font.size = b.Pt(8)
    header.runs[0].font.color.rgb = b.rgb(theme.critical)
    footer = section.footer.paragraphs[0]
    footer.add_run(_xml(f"{doc.report_id} · {doc.project_name} · Page ")).font.size = b.Pt(8)
    b.field(footer, "PAGE", "1")
    _cover(b, doc)
    if doc.control:
        b.doc.add_heading("Document control", level=1)
        c = doc.control
        b.kv(
            [
                ("Report identifier", c.report_id),
                ("Version", c.version),
                ("Issue date", c.issue_date),
                ("Classification", f"{c.classification.label}. {c.classification.handling_note}"),
                *([("Prepared by", c.prepared_by)] if c.prepared_by else []),
                ("Prepared for", c.prepared_for),
                (
                    "Scan identifier",
                    f"{doc.scan_reference} (pipeline {doc.scan.id})"
                    if doc.scan_reference
                    else str(doc.scan.id),
                ),
            ]
        )
        b.para()
        b.table(
            ["Role", "Name", "Signature / date"],
            [[s.role, s.name, ""] for s in c.sign_offs],
            [50, 60, 64],
        )
        b.para(c.disclaimer, size=8, colour=theme.muted)
    toc = None
    if include_toc:
        b.doc.add_heading("Contents", level=1)
        toc = b.doc.add_paragraph()
        b.field(toc, 'TOC \\o "1-3" \\h \\z \\u', "")
        b.para(
            "Page numbers appear when Word updates the contents (F9).", size=8, colour=theme.muted
        )
    b.doc.add_page_break()  # type: ignore[no-untyped-call]

    for number, (anchor, label) in enumerate(doc.chapters(), start=1):
        if anchor == "appendix":
            b.doc.add_heading(label, level=1)
            _appendix(b, doc, annex)
        else:
            b.doc.add_heading(f"{number} {label}", level=1)
            _CHAPTERS[anchor](b, doc)
    if toc is not None:
        _fill_contents(b, toc)
    props = b.doc.core_properties
    props.title = _xml(f"{doc.title}: {doc.project_name}")
    props.author = _xml(doc.organisation)
    props.subject = _xml(doc.report_id)
    props.keywords = _xml(doc.classification)
    out.parent.mkdir(parents=True, exist_ok=True)
    b.doc.save(str(out))


def template_context(doc: ReportDocument, annex: ComplianceAnnex) -> dict[str, Any]:
    """The plain values a client Word template sees, every string made safe for a run."""
    report = {
        "id": doc.report_id,
        "title": doc.title,
        "project": doc.project_name,
        "classification": doc.classification,
        "prepared_for": doc.prepared_for,
        "prepared_by": doc.organisation,
        "version": doc.version,
        "issue_date": doc.control.issue_date if doc.control else "",
        "posture": doc.facts.posture if doc.facts else "",
    }
    findings = [
        {
            "id": v.report_id,
            "severity": v.severity,
            "title": v.title,
            "cwe": v.cwe_label,
            "owasp": v.owasp_label,
            "location": v.location_label,
            "status": v.status.replace("_", " "),
            "description": v.description,
            "impact": v.impact,
            "fix_now": v.remediation_short_term,
            "prevent": v.remediation_long_term,
        }
        for v in doc.views
    ]
    safe: dict[str, Any] = _safe(
        {"report": report, "findings": findings, "annex": annex_data(annex)}
    )
    return safe


def _safe(value: Any) -> Any:
    if isinstance(value, str):
        return _xml(value)
    if isinstance(value, Mapping):
        return {key: _safe(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_safe(item) for item in value]
    return value


def render_template(doc: ReportDocument, out: Path, template: Path, annex: ComplianceAnnex) -> None:
    """Fill the client Word ``template`` for ``doc`` and write it to ``out``.

    The template runs in a sandboxed Jinja environment with autoescaping on, so a finding's text
    cannot reach template code or inject document XML.

    Raises:
        RenderError: ``missing_optional_extra`` without docxtpl, ``asset_not_found`` without the
            template file, ``template_error`` when the template does not render.
    """
    try:
        docxtpl = importlib.import_module("docxtpl")  # optional extra, LGPL-2.1-only
    except ImportError as error:
        raise RenderError(
            f"a Word template needs the extra {TEMPLATE_EXTRA} (docxtpl)",
            reason_code="missing_optional_extra",
        ) from error
    if not template.is_file():
        raise RenderError(f"Word template not found: {template}", reason_code="asset_not_found")
    from jinja2 import TemplateError  # noqa: PLC0415
    from jinja2.sandbox import SandboxedEnvironment  # noqa: PLC0415

    filled = docxtpl.DocxTemplate(str(template))
    try:
        filled.render(
            template_context(doc, annex),
            jinja_env=SandboxedEnvironment(autoescape=True),
            autoescape=True,
        )
    except TemplateError as error:
        raise RenderError(f"Word template did not render: {error}") from error
    out.parent.mkdir(parents=True, exist_ok=True)
    filled.save(str(out))


class DocxRenderer:
    """Writes the report as a Word document."""

    format = "docx"
    extension = "docx"
    binary = True

    def render(
        self,
        doc: ReportDocument,
        out: Path,
        *,
        theme: Theme | None = None,
        context: Any = None,
        project_root: Path | None = None,
    ) -> Path:
        """Write ``doc`` to ``out``, through the client template when ``reporting.docx`` names one.

        A relative path of the template is one of ``project_root``.

        Raises:
            DocxUnavailableError: python-docx is not installed.
            RenderError: the template cannot be used and no fallback was asked for.
        """
        settings = getattr(context, "docx", None)
        template = getattr(settings, "template", None)
        annex = annex_for(doc, context)
        if isinstance(template, Path):
            template = template.expanduser()
            if project_root is not None:
                template = project_root / template
            try:
                render_template(doc, out, template, annex)
            except RenderError as error:
                fallback = getattr(settings, "template_fallback", False) is True
                if error.reason_code != "missing_optional_extra" or not fallback:
                    raise
            else:
                return out
        try:
            import docx  # noqa: F401, PLC0415 - optional extra
        except ImportError as error:
            raise DocxUnavailableError("install the reports extra for DOCX output") from error
        include_toc = getattr(settings, "include_toc_field", True) is not False
        build_docx(doc, out, theme or DEFAULT_THEME, annex=annex, include_toc=include_toc)
        return out
