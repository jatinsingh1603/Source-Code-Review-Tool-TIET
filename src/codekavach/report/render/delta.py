"""The retest delta report as HTML, Markdown and JSON.

Owning epic: E31 (E31-04).

The comparison itself lives in ``codekavach.report.model.delta`` so it is testable without a
renderer. ``DeltaRenderer`` is registered under the renderer name ``delta``; it needs the previous
document, passed as ``context={"previous": <ReportDocument>}``, and fails with the reason code
``missing_baseline`` without it. ``reporting.formats`` cannot list ``delta`` (its enum is part of
the configuration file format); ``codekavach report --format delta --baseline <scan>`` reaches it
because the command validates ``--format`` against the renderer registry.
"""

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from jinja2 import FunctionLoader, StrictUndefined, select_autoescape
from jinja2.sandbox import SandboxedEnvironment
from markupsafe import Markup

from codekavach.report.model.delta import (
    DELTA_SETS,
    DeltaCoverage,
    DeltaReport,
    build_delta,
)
from codekavach.report.model.document import ReportDocument
from codekavach.report.render.base import RenderError
from codekavach.report.render.html import (
    REPORT_CSP,
    _css_source,
    _template_source,
    running_header,
)
from codekavach.report.render.markdown import md, md_prose
from codekavach.report.render.theme import DEFAULT_THEME, Theme

SECTION_TITLES: Final = (
    ("new", "New findings"),
    ("regressed", "Regressed (fixed before, present again)"),
    ("unchanged", "Still present (status shows the triage)"),
    ("fixed", "Fixed (file reassessed, finding gone)"),
    ("not_reassessed", "Not reassessed (file not analysed by this scan)"),
)
CHANGE_TITLES: Final = (
    ("severity_changed", "Severity changed"),
    ("status_changed", "Status changed"),
)
DELTA_SCHEMA: Final = "codekavach.delta-report/v2"


def _env() -> SandboxedEnvironment:
    return SandboxedEnvironment(
        loader=FunctionLoader(_template_source),
        autoescape=select_autoescape(default=True, default_for_string=True),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )


def _css(theme: Theme) -> Markup:
    return Markup(  # noqa: S704 - generated from validated theme values
        _css_source("html/report.css", theme) + _css_source("html/screen.css", theme)
    )


def delta_data(delta: DeltaReport) -> dict[str, Any]:
    """The delta as a JSON-ready mapping with a schema tag and the set sizes."""
    data: dict[str, Any] = {"schema": DELTA_SCHEMA}
    data.update(delta.model_dump(mode="json"))
    data["counts"] = delta.counts
    return data


def delta_json(delta: DeltaReport) -> str:
    """The delta as JSON, keys in a stable order."""
    return json.dumps(delta_data(delta), indent=2, ensure_ascii=False) + "\n"


def render_delta_html(
    delta: DeltaReport, current: ReportDocument, out: Path, *, theme: Theme | None = None
) -> Path:
    """Write the delta report as a standalone HTML document."""
    page = (
        _env()
        .get_template("html/delta.html.j2")
        .render(
            delta=delta,
            doc=current,
            sections=[(title, getattr(delta, name), name) for name, title in SECTION_TITLES],
            changes=[(title, getattr(delta, name), name) for name, title in CHANGE_TITLES],
            csp=REPORT_CSP,
            css=_css(theme or DEFAULT_THEME),
            header=running_header(current.classification),
        )
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8", newline="\n")
    return out


def delta_markdown(delta: DeltaReport, current: ReportDocument) -> str:
    """The delta report as Markdown, every cell escaped like the Markdown export."""
    lines = [
        f"# Retest delta report: {md(current.project_name)}",
        "",
        f"Baseline {md(delta.baseline_scan)} ({delta.baseline_date:%d %B %Y}) to current "
        f"{md(delta.current_scan)} ({delta.current_date:%d %B %Y}).",
        "",
        "| Set | Findings |",
        "| --- | ---: |",
        *(f"| {name.replace('_', ' ')} | {count} |" for name, count in delta.counts.items()),
        "",
    ]
    for name, title in (*SECTION_TITLES, *CHANGE_TITLES):
        items = getattr(delta, name)
        lines += [f"## {title} ({len(items)})", ""]
        if not items:
            lines += ["None.", ""]
            continue
        lines += [
            "| ID | Severity | Title | Location | Status | Note |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        for e in items:
            severity = e.severity + (
                f" (was {e.previous_severity})"
                if e.previous_severity and e.previous_severity != e.severity
                else ""
            )
            status = e.status.replace("_", " ") + (
                f" (was {e.previous_status.replace('_', ' ')})"
                if e.previous_status and e.previous_status != e.status
                else ""
            )
            lines.append(
                f"| {md(e.report_id)} | {md(severity)} | {md_prose(e.title)} | "
                f"{md(e.location)} | {md(status)} | {md_prose(e.reason_label)} |"
            )
        lines.append("")
    lines.append(
        "Findings are matched across scans by their stable fingerprint. A finding is listed as "
        "fixed only when the current scan analysed the file that held it."
    )
    return "\n".join(lines) + "\n"


class DeltaRenderer:
    """Writes the retest delta against the previous document given in ``context``."""

    format = "delta"
    extension = "delta.html"
    binary = False

    def render(
        self, doc: ReportDocument, out: Path, *, theme: Theme | None = None, context: Any = None
    ) -> Path:
        """Write the delta of ``doc`` against ``context["previous"]`` as HTML, plus JSON beside it.

        Raises:
            RenderError: ``missing_baseline`` when no previous document is given.
        """
        previous = context.get("previous") if isinstance(context, Mapping) else None
        if not isinstance(previous, ReportDocument):
            raise RenderError(
                "the delta report needs a baseline scan (--baseline)",
                reason_code="missing_baseline",
            )
        coverage = context.get("coverage") if isinstance(context, Mapping) else None
        delta = build_delta(
            previous, doc, coverage=coverage if isinstance(coverage, DeltaCoverage) else None
        )
        return render_delta_html(delta, doc, out, theme=theme)


__all__ = [
    "DELTA_SETS",
    "DeltaRenderer",
    "delta_data",
    "delta_json",
    "delta_markdown",
    "render_delta_html",
]
