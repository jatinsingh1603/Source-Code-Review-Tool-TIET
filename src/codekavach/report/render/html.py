"""The self-contained, interactive HTML audit report (and the HTML the PDF is printed from).

Owning epic: E13. MVP; extended by E31 (E31-02): cover, document control, executive summary,
scope, methodology, rating method, charts, detailed findings with filters, roadmap, privacy
attestation and appendices, with dark mode and print styles.

Output handling is a security control here: both the client's code and the model's text are
attacker-influenced (``docs/research/INSIGHTS.md`` section 7). Autoescaping is on for every value,
the template never marks model or client text safe, nothing is linkified, the page loads no remote
resource of any kind, and a content-security policy meta tag forbids the browser to fetch one. The
report template runs in a sandboxed environment; its only inline script reads data attributes
and never builds markup. A snippet is text with line numbers and marked lines, never an image.
"""

import json
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any, Final

from jinja2 import Environment, FunctionLoader, StrictUndefined, select_autoescape
from jinja2.sandbox import SandboxedEnvironment
from markupsafe import Markup, escape

from codekavach.config.models.reporting import ReportingSettings
from codekavach.core.models.enums import Severity
from codekavach.core.models.evidence import Evidence
from codekavach.core.notices import ANSWERS_REUSED
from codekavach.report.model.access import ACCESS_NOTE
from codekavach.report.model.annex import ComplianceAnnex, build_annex
from codekavach.report.model.decisions import SETTLED_NOTE, SETTLED_TITLE
from codekavach.report.model.document import ReportDocument
from codekavach.report.model.finding_view import dropped_sentence
from codekavach.report.model.scope import Limitation, not_reviewed_label
from codekavach.report.render.annex import STATUS_SEVERITY, annex_for
from codekavach.report.render.base import RenderError
from codekavach.report.render.charts import (
    bar_chart,
    bar_colour,
    donut,
    risk_matrix,
    severity_chart,
)
from codekavach.report.render.snippets import css_rules, token_rows
from codekavach.report.render.theme import DEFAULT_THEME, Theme

# The inspection page (cli.inspect_page) keeps the stricter policy: it has no script and no image.
CSP: Final = "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'"
SEVERITIES: Final = tuple(reversed(list(Severity)))
SEVERITY_NAMES: Final = tuple(item.value for item in SEVERITIES)
_SAFE_MARKING = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -/.,")


@dataclass(frozen=True)
class SnippetRow:
    """One numbered line of a snippet; ``html`` is escaped, with ``<mark>`` around highlights."""

    number: int
    html: Markup
    marked: bool


def _template_source(name: str) -> str:
    return resources.files("codekavach.report.templates").joinpath(name).read_text(encoding="utf-8")


def _row(evidence: Evidence, line_number: int, text: str) -> Markup:
    pieces: list[Markup | str] = []
    cursor = 0
    for highlight in evidence.highlights:
        if highlight.line != line_number:
            continue
        start, end = max(highlight.start_col - 1, cursor), max(highlight.end_col - 1, cursor)
        pieces.append(escape(text[cursor:start]))
        pieces.append(Markup("<mark>{}</mark>").format(text[start:end]))
        cursor = end
    pieces.append(escape(text[cursor:]))
    return Markup("").join(pieces)


def snippet_rows(evidence: Evidence) -> list[SnippetRow]:
    """The rows of ``evidence``: line number, escaped text and whether it is a finding line."""
    location = evidence.location
    return [
        SnippetRow(
            number=line.number,
            html=_row(evidence, line.number, line.text.expose()),
            marked=location.start_line <= line.number <= location.end_line,
        )
        for line in evidence.lines
    ]


def running_header(classification: str) -> str:
    """The classification marking as safe CSS string content: letters, digits and a few marks."""
    cleaned = "".join(char for char in classification if char in _SAFE_MARKING).strip()
    return cleaned[:60] or "Confidential"


def environment() -> Environment:
    """The Jinja2 environment: autoescape on for every template, strict about missing values."""
    env = Environment(
        loader=FunctionLoader(_template_source),
        autoescape=select_autoescape(default=True, default_for_string=True),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.globals["snippet_rows"] = snippet_rows
    env.globals["severities"] = SEVERITIES
    return env


REPORT_TEMPLATE: Final = "html/report.html.j2"
REPORT_CSP: Final = (
    "default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
    "base-uri 'none'; form-action 'none'"
)
LIKELIHOOD_TEXT: Final = {
    1: "rare; requires unusual conditions or insider access.",
    2: "unlikely; requires authentication and specific conditions.",
    3: "possible; reachable by an authenticated user.",
    4: "likely; reachable from the network with little effort.",
    5: "almost certain; reachable anonymously and trivially exploitable.",
}


@dataclass(frozen=True)
class ComplianceRow:
    """One control of the compliance annex and the findings that are evidence against it."""

    framework: str
    clause: str
    title: str | None
    ids: tuple[str, ...]


DISCLOSURE_LABELS: Final = {
    "slices": "Code slices prepared",
    "files": "Files with disclosed code",
    "functions": "Functions with disclosed code",
    "lines_disclosed": "Lines disclosed",
    "lines_prepared_total": "Lines prepared (incl. placeholders)",
    "tokens_estimated": "Tokens per payload set (estimated)",
    "repository_fraction_pct": "Share of the repository disclosed (%)",
    "call_edges": "Call edges summarised",
    "context_expansions": "Context expansions",
    "on_site_findings": "Findings only the model on your network was shown",
    "on_site_files": "Files that model was shown code of",
    "on_site_functions": "Functions that model was shown",
    "on_site_lines": "Lines that model was shown",
    "on_site_fraction_pct": "Share of the repository that model was shown (%)",
    ANSWERS_REUSED: "Model answers reused from the response cache (nothing sent)",
    "discovery_planned": "Functions chosen for discovery",
    "discovery_not_prepared": "Functions discovery left out (budget or preparation)",
    "discovery_slices": "Of the slices, for discovery",
    "discovery_lines": "Of the lines, disclosed for discovery only",
    "discovery_tokens": "Of the tokens, for discovery (estimated)",
    "route_maps": "Routers asked about as a table of stand-ins",
    "route_map_routes": "Routes in those tables",
    "strategy_enclosing_function": "Slices by enclosing function",
    "strategy_hotspot": "Slices by hotspot window",
    "role_hints": "Payloads in which names carry a role",
    "not_perturbed_reorder_independent_statements": "Payloads whose statements were not reordered",
    "not_perturbed_elide_dead_context": "Payloads whose dead context was not taken out",
    "not_perturbed_inline_neutral_helpers": "Payloads whose helpers were not inlined",
    "not_perturbed_outline_neutral_blocks": "Payloads whose blocks were not moved out",
    "not_perturbed_normalise_layout": "Payloads whose layout was not made uniform",
    "detector_plugins": "Detector plugins used",
    "detector_plugins_failed": "Detector plugins that did not load",
    "detector_ner": "Name recogniser",
    "detector_mined_words": "Business words mined from the code and hidden",
    "detector_gitleaks": "Gitleaks",
    "detector_gitleaks_values": "Values found by Gitleaks",
    "detector_gitleaks_unmapped": "Gitleaks findings of an unknown rule",
    "detector_detect_secrets": "detect-secrets",  # pragma: allowlist secret
    "detector_detect_secrets_values": "Values found by detect-secrets",  # pragma: allowlist secret
    # pragma: allowlist nextline secret
    "detector_detect_secrets_unmapped": "detect-secrets findings of an unknown rule",
}


# Rows of ``privacy.context.panel_rows``: one set per provider of ``llm.consensus_models``.
_JUDGE_LABELS: Final = {
    "_findings": "Findings {} judged too",
    "_lines": "Lines {} was shown",
    "_fraction_pct": "Share of the repository {} was shown (%)",
}


def disclosure_label(name: str) -> str:
    """The reader-facing label of a disclosure figure from the egress ledger."""
    for suffix, label in _JUDGE_LABELS.items():
        if name.startswith("judge_") and name.endswith(suffix):
            return label.format(name.removeprefix("judge_").removesuffix(suffix))
    return DISCLOSURE_LABELS.get(name, name.replace("_", " ").capitalize())


def compliance_rows(document: ReportDocument) -> list[ComplianceRow]:
    """The compliance annex: one row per (framework, clause), findings in report order."""
    rows: dict[tuple[str, str, str], tuple[str | None, list[str]]] = {}
    for view in document.views:
        for item in (*view.owasp, *view.compliance):
            # A draft mapping has no clause id, so its title tells its rows apart.
            key = (item.framework, item.clause or "", "" if item.clause else item.title or "")
            _title, ids = rows.setdefault(key, (item.title, []))
            if view.report_id not in ids:
                ids.append(view.report_id)
    return [
        ComplianceRow(framework, clause, title, tuple(ids))
        for (framework, clause, _), (title, ids) in sorted(rows.items())
    ]


def _css_source(name: str, theme: Theme, **extra: str) -> str:
    """A stylesheet template filled with validated theme values (hex colours, safe font stacks)."""
    env = Environment(autoescape=False, undefined=StrictUndefined)  # noqa: S701 - CSS, validated
    return env.from_string(_template_source(name)).render(
        theme=theme, token_css=css_rules(), **extra
    )


def chart_set(document: ReportDocument, theme: Theme) -> dict[str, Markup]:
    """The report's charts as inline SVG, generated from the finding views."""
    style = theme.chart_style
    facts = document.facts
    counts = list(facts.by_severity) if facts else [(name, 0) for name in SEVERITY_NAMES]
    cells: Counter[tuple[int, int]] = Counter(
        (view.likelihood, view.impact_level) for view in document.views
    )
    cwe_rows = [
        (name, count, bar_colour(theme, theme.brand))
        for name, count in (facts.top_cwes if facts else ())
    ]
    owasp_rows = [
        (name, count, bar_colour(theme, theme.accent))
        for name, count in (facts.top_owasp if facts else ())
    ]
    wide: dict[str, Any] = {"width": 640, "label_width": 300, "theme": theme, "style": style}
    return {
        "donut": Markup(donut(counts, theme=theme, style=style)),  # noqa: S704 - generated, text escaped
        "severity": Markup(severity_chart(counts, theme=theme, style=style)),  # noqa: S704
        "matrix": Markup(risk_matrix(dict(cells), theme=theme, style=style)),  # noqa: S704
        "cwe": Markup(bar_chart(cwe_rows, title="Top CWE", **wide)),  # noqa: S704
        "owasp": Markup(bar_chart(owasp_rows, title="OWASP Top 10", **wide)),  # noqa: S704
    }


def _appendix_letters(document: ReportDocument) -> dict[str, str]:
    """The letter of each appendix after the first two; an appendix without content has none."""
    present = (
        ("files", bool(document.coverage.files_reviewed) and not document.brief),
        ("compliance", not document.brief),
        ("access", bool(document.access.rows) and not document.brief),
        ("limitations", True),
    )
    return dict(zip((name for name, shown in present if shown), "CDEF", strict=False))


# Bidirectional controls (Trojan Source): marks, embeddings, overrides and isolates.
_BIDI: Final = re.compile(r"[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def visible_bidi(value: Any) -> Any:
    """``value`` with every bidirectional control shown as ``[U+XXXX]`` (strings only).

    Applied to every expression the report template outputs, so a finding title holding U+202E
    cannot reorder the surrounding text in the HTML or the PDF made from it.
    """
    if isinstance(value, str) and _BIDI.search(value):
        text = _BIDI.sub(lambda match: f"[U+{ord(match.group()):04X}]", value)
        # The replacement holds no markup character, so safe markup stays safe.
        return Markup(text) if isinstance(value, Markup) else text  # noqa: S704
    return value


def report_environment() -> Environment:
    """The sandboxed, autoescaping environment of the audit report template."""
    env = SandboxedEnvironment(
        loader=FunctionLoader(_template_source),
        autoescape=select_autoescape(default=True, default_for_string=True),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        finalize=visible_bidi,
    )
    env.globals["snippet_rows"] = token_rows
    env.globals["zip"] = zip
    env.globals["dropped_sentence"] = dropped_sentence
    env.filters["disclosure_label"] = disclosure_label
    env.filters["not_reviewed_label"] = not_reviewed_label
    env.globals["likelihood_text"] = LIKELIHOOD_TEXT
    return env


def finding_data(views: Sequence[Any]) -> str:
    """The JSON the report script filters, sorts and searches: one record per finding.

    Every string goes through ``visible_bidi`` first, and ``<``, ``>`` and ``&`` are written as
    JSON unicode escapes, so the block can never close its script element or hide a control
    character.
    """
    records = [
        {
            "id": view.report_id,
            "severity": view.severity,
            "rank": view.severity_rank,
            "status": view.status,
            "cwe": view.cwe_label,
            "file": visible_bidi(view.primary_path),
            "line": view.primary_line,
            "search": visible_bidi(
                " ".join(
                    (
                        view.report_id,
                        view.title,
                        view.cwe_label,
                        view.primary_path,
                        view.owasp_label,
                    )
                )
            ).lower(),
        }
        for view in views
    ]
    text = json.dumps(records, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def render_html(
    document: ReportDocument,
    *,
    pdf: bool = False,
    theme: Theme | None = None,
    annex: ComplianceAnnex | None = None,
    page_size: str = "A4",
    created: str | None = None,
) -> str:
    """The audit report page for ``document`` as one string; ``pdf`` selects the paged layout.

    ``annex`` is the compliance annex of the appendix; without it the default frameworks of
    ``reporting.compliance`` are used. ``page_size`` (``A4`` or ``Letter``) and ``created`` (an
    ISO date-time for the PDF metadata) apply to the paged layout only.
    """
    if page_size not in ("A4", "Letter"):
        raise RenderError(f"unknown page size {page_size!r}", reason_code="template_error")
    chosen = theme or DEFAULT_THEME
    header = running_header(document.classification).upper()
    footer = running_header(f"{document.report_id} {document.project_name}")
    css = _css_source("html/report.css", chosen)
    if pdf:
        css += _css_source(
            "html/pdf.css", chosen, header=header, footer=footer, page_size=page_size
        )
    else:
        css += _css_source("html/screen.css", chosen)
    views = document.views
    context: dict[str, Any] = {
        "doc": document,
        "views": views,
        "pdf": pdf,
        "csp": REPORT_CSP,
        "css": Markup(css),  # noqa: S704 - generated from validated theme values
        "script": Markup(_template_source("html/report.js")),  # noqa: S704 - packaged script
        "data_block": Markup(finding_data(views)),  # noqa: S704 - JSON with <, > and & escaped
        "charts": chart_set(document, chosen),
        "toc": document.chapters(),
        "num": {anchor: index for index, (anchor, _) in enumerate(document.chapters(), start=1)},
        "statuses": sorted({view.status for view in views}),
        "cwes": sorted({c for view in views for c in view.cwe}),
        "compliance": compliance_rows(document),
        "annex": annex if annex is not None else build_annex(document),
        "status_severity": STATUS_SEVERITY,
        "access_note": ACCESS_NOTE,
        "settled_title": SETTLED_TITLE,
        "settled_note": SETTLED_NOTE,
        "compared": document.change.asked and not document.change.files_only,
        "letters": _appendix_letters(document),
        "created": created,
    }
    return report_environment().get_template(REPORT_TEMPLATE).render(**context)


class HtmlRenderer:
    """Writes the report as one self-contained, interactive HTML file."""

    format = "html"
    extension = "html"
    binary = False

    def render(
        self, doc: ReportDocument, out: Path, *, theme: Theme | None = None, context: Any = None
    ) -> Path:
        """Write ``doc`` to ``out``."""
        out.parent.mkdir(parents=True, exist_ok=True)
        limit = context.html.max_bytes if isinstance(context, ReportingSettings) else MAX_BYTES
        page = render_within(doc, limit, theme=theme, annex=annex_for(doc, context))
        out.write_text(page, encoding="utf-8", newline="\n")
        return out


MAX_BYTES: Final = 50_000_000
# What is dropped, in order, when the page is over the cap; a finding is never dropped.
SHEDDING: Final = (
    ("context", "Snippet context lines were left out to keep the report under its size cap."),
    ("flow_notes", "Data-flow step notes were left out to keep the report under its size cap."),
    ("examples", "Secure code examples were left out to keep the report under its size cap."),
)


def _shed(document: ReportDocument, step: str) -> ReportDocument:
    views = []
    for view in document.views:
        if step == "context":
            evidence = tuple(
                e.model_copy(
                    update={"lines": tuple(line for line in e.lines if line.marked) or e.lines[:1]}
                )
                for e in view.evidence
            )
            views.append(view.model_copy(update={"evidence": evidence}))
        elif step == "flow_notes":
            flow = tuple(f.model_copy(update={"note": None}) for f in view.flow)
            views.append(view.model_copy(update={"flow": flow}))
        else:
            views.append(
                view.model_copy(update={"secure_example": "", "secure_example_language": ""})
            )
    return document.model_copy(update={"views": tuple(views)})


def render_within(
    document: ReportDocument,
    limit: int,
    *,
    theme: Theme | None = None,
    annex: ComplianceAnnex | None = None,
) -> str:
    """The page, shedding detail step by step while it is over ``limit`` bytes.

    Each step taken adds one limitation to the document. ``RenderError("output_too_large")`` is
    raised only when every step has been taken and the page is still too large.
    """
    page = render_html(document, theme=theme, annex=annex)
    for step, statement in SHEDDING:
        if len(page.encode("utf-8")) <= limit:
            return page
        document = _shed(document, step)
        limitation = Limitation(id=f"html-size-{step}", kind="output_size", statement=statement)
        document = document.model_copy(update={"limitations": (*document.limitations, limitation)})
        page = render_html(document, theme=theme, annex=annex)
    if len(page.encode("utf-8")) > limit:
        raise RenderError(
            f"the HTML report is over reporting.html.max_bytes ({limit}) after every reduction",
            reason_code="output_too_large",
        )
    return page
