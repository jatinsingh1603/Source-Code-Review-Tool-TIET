r"""The shared snippet renderer: one evidence snippet as HTML, plain text, Typst-safe text or runs.

Owning epic: E31 (E31-01).

``SnippetRenderer.render`` turns an ``EvidenceView`` into a ``SnippetMarkup`` for one of four
targets. It takes the masked ``EvidenceView`` rather than the core ``Evidence`` on purpose: every
renderer reads views, and the view is where secrets have already been masked, so no target can
print an unmasked value. All four targets come from the same rows (``SnippetRenderer.rows``), so
they always agree on the line numbers, the highlighted lines and the data-flow role lines.

- ``html``: a ``<table class="snippet">`` rendered by the ``_snippet.html`` partial in the
  sandboxed, autoescaping environment; the gutter is ``aria-hidden`` and not selectable
  (``snippet_css``).
- ``plain``: ``NNNN | text`` lines with a marker column and caret underlines under marked lines.
- ``latex_free_text``: the plain target with Typst-style backslash escapes in front of
  ``\ { } $ & # ^ _ ~ %`` and the backtick, for a possible Typst backend.
- ``docx_runs``: coloured tokens only; the tokens of a line join to exactly that line's text.

Lexing never raises: with no Pygments or a failing lexer the text is emitted unhighlighted and a
note says why. Tabs are kept in every text target and copied into caret lines, so carets line up
at any tab stop; ``SnippetStyle.tab_width`` sets the HTML ``tab-size``.
"""

from collections.abc import Sequence
from enum import StrEnum
from typing import ClassVar, Final, Self

from jinja2 import TemplateError
from jinja2.sandbox import SandboxedEnvironment
from pydantic import Field, field_validator, model_validator

from codekavach.core.log import get_logger
from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.evidence import MIN_GUTTER_WIDTH
from codekavach.report.model.finding_view import EvidenceView, FlowStep
from codekavach.report.render.base import RenderError
from codekavach.report.render.env import default_environment
from codekavach.report.render.snippets import lex_lines, token_palette

_log = get_logger(__name__)

SNIPPET_TEMPLATE: Final = "_snippet.html"
ROLE_MARKS: Final = {"source": "src", "sanitiser": "san", "sink": "snk", "step": "stp"}
# The role a flow step's role value shows as; anything else is an intermediate step.
_ROLE_OF: Final = {
    "source": "source",
    "sanitiser": "sanitiser",
    "sanitizer": "sanitiser",
    "sink": "sink",
    "propagator": "step",
    "step": "step",
}
# When several flow steps fall on one line, the most telling role wins.
_ROLE_PRIORITY: Final = ("sink", "sanitiser", "source", "step")
_TYPST_SPECIAL: Final = frozenset("\\{}$&#^_~%`")
_HEX_OR_EMPTY = r"^(#[0-9a-fA-F]{6})?$"


class SnippetTarget(StrEnum):
    """The output a snippet is rendered for."""

    HTML = "html"
    LATEX_FREE_TEXT = "latex_free_text"
    DOCX_RUNS = "docx_runs"
    PLAIN = "plain"


class SnippetToken(KavachModel):
    """One coloured run of one line."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    text: str
    css_class: str = ""
    colour: str = Field(default="", pattern=_HEX_OR_EMPTY)
    bold: bool = False
    italic: bool = False
    line: int = Field(ge=1)


class SnippetStyle(KavachModel):
    """How the gutter, markers and carets look."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    show_gutter: bool = True
    gutter_marker: str = ">"
    tab_width: int = Field(default=4, ge=1, le=16)
    caret: bool = True

    @field_validator("gutter_marker")
    @classmethod
    def _one_mark(cls, value: str) -> str:
        if len(value) != 1 or not value.isprintable() or value.isspace():
            raise ValueError("gutter_marker must be one printable, non-whitespace character")
        return value


DEFAULT_STYLE: Final = SnippetStyle()


class RenderedRow(KavachModel):
    """One line of a snippet as every target sees it."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    number: int = Field(ge=1)
    text: str
    highlighted: bool = False
    role: str = ""
    marker: str = ""
    tokens: tuple[SnippetToken, ...] = ()

    @property
    def role_mark(self) -> str:
        """``src``, ``san``, ``snk``, ``stp`` or empty."""
        return ROLE_MARKS.get(self.role, "")

    @property
    def classes(self) -> str:
        """The HTML row classes: ``hl`` for a marked line and ``role-<role>`` for a flow line."""
        parts = ["hl"] if self.highlighted else []
        if self.role:
            parts.append(f"role-{self.role}")
        return " ".join(parts)


class SnippetMarkup(KavachModel):
    """A rendered snippet; ``text`` is empty for ``docx_runs`` and ``tokens`` for the rest."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    target: SnippetTarget
    text: str = ""
    tokens: tuple[SnippetToken, ...] = ()
    line_numbers: tuple[int, ...] = ()
    highlighted_lines: tuple[int, ...] = ()
    role_lines: tuple[tuple[int, str], ...] = ()
    notes: tuple[str, ...] = ()

    @model_validator(mode="after")
    def _check_lines(self) -> Self:
        known = set(self.line_numbers)
        if not set(self.highlighted_lines) <= known:
            raise ValueError("a highlighted line is not a line of the snippet")
        if any(line not in known for line, _role in self.role_lines):
            raise ValueError("a role line is not a line of the snippet")
        if any(token.line not in known for token in self.tokens):
            raise ValueError("a token lies outside the snippet")
        if self.target is SnippetTarget.DOCX_RUNS and self.text:
            raise ValueError("the docx_runs target carries tokens, not text")
        if self.target is not SnippetTarget.DOCX_RUNS and self.tokens:
            raise ValueError("a text target carries text, not tokens")
        return self


def _role_lines(evidence: EvidenceView, flow: Sequence[FlowStep]) -> dict[int, str]:
    numbers = {line.number for line in evidence.lines}
    path = evidence.path.replace("\\", "/")
    found: dict[int, set[str]] = {}
    for step in flow:
        if step.path.replace("\\", "/") != path or step.line not in numbers:
            continue
        found.setdefault(step.line, set()).add(_ROLE_OF.get(step.role.strip().lower(), "step"))
    return {
        line: next(role for role in _ROLE_PRIORITY if role in roles)
        for line, roles in found.items()
    }


def _carets(text: str) -> str:
    """Carets under the non-blank part of ``text``; leading tabs are copied so carets align."""
    stripped = text.strip()
    if not stripped:
        return ""
    lead = len(text) - len(text.lstrip())
    indent = "".join("\t" if char == "\t" else " " for char in text[:lead])
    return indent + "^" * len(stripped)


def typst_escape(text: str) -> str:
    """``text`` with a backslash before each Typst/LaTeX special character."""
    return "".join("\\" + char if char in _TYPST_SPECIAL else char for char in text)


class SnippetRenderer:
    """Renders evidence snippets for every format from one set of rows."""

    def __init__(self, env: SandboxedEnvironment | None = None) -> None:
        self._env = env

    def rows(
        self,
        evidence: EvidenceView,
        *,
        style: SnippetStyle | None = None,
        flow: Sequence[FlowStep] = (),
    ) -> tuple[tuple[RenderedRow, ...], tuple[str, ...]]:
        """The rows of ``evidence`` and the notes (for example, why it is not highlighted)."""
        chosen = style or DEFAULT_STYLE
        texts = [line.text for line in evidence.lines]
        runs, note = lex_lines(texts, evidence.language)
        roles = _role_lines(evidence, flow)
        rows = tuple(
            RenderedRow(
                number=line.number,
                text=line.text,
                highlighted=line.marked,
                role=roles.get(line.number, ""),
                marker=chosen.gutter_marker if line.marked else "",
                tokens=tuple(
                    SnippetToken(
                        text=run.text,
                        css_class=run.css or "",
                        colour=run.colour or "",
                        bold=run.bold,
                        italic=run.italic,
                        line=line.number,
                    )
                    for run in line_runs
                ),
            )
            for line, line_runs in zip(evidence.lines, runs, strict=True)
        )
        return rows, (() if note is None else (note,))

    def render(
        self,
        evidence: EvidenceView,
        *,
        target: SnippetTarget,
        style: SnippetStyle | None = None,
        flow: Sequence[FlowStep] = (),
    ) -> SnippetMarkup:
        """``evidence`` rendered for ``target``; ``flow`` adds data-flow role markers.

        Raises:
            RenderError: ``template_error`` if the HTML partial cannot be rendered.
        """
        chosen = style or DEFAULT_STYLE
        rows, notes = self.rows(evidence, style=chosen, flow=flow)
        text = ""
        tokens: tuple[SnippetToken, ...] = ()
        if target is SnippetTarget.DOCX_RUNS:
            tokens = tuple(token for row in rows for token in row.tokens)
        elif target is SnippetTarget.HTML:
            text = self._html(rows, chosen, evidence.language)
        else:
            text = _plain(rows, chosen)
            if target is SnippetTarget.LATEX_FREE_TEXT:
                text = typst_escape(text)
        return SnippetMarkup(
            target=target,
            text=text,
            tokens=tokens,
            line_numbers=tuple(row.number for row in rows),
            highlighted_lines=tuple(row.number for row in rows if row.highlighted),
            role_lines=tuple((row.number, row.role) for row in rows if row.role),
            notes=notes,
        )

    def _html(self, rows: Sequence[RenderedRow], style: SnippetStyle, language: str) -> str:
        env = self._env or default_environment()
        try:
            macro = env.get_template(SNIPPET_TEMPLATE).module.snippet  # type: ignore[attr-defined]  # macros are dynamic
            return str(macro(rows, style, language))
        except TemplateError as error:
            _log.warning("snippet_template_failed", error_type=type(error).__name__)
            raise RenderError(
                f"template {SNIPPET_TEMPLATE!r} failed: {type(error).__name__}: {error.message}",
                reason_code="template_error",
            ) from error


def _plain(rows: Sequence[RenderedRow], style: SnippetStyle) -> str:
    if not rows:
        return ""
    width = max(MIN_GUTTER_WIDTH, *(len(str(row.number)) for row in rows))
    with_roles = any(row.role for row in rows)
    out: list[str] = []
    for row in rows:
        if style.show_gutter:
            mark = style.gutter_marker if row.highlighted else " "
            role = f"{row.role_mark:<3} " if with_roles else ""
            prefix = f"{mark}{role}{row.number:>{width}} |"
            blank = " " * (len(prefix) - 1) + "|"
            out.append(f"{prefix} {row.text}" if row.text else prefix)
        else:
            blank = ""
            out.append(row.text)
        carets = _carets(row.text) if row.highlighted and style.caret else ""
        if carets:
            out.append(f"{blank} {carets}" if blank else carets)
    return "\n".join(out) + "\n"


def snippet_css(style: SnippetStyle | None = None) -> str:
    """The CSS of the snippet table: gutter (never selected when copying), roles and tokens."""
    chosen = style or DEFAULT_STYLE
    rules = [
        f".snippet{{border-collapse:collapse;tab-size:{chosen.tab_width}}}",
        ".snippet td{padding:0 .5em;vertical-align:top}",
        ".snippet .ln{user-select:none;-webkit-user-select:none;text-align:right;color:#6b7280}",
        ".snippet .ln .mk,.snippet .ln .rm{margin-right:.4em;font-weight:600}",
        ".snippet .src{white-space:pre}",
        ".snippet tr.hl{background:#fff4c2}",
        ".snippet tr.role-source .ln{box-shadow:inset 3px 0 #1565c0}",
        ".snippet tr.role-step .ln{box-shadow:inset 3px 0 #5b6575}",
        ".snippet tr.role-sanitiser .ln{box-shadow:inset 3px 0 #2e7d32}",
        ".snippet tr.role-sink .ln{box-shadow:inset 3px 0 #c62828}",
    ]
    for css, colour, bold, italic in token_palette():
        extra = (";font-weight:600" if bold else "") + (";font-style:italic" if italic else "")
        rules.append(f".snippet .{css}{{color:{colour}{extra}}}")
    return "".join(rules)
