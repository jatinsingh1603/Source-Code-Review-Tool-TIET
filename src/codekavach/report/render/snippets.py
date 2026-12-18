"""The shared snippet renderer: Pygments tokens with line numbers, for every format.

Owning epic: E31 (E31-01).

Input is an ``EvidenceView`` whose text is already masked. ``html_rows`` returns escaped HTML per
line (token spans with inline-free CSS classes), ``token_rows`` returns coloured runs for DOCX and
XLSX. Lexing is per snippet, so a multi-line string keeps its colour across lines. If Pygments is
missing the text is returned unhighlighted, never dropped.

``lex_lines`` is the one lexing routine (also used by ``codekavach.report.render.snippet``). Every
``Language`` member has a Pygments lexer name in ``_LEXERS``; ``unknown`` and any unmapped name use
the plain ``text`` lexer. Pygments normalises line breaks and drops a leading BOM before lexing, so
the text is lexed with those characters replaced by spaces (same length) and the runs are cut from
the original text by position: the runs of a line always join to exactly that line's text.
"""

import importlib
from collections.abc import Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Final

from markupsafe import Markup, escape

from codekavach.core.log import get_logger
from codekavach.report.model.finding_view import EvidenceView

_LEXERS: Final = {
    "python": "python",
    "javascript": "javascript",
    "typescript": "typescript",
    "java": "java",
    "kotlin": "kotlin",
    "c": "c",
    "cpp": "cpp",
    "php": "php",
    "go": "go",
    "csharp": "csharp",
    "ruby": "ruby",
    "dockerfile": "docker",
    "terraform": "terraform",
    "yaml": "yaml",
    "json": "json",
    "toml": "toml",
    "xml": "xml",
    "shell": "bash",
    "sql": "sql",
    "html": "html",
    "unknown": "text",
}
_PLAIN_LEXER: Final = "text"
_log = get_logger(__name__)
# Token class -> (css class, colour, bold, italic); a light palette that prints well.
_STYLE: Final[dict[str, tuple[str, str, bool, bool]]] = {
    "Keyword": ("k", "#7c3aed", True, False),
    "Name.Builtin": ("nb", "#0e7490", False, False),
    "Name.Function": ("nf", "#1d4ed8", False, False),
    "Name.Class": ("nc", "#1d4ed8", True, False),
    "Name.Decorator": ("nd", "#a16207", False, False),
    "Literal.String": ("s", "#15803d", False, False),
    "Literal.Number": ("m", "#b45309", False, False),
    "Comment": ("c", "#6b7280", False, True),
    "Operator": ("o", "#be123c", False, False),
}


@dataclass(frozen=True)
class Run:
    """One coloured run of text."""

    text: str
    colour: str | None = None
    bold: bool = False
    italic: bool = False
    css: str | None = None


@dataclass(frozen=True)
class SnippetRow:
    """One numbered line of a snippet."""

    number: int
    marked: bool
    runs: tuple[Run, ...]

    @property
    def html(self) -> Markup:
        """The escaped line with token spans."""
        parts = []
        for run in self.runs:
            if run.css:
                parts.append(Markup('<span class="t{}">{}</span>').format(run.css, run.text))
            else:
                parts.append(escape(run.text))
        return Markup("").join(parts)

    @property
    def text(self) -> str:
        """The plain line."""
        return "".join(run.text for run in self.runs)


def _style(token_type: Any) -> tuple[str, str, bool, bool] | None:
    current = token_type
    while current is not None and len(current):
        key = ".".join(current)
        if key in _STYLE:
            return _STYLE[key]
        current = current.parent
    return None


def lexer_name(language: str) -> str:
    """The Pygments lexer name of ``language``; ``text`` for ``unknown`` and unmapped names."""
    return _LEXERS.get(language, _PLAIN_LEXER)


@lru_cache(maxsize=32)
def _lexer(language: str) -> Any:
    try:
        lexers = importlib.import_module("pygments.lexers")
        util = importlib.import_module("pygments.util")
    except ImportError:
        return None
    try:
        return lexers.get_lexer_by_name(lexer_name(language), stripnl=False, ensurenl=False)
    except util.ClassNotFound:
        return None


def _plain(lines: Sequence[str]) -> tuple[tuple[Run, ...], ...]:
    return tuple((Run(text),) if text else () for text in lines)


def _lexable(text: str) -> str:
    """``text`` with the characters Pygments would rewrite replaced by spaces (same length)."""
    cleaned = text.replace("\r", " ")
    return " " + cleaned[1:] if cleaned.startswith("\ufeff") else cleaned


def lex_lines(
    lines: Sequence[str], language: str
) -> tuple[tuple[tuple[Run, ...], ...], str | None]:
    """The coloured runs of each line and a note when highlighting was not possible.

    The runs of line ``i`` always join to exactly ``lines[i]``. The note reads
    ``highlighting unavailable for <language>: <reason>``; this function never raises.
    """
    lexer = _lexer(language)
    if lexer is None:
        if lexer_name(language) == _PLAIN_LEXER:
            return _plain(lines), None
        return _plain(lines), f"highlighting unavailable for {language}: no lexer available"
    joined = "\n".join(lines)
    per_line: list[list[Run]] = [[] for _ in lines]
    try:
        tokens = list(lexer.get_tokens(_lexable(joined)))
    except Exception as error:  # noqa: BLE001 - a lexer bug must not stop the report
        _log.warning("snippet_lexer_failed", language=language, error_type=type(error).__name__)
        reason = type(error).__name__
        return _plain(lines), f"highlighting unavailable for {language}: {reason}"
    if sum(len(value) for _token, value in tokens) != len(joined):
        return _plain(lines), f"highlighting unavailable for {language}: lexer changed the text"
    index = 0
    position = 0
    for token_type, value in tokens:
        original = joined[position : position + len(value)]
        position += len(value)
        style = _style(token_type)
        for offset, piece in enumerate(original.split("\n")):
            if offset:
                index += 1
            if piece and index < len(per_line):
                if style:
                    css, colour, bold, italic = style
                    per_line[index].append(Run(piece, colour, bold, italic, css))
                else:
                    per_line[index].append(Run(piece))
    return tuple(tuple(runs) for runs in per_line), None


def token_rows(evidence: EvidenceView) -> tuple[SnippetRow, ...]:
    """The snippet as rows of coloured runs."""
    per_line, _note = lex_lines([line.text for line in evidence.lines], evidence.language)
    return tuple(
        SnippetRow(number=line.number, marked=line.marked, runs=runs)
        for line, runs in zip(evidence.lines, per_line, strict=True)
    )


def token_palette() -> tuple[tuple[str, str, bool, bool], ...]:
    """The token styles as (css class, colour, bold, italic), in a fixed order."""
    return tuple(_STYLE.values())


def css_rules() -> str:
    """The CSS of the token classes."""
    rules = []
    for css, colour, bold, italic in _STYLE.values():
        extra = (";font-weight:600" if bold else "") + (";font-style:italic" if italic else "")
        rules.append(f".t{css}{{color:{colour}{extra}}}")
    return "".join(rules)
