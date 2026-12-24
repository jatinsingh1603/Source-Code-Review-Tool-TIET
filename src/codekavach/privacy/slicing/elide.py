"""Elision markers and elided text.

Owning epic: E11.

A removed region is replaced by one comment line, never by a bare ``...``: a comment parses in every
language and cannot be mistaken for code by a model or by the renamer (E09). The marker starts at
column 0, so it never changes the indentation the surrounding lines rely on. It holds no word: a
word here would be equal to some client's name (a parameter called ``elided``), and a payload that
contains an original name is refused, so that client's finding would never be reviewed.

Syntactic coherence (the rule the slicing strategies keep and the tests check by re-parsing):

* a segment starts at the beginning of a statement or declaration and ends at the end of one;
* when a block is cut, its opening line and its closing token stay in place, with one marker
  between them (the strategies keep the header lines of a compound statement and, in languages
  with braces, its closing line);
* a segment inside a class or function keeps the container's header as a context segment, so the
  indented code that follows it parses.

``elide_region`` is the text-level form of the rule: given the lines of a region and the line
ranges to keep, it returns the kept lines with one marker for every removed stretch.

PHP needs one thing more: its code is code only after an opening tag, so ``ModeTracker`` says
which tag line has to come before a segment or one of our own lines (``slicing.phptags``).
"""

from collections.abc import Sequence
from typing import Final

from codekavach.core.models import Language
from codekavach.privacy.slicing.phptags import (
    CLOSE_TAG,
    OPEN_TAG,
    ends_in_code,
    starts_in_code,
)

_HASH_COMMENT: Final = "# [...]"
_SLASH_COMMENT: Final = "// [...]"
_DASH_COMMENT: Final = "-- [...]"
_BY_LANGUAGE: Final = {
    Language.PYTHON: _HASH_COMMENT,
    Language.JAVASCRIPT: _SLASH_COMMENT,
    Language.TYPESCRIPT: _SLASH_COMMENT,
    Language.JAVA: _SLASH_COMMENT,
    Language.GO: _SLASH_COMMENT,
    Language.CSHARP: _SLASH_COMMENT,
    Language.C: _SLASH_COMMENT,
    Language.CPP: _SLASH_COMMENT,
    Language.PHP: _SLASH_COMMENT,
    Language.KOTLIN: _SLASH_COMMENT,
    Language.RUBY: _HASH_COMMENT,
    # Configuration files and SQL (``slicing.forms``). A line of ours is read by the model and by
    # our own code, never by a parser of the format, so ``#`` serves where a format has no comment.
    Language.YAML: _HASH_COMMENT,
    Language.TOML: _HASH_COMMENT,
    Language.XML: _HASH_COMMENT,
    Language.DOCKERFILE: _HASH_COMMENT,
    Language.TERRAFORM: _HASH_COMMENT,
    Language.UNKNOWN: _HASH_COMMENT,  # a properties file
    Language.JSON: _SLASH_COMMENT,
    Language.SQL: _DASH_COMMENT,
}


def elision_marker(language: Language) -> str:
    """The comment line that stands for removed code in ``language``.

    Raises:
        ValueError: ``language`` has no comment form registered here.
    """
    try:
        return _BY_LANGUAGE[language]
    except KeyError:
        raise ValueError(f"no elision marker for language {language.value!r}") from None


def ends_open(text: str, language: Language) -> bool:
    """Whether ``text`` ends with a header whose body was left out.

    With braces the closing line follows. A Python function that is shown by its signature alone
    would read as an empty one at the end of a file, so the marker has to say that it is not.
    """
    return language is Language.PYTHON and text.rstrip().endswith(":")


def comment_prefix(language: Language) -> str:
    """The line-comment opener of ``language`` (``#``, ``//`` or ``--``)."""
    return elision_marker(language).split(" ", 1)[0]


def opening(language: Language) -> str:
    """What has to come before the first comment of a text for it to be code (PHP's tag)."""
    return f"{OPEN_TAG} " if language is Language.PHP else ""


def standalone(text: str, language: Language) -> str:
    """A piece of code as a text that parses as code on its own."""
    return f"{OPEN_TAG}\n{text}" if language is Language.PHP else text


class ModeTracker:
    """The tag lines a text needs between its pieces; none at all outside PHP."""

    def __init__(self, language: Language, *, in_code: bool = False) -> None:
        self._php = language is Language.PHP
        self._in_code = in_code

    def _switch(self, wanted: bool) -> tuple[str, ...]:
        if not self._php or wanted is self._in_code:
            return ()
        self._in_code = wanted
        return (OPEN_TAG if wanted else CLOSE_TAG,)

    def before_comment(self) -> tuple[str, ...]:
        """The lines needed before a comment line of our own."""
        return self._switch(True)

    def before_segment(self, text: str, first_line: int) -> tuple[str, ...]:
        """The lines needed before a segment, whose text is then passed over."""
        if not self._php:
            return ()
        starts = starts_in_code(text, first_line)
        lines = self._switch(starts)
        self._in_code = ends_in_code(text, in_code=starts)
        return lines


def elide_region(text: str, keep_ranges: Sequence[tuple[int, int]], language: Language) -> str:
    """``text`` with every line outside ``keep_ranges`` replaced by one marker per stretch.

    ``keep_ranges`` are 1-based inclusive line ranges of ``text``. They may overlap, be given in
    any order or reach outside the text (they are clamped). Kept lines keep their order and
    content; a stretch of removed lines, before, between or after kept lines, becomes one marker.
    With nothing to keep the whole text becomes a single marker.
    """
    marker = elision_marker(language)
    lines = text.split("\n")
    keep = [False] * len(lines)
    for start, end in keep_ranges:
        for number in range(max(start, 1), min(end, len(lines)) + 1):
            keep[number - 1] = True
    out: list[str] = []
    in_gap = False
    for line, kept in zip(lines, keep, strict=True):
        if kept:
            out.append(line)
            in_gap = False
        elif not in_gap:
            out.append(marker)
            in_gap = True
    return "\n".join(out)
