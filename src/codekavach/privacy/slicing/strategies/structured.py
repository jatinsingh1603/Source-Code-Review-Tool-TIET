"""The slice of a finding in a configuration file or SQL: lines, chosen without a parser (E26-02).

Owning epic: E26.

These files have no syntax tree here, so the unit is the line. Around the finding the slice takes a
window whose size follows the budget, and with it what the reader needs to place it:

* the lines above it that it is nested in, by indentation (``spec:``, ``containers:``), and the
  ``kind`` of a Kubernetes document;
* the section header of a TOML or properties file;
* for SQL the statement it is in, from its first line;
* for a finding that says something is missing (``core.absence``) the whole block it stands in, as
  code gets the whole function: what is absent cannot be seen in a window.

A Dockerfile, and every file at L1 and L2, is taken whole when the budget allows it. A file over
the budget falls back to the window with ``fallback_reason = "over_budget"``.
"""

import re
from typing import Final

from codekavach.core.absence import rests_on_absence
from codekavach.core.models import (
    Candidate,
    CodeRegion,
    CodeSlice,
    RawCode,
    SegmentRole,
    SliceSegment,
    SliceStrategy,
)
from codekavach.core.models.text import split_lines
from codekavach.privacy.slicing.assemble import assemble, numbered_labels
from codekavach.privacy.slicing.base import SlicingError
from codekavach.privacy.slicing.budget import SliceBudget
from codekavach.privacy.slicing.cutting import trim_blank
from codekavach.privacy.slicing.forms import StructuredForm
from codekavach.privacy.slicing.index import ParseIndex
from codekavach.privacy.slicing.shape import Lines
from codekavach.privacy.slicing.strategies.enclosing import slice_id_for
from codekavach.privacy.slicing.strategies.window import window_size
from codekavach.privacy.slicing.stubs import StubStats

_DOCUMENT_KIND: Final = re.compile(r"(?:apiVersion|kind)[ \t]*:")
_SECTION: Final = re.compile(r"[ \t]*\[")
_BY_SECTION: Final = frozenset({StructuredForm.TOML, StructuredForm.PROPERTIES})
_MAX_STATEMENT: Final = 200  # lines of one SQL statement looked back over


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" \t"))


def _nesting(lines: list[str], first: int, form: StructuredForm) -> list[int]:
    """The numbers of the lines above ``first`` that say where it stands, nearest first."""
    found: list[int] = []
    if form in _BY_SECTION:
        for number in range(first - 1, 0, -1):
            if _SECTION.match(lines[number - 1]):
                return [number]
        return []
    if form is StructuredForm.SQL:
        return []
    level = _indent(lines[first - 1])
    for number in range(first - 1, 0, -1):
        line = lines[number - 1]
        if form is StructuredForm.YAML and line.startswith("---"):
            break
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if _indent(line) < level or (
            form is StructuredForm.YAML and _DOCUMENT_KIND.match(line) is not None
        ):
            level = min(level, _indent(line))
            found.append(number)
    return found


def _block(lines: list[str], line: int) -> Lines:
    """The innermost block around ``line`` by indentation: its first line and all nested in it."""
    level = _indent(lines[line - 1])
    start = line
    for number in range(line - 1, 0, -1):
        text = lines[number - 1]
        if text.strip() and _indent(text) < level:
            start, level = number, _indent(text)
            break
    end = line
    for number in range(line + 1, len(lines) + 1):
        text = lines[number - 1]
        if text.strip() and _indent(text) <= level:
            break
        end = number
    return Lines(start, end)


def _statement(lines: list[str], line: int) -> Lines:
    """The SQL statement that holds ``line``, by the lines that end with a semicolon."""
    start = line
    while start > max(1, line - _MAX_STATEMENT) and not lines[start - 2].rstrip().endswith(";"):
        start -= 1
    end = line
    while end < min(len(lines), line + _MAX_STATEMENT) and not lines[end - 1].rstrip().endswith(
        ";"
    ):
        end += 1
    return Lines(start, end)


def _window(
    lines: list[str], wanted: list[Lines], form: StructuredForm, around: tuple[int, int]
) -> set[int]:
    """The numbers of the lines to show for ``wanted`` with ``around`` lines before and after."""
    before, after = around
    kept: set[int] = set()
    for region in wanted:
        taken = Lines(max(1, region.start - before), min(len(lines), region.end + after))
        if form is StructuredForm.SQL and before:
            statement = _statement(lines, region.start)
            taken = Lines(max(taken.start, statement.start), max(region.end, statement.end))
            taken = Lines(taken.start, min(taken.end, region.end + after))
        kept.update(range(taken.start, taken.end + 1))
        kept.update(_nesting(lines, taken.start, form))
        kept.update(_nesting(lines, region.start, form))
    return kept


def _segments(path: str, lines: list[str], kept: set[int], at: int) -> list[SliceSegment]:
    """``kept`` as segments of whole lines; the one that holds line ``at`` is the primary."""
    runs: list[Lines] = []
    for number in sorted(kept):
        if runs and number == runs[-1].end + 1:
            runs[-1] = Lines(runs[-1].start, number)
        else:
            runs.append(Lines(number, number))
    found: list[SliceSegment] = []
    for run in runs:
        trimmed = trim_blank(lines, run)
        if trimmed is None:
            if not run.contains(at):
                continue
            trimmed = run
        elif run.contains(at) and not trimmed.contains(at):
            trimmed = Lines(min(trimmed.start, at), max(trimmed.end, at))
        found.append(
            SliceSegment(
                path=path,
                region=CodeRegion(start_line=trimmed.start, end_line=trimmed.end),
                text=RawCode("\n".join(lines[trimmed.start - 1 : trimmed.end])),
                role=SegmentRole.PRIMARY if trimmed.contains(at) else SegmentRole.CONTEXT,
            )
        )
    return found


class StructuredStrategy:
    """Cuts lines out of a configuration file or an SQL file."""

    def __init__(self, *, whole: bool) -> None:
        self._whole = whole

    def build_with_stats(
        self, candidate: Candidate, parsed: ParseIndex, *, budget: SliceBudget
    ) -> tuple[CodeSlice, StubStats]:
        """The slice for ``candidate``, or ``SlicingError`` with the reason it cannot be made."""
        primary = candidate.locations[0]
        path = primary.path
        excluded, reason = parsed.is_excluded(path)
        if excluded:
            raise SlicingError(reason)
        form = parsed.structured_form(path)
        text = parsed.structured_text(path)
        if form is None or text is None:
            raise SlicingError("unsupported_language")
        lines = split_lines(text.expose())
        wanted = [
            Lines(min(each.start_line, len(lines)), min(each.end_line, len(lines)))
            for each in candidate.locations
            if each.path == path
        ]
        language = parsed.language_of(path)

        def cost(segments: list[SliceSegment]) -> int:
            text = assemble(segments, language=language, labels=numbered_labels([path]))
            return budget.cost(text)

        def made(
            segments: list[SliceSegment], strategy: SliceStrategy, *, over: bool = False
        ) -> tuple[CodeSlice, StubStats]:
            slice_ = CodeSlice(
                id=slice_id_for(candidate, segments, strategy),
                candidate_id=candidate.id,
                language=language,
                strategy=strategy,
                segments=tuple(segments),
                token_estimate=cost(segments),
                truncated=over,
                fallback_reason="over_budget" if over else None,
            )
            return slice_, StubStats()

        at = wanted[0].start
        over = False
        if self._whole or form is StructuredForm.DOCKERFILE:
            segments = _segments(path, lines, set(range(1, len(lines) + 1)), at)
            if cost(segments) <= budget.max_tokens:
                return made(segments, SliceStrategy.WHOLE_FILE)
            over = True
        before, after = window_size(budget, len(wanted))
        blocks: list[Lines] = []
        if rests_on_absence(candidate) and form is not StructuredForm.SQL:
            blocks = [_block(lines, each.start) for each in wanted]
        while True:
            kept = _window(lines, wanted, form, (before, after))
            for block in blocks:
                kept |= _window(lines, [block], form, (0, 0))
            segments = _segments(path, lines, kept, at)
            if cost(segments) <= budget.max_tokens:
                return made(segments, SliceStrategy.SINK_WINDOW, over=over)
            if before == after == 0:
                if not blocks:
                    raise SlicingError("over_budget")
                blocks = []  # the block alone is over the budget: the line and its place
            before, after = before // 2, after // 2
