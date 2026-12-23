r"""The ``secret.fragment`` detector: the lines of a key whose BEGIN line is not in the text.

Owning epic: E08 (#316).

The patterns for a private key start at its BEGIN line. A text that holds only the rest of a key (a
slice that was cut, a diff hunk, a key pasted in two pieces) has no such line, and the lines on
their own match nothing. This detector finds what is left:

* **A tail**: base64 lines that end at an ``END ... PRIVATE KEY`` line. ``MEDIUM``, subtype
  ``private_key_block``.
* **A middle piece**: two or more consecutive base64 lines of the same full width, which is 64
  (PEM), 70 (OpenSSH) or 76 (MIME) characters, plus the shorter line that closes them. ``LOW``,
  subtype ``high_entropy_string``, because nothing says what the bytes are.

A middle piece can also be a certificate or an embedded image. Those are redacted as well: a review
of the code around them loses nothing, and a certificate names its owner. They are not hard-coded
credentials, so the secret scan that *reports findings* leaves this detector out
(``register_secret_detectors(fragments=False)``); redaction, report masking and the egress guard
use it. Lists of hexadecimal digests have full-width lines too, but not the entropy of base64.

Lines may be indented, quoted one by one, or separated by a written ``\n``. When quotes stand
between them each line is a span of its own, so the literals around them stay literals. Every
pattern is bounded and each text is walked once. This module performs no network operation.
"""

from collections.abc import Iterator, Sequence
from typing import Final

from codekavach.core.models import Confidence, Language, PlaceholderKind, RawCode, RepoPath
from codekavach.privacy.detect.base import TypedSpan
from codekavach.privacy.detect.offsets import ByteOffsets
from codekavach.privacy.detect.prefilter import TextFacts
from codekavach.privacy.detect.safe_regex import safe_compile
from codekavach.privacy.detect.secrets.entropy import shannon_entropy

DETECTOR_ID: Final = "secret.fragment"
FULL_WIDTHS: Final = frozenset({64, 70, 76})
MIN_BITS: Final = 4.5  # as the base64 alphabet of ``secret.entropy``; hexadecimal stays under 4
_TAIL_WINDOW: Final = 16_000  # characters before an END line, as the key patterns allow
_MIN_TAIL_LINE: Final = 16  # any line but the last, so that a word before the key is not one

# A line of base64: not part of a longer word, except that a written ``\n`` may stand before it.
_START = r"(?:(?<=\\[nr])|(?<![A-Za-z0-9+/=_\\]))"
_FULL_LINE: Final = safe_compile(_START + r"[A-Za-z0-9+/]{64,76}(?![A-Za-z0-9+/=_])")
_ANY_LINE: Final = safe_compile(_START + r"=?[A-Za-z0-9+/]++={0,2}")
_BETWEEN: Final = safe_compile(r"""(?:\\[nr]|[\s"'`+,;.\\#*]){1,120}""")
_BREAK: Final = safe_compile(r"\n|\\n")
_QUOTE: Final = safe_compile(r"""["'`]""")
_END: Final = safe_compile(r"-----END [A-Z ]{0,24}PRIVATE KEY(?: BLOCK)?-----")

type _Lines = list[tuple[int, int]]


def _follows(raw: str, before: tuple[int, int], start: int) -> bool:
    """Whether only a line break, indentation, quotes and joiners stand between two lines."""
    between = _BETWEEN.fullmatch(raw, before[1], start)
    return between is not None and _BREAK.search(raw, before[1], start) is not None


def _runs(raw: str) -> Iterator[_Lines]:
    """Maximal runs of consecutive lines of one full width."""
    run: _Lines = []
    for match in _FULL_LINE.finditer(raw):
        line = match.span()
        if line[1] - line[0] not in FULL_WIDTHS:
            continue
        if run and line[1] - line[0] == run[0][1] - run[0][0] and _follows(raw, run[-1], line[0]):
            run.append(line)
            continue
        yield run
        run = [line]
    yield run


def _with_closing_line(raw: str, run: _Lines) -> _Lines:
    """``run`` and the shorter line after it, when it is set off exactly as the others are."""
    separator = raw[run[-2][1] : run[-1][0]]
    start = run[-1][1] + len(separator)
    if raw[run[-1][1] : start] != separator:
        return run
    last = _ANY_LINE.match(raw, start)
    return run if last is None else [*run, last.span()]


def _middles(raw: str) -> Iterator[_Lines]:
    for run in _runs(raw):
        if len(run) < 2:
            continue
        if shannon_entropy("".join(raw[start:end] for start, end in run)) >= MIN_BITS:
            yield _with_closing_line(raw, run)


def _tails(raw: str) -> Iterator[_Lines]:
    """The base64 lines before each END line, first line first, then the END line itself."""
    for end in _END.finditer(raw):
        window = max(0, end.start() - _TAIL_WINDOW)
        found = [match.span() for match in _ANY_LINE.finditer(raw, window, end.start())]
        lines: _Lines = [end.span()]
        for line in reversed(found):
            too_short = len(lines) > 1 and line[1] - line[0] < _MIN_TAIL_LINE
            if too_short or not _follows(raw, line, lines[0][0]):
                break
            lines.insert(0, line)
        if len(lines) > 1:
            yield lines


def _spans(raw: str, lines: _Lines) -> Sequence[tuple[int, int]]:
    """One span for a plain block; one per line when each is a literal of its own."""
    first, last = lines[0][0], lines[-1][1]
    return lines if _QUOTE.search(raw, first, last) else [(first, last)]


class FragmentDetector:
    """The ``secret.fragment`` detector."""

    id = DETECTOR_ID
    kinds = frozenset({PlaceholderKind.SECRET})

    def may_match(self, facts: TextFacts) -> bool:
        """False when no END line and no unbroken word as long as a full line is in the text."""
        shortest = min(FULL_WIDTHS)
        return "PRIVATE KEY" in facts.text or any(
            len(word) >= shortest for word in facts.text.split()
        )

    def detect(self, text: RawCode, *, path: RepoPath, language: Language) -> list[TypedSpan]:
        """Spans of the key lines that have no BEGIN line to be recognised by."""
        raw = text.expose()
        found = [
            (start, end, "private_key_block", Confidence.MEDIUM)
            for lines in _tails(raw)
            for start, end in _spans(raw, lines)
        ]
        found.extend(
            (start, end, "high_entropy_string", Confidence.LOW)
            for lines in _middles(raw)
            for start, end in _spans(raw, lines)
        )
        if not found:
            return []
        offsets = ByteOffsets(raw)
        return [
            TypedSpan(
                kind=PlaceholderKind.SECRET,
                subtype=subtype,
                start_byte=offsets.at(start),
                end_byte=offsets.at(end),
                confidence=confidence,
                detector=self.id,
            )
            for start, end, subtype, confidence in found
        ]


__all__ = ["DETECTOR_ID", "FULL_WIDTHS", "FragmentDetector"]
