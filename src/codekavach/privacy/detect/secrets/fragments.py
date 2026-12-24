r"""The ``secret.fragment`` detector: the lines of a key whose BEGIN line is not in the text.

Owning epic: E08 (#316).

The patterns for a private key start at its BEGIN line. A text that holds only the rest of a key (a
slice that was cut, a diff hunk, a key pasted in two pieces) has no such line, and the lines on
their own match nothing. This detector finds what is left:

* **A tail**: base64 lines that end at an ``END ... PRIVATE KEY`` line. ``MEDIUM``, subtype
  ``private_key_block``.
* **A middle piece**: two or more consecutive base64 lines of one width, plus the shorter line that
  closes them. Any width from 40 to 512 characters counts: 64 (PEM), 70 (OpenSSH) and 76 (MIME) are
  the usual ones, and a key wrapped by hand or by another tool has 48, 60, 72, 80 or 128. At an
  unusual width the lines must also mix digits with both letter cases and come close to random
  text, so that a column of long names of equal length is not taken for a key. ``LOW``, subtype
  ``high_entropy_string``, because nothing says what the bytes are.
* **A long run**: one unbroken word of base64 that is longer than ``secret.entropy`` reads (512
  characters), such as an encrypted key or a key store in one literal. ``LOW``, same subtype. An
  RSA key in this form has a known start, which ``patterns.py`` reports.

A middle piece or a long run can also be a certificate or an embedded image. Those are redacted as
well: a review of the code around them loses nothing, and a certificate names its owner. They are
not hard-coded credentials, so the secret scan that *reports findings* leaves this detector out
(``register_secret_detectors(fragments=False)``); redaction, report masking and the egress guard
use it. Lists of hexadecimal digests have full-width lines too, but not the entropy of base64.

Lines may be indented, commented, separated by a written ``\n``, or quoted one by one with the code
of one statement between them (``out.append("...\n");``). When quotes stand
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
from codekavach.privacy.detect.secrets.entropy import MAX_LITERAL, shannon_entropy

DETECTOR_ID: Final = "secret.fragment"
USUAL_WIDTHS: Final = frozenset({64, 70, 76})
MIN_WIDTH: Final = 40  # 30 bytes; a shorter line is too weak to tell from two names in a column
MIN_BITS: Final = 4.5  # as the base64 alphabet of ``secret.entropy``; hexadecimal stays under 4
# Two lines of 40 random base64 characters measure about 5.4 bits; joined words stay under 4.8.
UNUSUAL_MIN_BITS: Final = 5.0
_TAIL_WINDOW: Final = 16_000  # characters before an END line, as the key patterns allow
_MIN_TAIL_LINE: Final = 16  # any line but the last, so that a word before the key is not one

# A line of base64: not part of a longer word, except that a written ``\n`` may stand before it.
_START = r"(?:(?<=\\[nr])|(?<![A-Za-z0-9+/=_\\]))"
_FULL_LINE: Final = safe_compile(
    _START + rf"[A-Za-z0-9+/]{{{MIN_WIDTH},{MAX_LITERAL}}}(?![A-Za-z0-9+/=_])"
)
_ANY_LINE: Final = safe_compile(_START + r"=?[A-Za-z0-9+/]++={0,2}")
_LONG_RUN: Final = safe_compile(_START + rf"[A-Za-z0-9+/_\-]{{{MAX_LITERAL + 1},}}+={{0,2}}")
_BETWEEN: Final = safe_compile(r"""(?:\\[nr]|[\s"'`+,;.\\#*/]){1,120}""")
# Two literals on two lines, with a call or an assignment around each.
_BETWEEN_LITERALS: Final = safe_compile(
    r"""(?:\\[nr]){0,2}["'`][^"'`\n]{0,60}\n[^"'`\n]{0,60}["'`]"""
)
_BREAK: Final = safe_compile(r"\n|\\n")
_QUOTE: Final = safe_compile(r"""["'`]""")
_CHARACTER_KINDS: Final = tuple(safe_compile(kind) for kind in ("[0-9]", "[a-z]", "[A-Z]"))
_END: Final = safe_compile(r"-----END [A-Z ]{0,24}PRIVATE KEY(?: BLOCK)?-----")

type _Lines = list[tuple[int, int]]


def _follows(raw: str, before: tuple[int, int], start: int) -> bool:
    """Whether two lines belong together.

    Only a line break, indentation, quotes, comment marks and joiners stand between them, or each
    is a literal in a statement of its own.
    """
    if _BETWEEN_LITERALS.fullmatch(raw, before[1], start) is not None:
        return True
    between = _BETWEEN.fullmatch(raw, before[1], start)
    return between is not None and _BREAK.search(raw, before[1], start) is not None


def _runs(raw: str) -> Iterator[_Lines]:
    """Maximal runs of consecutive lines of one width."""
    run: _Lines = []
    for match in _FULL_LINE.finditer(raw):
        line = match.span()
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


def _is_random(text: str, width: int) -> bool:
    """Whether the joined lines of one width read as random bytes and not as names."""
    if width in USUAL_WIDTHS:
        return shannon_entropy(text) >= MIN_BITS
    mixed = all(kind.search(text) for kind in _CHARACTER_KINDS)
    return mixed and shannon_entropy(text) >= UNUSUAL_MIN_BITS


def _middles(raw: str) -> Iterator[_Lines]:
    for run in _runs(raw):
        if len(run) < 2:
            continue
        if _is_random("".join(raw[start:end] for start, end in run), run[0][1] - run[0][0]):
            yield _with_closing_line(raw, run)


def _tails(raw: str) -> Iterator[_Lines]:
    """The base64 lines before each END line, first line first, then the END line itself."""
    before = 0  # a key does not reach over the END line of another, so no text is read twice
    for end in _END.finditer(raw):
        window = max(before, end.start() - _TAIL_WINDOW)
        before = end.end()
        found = [
            match.span()
            for match in _ANY_LINE.finditer(raw, window, end.start())
            if match.group().strip("/")  # the mark of a comment is no line of a key
        ]
        lines: _Lines = [end.span()]
        for line in reversed(found):
            short = line[1] - line[0] < _MIN_TAIL_LINE
            if (short and len(lines) > 1) or not _follows(raw, line, lines[0][0]):
                if short:  # a word of the code between two literals; ``_follows`` judges it
                    continue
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
        return (
            "PRIVATE KEY" in facts.text or max(map(len, facts.text.split()), default=0) >= MIN_WIDTH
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
        found.extend(
            (*match.span(), "high_entropy_string", Confidence.LOW)
            for match in _LONG_RUN.finditer(raw)
            if shannon_entropy(match.group()) >= MIN_BITS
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


__all__ = ["DETECTOR_ID", "MIN_WIDTH", "USUAL_WIDTHS", "FragmentDetector"]
