"""The ``secret.composed`` detector: secrets split across literals or wrapped in an encoding.

Owning epic: E08 (#356).

The other secret detectors read the text as it is written, so a credential written as two
literals (``"ghp_ab" + "cd..."``, Python's implicit ``"ab" "cd"``) or as the base64 or hex of
itself passes them: no single literal has the credential's shape. At L1, where redaction is the
only transformation, that value would leave the machine. This detector closes both gaps.

**Joined literals.** Adjacent quoted literals joined by ``+`` (Python, JavaScript, Java, Go, C#),
``.`` (PHP) or nothing but white space (Python, C, Ruby implicit concatenation) form a run. Each
run of two or more is replaced, in a view of the text, by one literal holding the joined
contents, and the pattern, assignment and entropy detectors run over that view, so a
detector that needs the name before the value (``secretKey = ...``) still sees it. Only the
lines that hold a run are put in the view, so the extra cost is bounded by those lines. A span
that touches a run is mapped back to the original text and widened to the contents of the whole
run, joiners included: the expression becomes one placeholder (``"<SECRET:...>"``).

**Encoded literals.** A literal whose contents are strict base64 (16 characters or more) or hex
(32 or more, even) is decoded; when the decoded text is printable and the pattern or assignment
detector finds a credential in it (``LOW`` hits aside), or it has the shape of a JSON Web Token,
the whole encoded literal is redacted with that subtype. An encoding inside an encoding (the
base64 of a base64 token, as Kubernetes manifests in a Helm secret hold it) is decoded as well,
:data:`MAX_DECODE_DEPTH` levels in all. Decoding only shrinks a text and a literal over 8192
characters is not decoded, so the cost is bounded.

Fail closed: a span is mapped to the outermost bytes it could cover, never to fewer. Literals
are found by a linear scan that does not cross a line inside ``'`` or ``"`` quotes; a
mis-paired quote can only make a run that no detector matches, or a span that is wider than it
needs to be. This module performs no network operation.
"""

import base64
import binascii
from bisect import bisect_right
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final, NamedTuple

from codekavach.core.models import Confidence, Language, PlaceholderKind, RawCode, RepoPath
from codekavach.privacy.detect.base import TypedSpan
from codekavach.privacy.detect.offsets import ByteOffsets
from codekavach.privacy.detect.safe_regex import safe_compile
from codekavach.privacy.detect.secrets.assignment import AssignmentDetector
from codekavach.privacy.detect.secrets.entropy import EntropyDetector
from codekavach.privacy.detect.secrets.patterns import PatternDetector

DETECTOR_ID: Final = "secret.composed"
_MAX_ENCODED: Final = 8192
MAX_DECODE_DEPTH: Final = 3
_MIN_BASE64: Final = 16
_MIN_HEX: Final = 32

_LITERAL: Final = safe_compile(
    r'"(?P<d>(?:[^"\\\n]|\\.)*+)"'
    r"|'(?P<s>(?:[^'\\\n]|\\.)*+)'"
    r"|`(?P<b>(?:[^`\\]|\\.)*+)`"
)
_JOINER: Final = safe_compile(r"(?:\s|\\\n)*+(?:[+.](?:\s|\\\n)*+)?")
_BASE64: Final = safe_compile(r"[A-Za-z0-9+/]+={0,2}|[A-Za-z0-9_-]+={0,2}")
_HEX: Final = safe_compile(r"(?:[0-9a-fA-F]{2})+")
# The JWT pattern's shape without its validator: a token someone took the trouble to encode is
# redacted on its shape alone, since a header that does not decode proves nothing here.
_JWT_SHAPE: Final = safe_compile(r"eyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]*)?")


class _Piece(NamedTuple):
    """One literal: its contents' character range in the text and its quote character."""

    start: int
    end: int
    quote: str


@dataclass(frozen=True)
class _Segment:
    """A stretch of the view copied from the text: view ``[view, view + length)`` maps to raw."""

    view: int
    raw: int
    length: int


@dataclass(frozen=True)
class _Region:
    """The view range of one joined run's contents and the raw range of its pieces' contents."""

    view_start: int
    view_end: int
    raw_start: int
    raw_end: int


def _literals(raw: str) -> list[_Piece]:
    pieces: list[_Piece] = []
    for match in _LITERAL.finditer(raw):
        group = "d" if match["d"] is not None else "s" if match["s"] is not None else "b"
        if group == "b" and "${" in match[group]:
            continue  # a template with substitutions is code, not a literal
        start, end = match.span(group)
        pieces.append(_Piece(start, end, raw[start - 1]))
    return pieces


def _runs(raw: str, pieces: Sequence[_Piece]) -> list[list[_Piece]]:
    """Maximal runs of two or more literals that only joiners separate."""
    runs: list[list[_Piece]] = []
    current: list[_Piece] = []
    for piece in pieces:
        if current and _JOINER.fullmatch(raw, current[-1].end + 1, piece.start - 1):
            current.append(piece)
            continue
        if len(current) > 1:
            runs.append(current)
        current = [piece]
    if len(current) > 1:
        runs.append(current)
    return runs


class _View:
    """The lines that hold runs, with every run replaced by one literal of the joined contents.

    Only those lines are copied, each whole with its line break, so a detector that reads the
    name before a value still sees it and a file full of other code costs nothing extra.
    """

    def __init__(self, raw: str, runs: Sequence[Sequence[_Piece]]) -> None:
        parts: list[str] = []
        self.segments: list[_Segment] = []
        self.regions: list[_Region] = []
        view = 0

        def copy(start: int, end: int) -> None:
            nonlocal view
            if end > start:
                parts.append(raw[start:end])
                self.segments.append(_Segment(view, start, end - start))
                view += end - start

        windows: list[tuple[int, int, list[Sequence[_Piece]]]] = []
        for run in runs:
            first = raw.rfind("\n", 0, run[0].start) + 1
            newline = raw.find("\n", run[-1].end)
            last = len(raw) if newline == -1 else newline + 1
            if windows and first < windows[-1][1]:
                windows[-1] = (windows[-1][0], max(last, windows[-1][1]), [*windows[-1][2], run])
            else:
                windows.append((first, last, [run]))
        for first, last, inside in windows:
            cursor = first
            for run in inside:
                copy(cursor, run[0].start)  # up to and including the opening quote
                region_start = view
                for piece in run:
                    copy(piece.start, piece.end)
                self.regions.append(_Region(region_start, view, run[0].start, run[-1].end))
                cursor = run[-1].end  # the closing quote is copied with what follows
            copy(cursor, last)
        self.text = "".join(parts)
        self._starts = [segment.view for segment in self.segments]

    def raw_start(self, index: int) -> int:
        segment = self.segments[max(bisect_right(self._starts, index) - 1, 0)]
        return segment.raw + index - segment.view

    def raw_end(self, index: int) -> int:
        segment = self.segments[max(bisect_right(self._starts, index - 1) - 1, 0)]
        return segment.raw + index - segment.view

    def to_raw(self, start: int, end: int) -> tuple[int, int] | None:
        """The raw range of a view span that touches a run, widened to each run it touches."""
        touched = [r for r in self.regions if start < r.view_end and r.view_start < end]
        if not touched:
            return None
        raw_start, raw_end = self.raw_start(start), self.raw_end(end)
        return (
            min(raw_start, *(r.raw_start for r in touched)),
            max(raw_end, *(r.raw_end for r in touched)),
        )

    def joined(self) -> list[tuple[int, int, str]]:
        """Each run as its raw range and its joined contents."""
        text = self.text
        return [(r.raw_start, r.raw_end, text[r.view_start : r.view_end]) for r in self.regions]


def _char_index(encoded: bytes, byte: int) -> int:
    return len(encoded[:byte].decode("utf-8", errors="surrogatepass"))


def _decoded(value: str) -> str | None:
    """The printable text that ``value`` encodes in strict base64 or hex, or ``None``."""
    if len(value) >= _MIN_HEX and _HEX.fullmatch(value):
        data = bytes.fromhex(value)
    elif len(value) >= _MIN_BASE64 and _BASE64.fullmatch(value):
        padded = value + "=" * (-len(value) % 4)
        altchars = b"-_" if ("-" in value or "_" in value) else None
        try:
            data = base64.b64decode(padded.encode("ascii"), altchars=altchars, validate=True)
        except (binascii.Error, ValueError):
            return None
    else:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    printable = all(char.isprintable() or char in "\r\n\t" for char in text)
    return text if printable else None


def _strongest(spans: Sequence[TypedSpan]) -> TypedSpan:
    return max(spans, key=lambda span: (span.confidence.rank, span.length, span.subtype))


class ComposedSecretDetector:
    """The ``secret.composed`` detector (see the module docstring)."""

    id = DETECTOR_ID
    kinds = frozenset({PlaceholderKind.SECRET})

    def __init__(self) -> None:
        self._pattern = PatternDetector()
        self._assignment = AssignmentDetector()
        self._entropy = EntropyDetector()

    def detect(self, text: RawCode, *, path: RepoPath, language: Language) -> list[TypedSpan]:
        """Spans of secrets that only show once literals are joined or decoded."""
        raw = text.expose()
        pieces = _literals(raw)
        if not pieces:
            return []
        found: list[tuple[int, int, TypedSpan]] = []
        candidates = [(p.start, p.end, raw[p.start : p.end]) for p in pieces]
        runs = _runs(raw, pieces)
        if runs:
            view = _View(raw, runs)
            encoded = view.text.encode("utf-8", errors="surrogatepass")
            for detector in (self._pattern, self._assignment, self._entropy):
                for span in detector.detect(RawCode(view.text), path=path, language=language):
                    start = _char_index(encoded, span.start_byte)
                    mapped = view.to_raw(start, _char_index(encoded, span.end_byte))
                    if mapped is not None:
                        found.append((*mapped, span))
            candidates.extend(view.joined())
        decoded: dict[str, TypedSpan | None] = {}  # the same literal often stands many times
        for start, end, value in candidates:
            if value not in decoded:
                decoded[value] = self._encoded(value, path=path, language=language)
            hit = decoded[value]
            if hit is not None:
                found.append((start, end, hit))
        offsets = ByteOffsets(raw)
        return [
            TypedSpan(
                kind=PlaceholderKind.SECRET,
                subtype=span.subtype,
                start_byte=offsets.at(start),
                end_byte=offsets.at(end),
                confidence=span.confidence,
                detector=self.id,
                downgraded=span.downgraded,
            )
            for start, end, span in found
            if end > start
        ]

    def _encoded(self, value: str, *, path: RepoPath, language: Language) -> TypedSpan | None:
        """The strongest credential inside the decodings of ``value``, unless it is ``LOW``."""
        for _ in range(MAX_DECODE_DEPTH):
            decoded = _decoded(value) if len(value) <= _MAX_ENCODED else None
            if decoded is None:
                return None
            hit = self._credential(decoded, path=path, language=language)
            if hit is not None:
                return hit
            value = decoded.strip()
        return None

    def _credential(self, decoded: str, *, path: RepoPath, language: Language) -> TypedSpan | None:
        """The strongest credential in ``decoded``, unless it is ``LOW``."""
        hits = [
            span
            for detector in (self._pattern, self._assignment)
            for span in detector.detect(RawCode(decoded), path=path, language=language)
        ]
        if _JWT_SHAPE.fullmatch(decoded.strip()):
            hits.append(
                TypedSpan(
                    kind=PlaceholderKind.SECRET,
                    subtype="jwt",
                    start_byte=0,
                    end_byte=len(decoded.encode("utf-8")),
                    confidence=Confidence.MEDIUM,
                    detector=self.id,
                )
            )
        if not hits:
            return None
        strongest = _strongest(hits)
        return None if strongest.confidence is Confidence.LOW else strongest


__all__ = ["DETECTOR_ID", "ComposedSecretDetector"]
