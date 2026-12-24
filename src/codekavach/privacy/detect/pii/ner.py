"""``NerDetector``: person, organisation and location names from an offline language model.

Owning epic: E08.

An optional layer on top of the native format detectors (E08-03), which find values that have a
shape (a card number, an Aadhaar number). A name has no shape, so this detector asks a
named-entity recogniser. ``privacy.detect.ner`` turns it on: ``on`` uses it when it is installed,
``required`` sends nothing without it (``privacy.detect.build``).

The recogniser is spaCy with a model package such as ``en_core_web_sm``, both installed by the
client into the same environment. The model must already be on disk: nothing is downloaded at run
time, so an air-gapped host cannot fail silently. When the library or the model is missing,
:meth:`NerDetector.load` says so and the process logs a single warning that names the extra;
``codekavach doctor`` reports the same condition at setup (check ``privacy:ner-model``).

**Prose only.** A statistical model of English calls ``Invoice`` a person and ``requests`` an
organisation, and a placeholder in the middle of a name is no longer code. In source code the
model therefore reads what is prose, string literals and comments, and an entity counts only
inside one of them. A text in no known language is read whole.

It emits ``MEDIUM`` confidence: a model is evidence, not a format. ``slice_only`` keeps it out of
the egress guard, which reads the instruction text around the code as well. The
``nric_or_national_id`` subtype is part of the vocabulary for models that recognise it; the
default English pipeline does not, so it is not produced by it.
"""

import importlib
import re
from bisect import bisect_right
from collections.abc import Callable, Iterator, Sequence
from typing import Any, Final, Protocol

from codekavach.core.models import Confidence, Language, PlaceholderKind, RawCode, RepoPath
from codekavach.privacy.detect.base import TypedSpan
from codekavach.privacy.detect.offsets import ByteOffsets
from codekavach.privacy.detect.optional import NER_EXTRA, module_present, warn_unavailable
from codekavach.privacy.detect.safe_regex import safe_compile

READY: Final = "ready"
DEFAULT_MODEL: Final = "en_core_web_sm"
MIN_ENTITY_CHARS: Final = 3
CHUNK_CHARS: Final = 50_000
LABELS: Final = {
    "PERSON": "person_name",
    "ORG": "organisation",
    "GPE": "location",
    "LOC": "location",
    "FAC": "location",
    "NRIC": "nric_or_national_id",
    "NATIONAL_ID": "nric_or_national_id",
}


# String literals and comments, whatever the language: long strings first, then one-line ones, then
# block and line comments. A mis-paired quote can only make a piece too long or too short; the
# finished payload is still parsed, so a placeholder that broke the code is never sent.
_PROSE: Final = safe_compile(
    r"\"{3}(?P<a>(?:[^\"\\]|\\.|\"(?!\"\"))*+)\"{3}"
    r"|'{3}(?P<b>(?:[^'\\]|\\.|'(?!''))*+)'{3}"
    r"|\"(?P<c>(?:[^\"\\\n]|\\.)*+)\""
    r"|'(?P<d>(?:[^'\\\n]|\\.)*+)'"
    r"|`(?P<e>(?:[^`\\]|\\.)*+)`"
    r"|/\*(?P<f>(?:[^*]|\*(?!/))*+)\*/"
    r"|(?:\#|//)(?P<g>[^\n]*+)",
    re.DOTALL,
)


def prose_ranges(text: str) -> tuple[tuple[int, int], ...]:
    """The character ranges of the string literals and comments of ``text``, ascending."""
    return tuple(match.span(match.lastgroup or 0) for match in _PROSE.finditer(text))


def _blank_code(text: str, ranges: Sequence[tuple[int, int]]) -> str:
    """``text`` with everything outside ``ranges`` replaced by spaces; line breaks stay."""
    parts: list[str] = []
    at = 0
    for start, end in ranges:
        parts.append(_NOT_BREAK.sub(" ", text[at:start]))
        parts.append(text[start:end])
        at = end
    parts.append(_NOT_BREAK.sub(" ", text[at:]))
    return "".join(parts)


_NOT_BREAK: Final = safe_compile(r"[^\n]")


class Pipeline(Protocol):
    """The part of a spaCy ``Language`` the detector calls."""

    def __call__(self, text: str) -> Any:
        """Process ``text``; the result has an ``ents`` sequence of entity spans."""
        ...


def ner_status(model: str = DEFAULT_MODEL) -> str:
    """``"ready"``, ``"library missing"`` or ``"model missing"``, without loading anything."""
    if not module_present("spacy"):
        return "library missing"
    if not module_present(model):
        return "model missing"
    return READY


def _load(model: str) -> Pipeline:
    spacy = importlib.import_module("spacy")
    loaded: Pipeline = spacy.load(model)
    return loaded


def _chunks(text: str) -> Iterator[tuple[int, str]]:
    """``(character offset, piece)`` of ``text``, cut at line ends so no name is split."""
    start = 0
    while start < len(text):
        end = min(len(text), start + CHUNK_CHARS)
        if end < len(text):
            cut = text.rfind("\n", start, end)
            end = cut + 1 if cut > start else end
        yield start, text[start:end]
        start = end


class NerDetector:
    """Names of people, organisations and places, found by a locally installed model."""

    id = "pii.ner"
    kinds = frozenset({PlaceholderKind.PII})
    slice_only = True

    def __init__(
        self, model: str = DEFAULT_MODEL, *, loader: Callable[[str], Pipeline] = _load
    ) -> None:
        self._model = model
        self._loader = loader
        self._pipeline: Pipeline | None = None
        self._failure: str | None = None

    def load(self) -> str:
        """Load the model once; ``ready``, or why it cannot be used."""
        if self._pipeline is not None:
            return READY
        if self._failure is None:
            self._failure = ner_status(self._model)
            if self._failure == READY:
                try:
                    self._pipeline = self._loader(self._model)
                except Exception:  # noqa: BLE001 - the library may raise anything, and the message may name paths
                    self._failure = "model could not be loaded"
                else:
                    self._failure = None
                    return READY
            warn_unavailable("pii.ner", NER_EXTRA, reason=self._failure)
        return self._failure

    def detect(self, text: RawCode, *, path: RepoPath, language: Language) -> Sequence[TypedSpan]:
        """Entity spans of ``text``; none, with one warning, when the model is not installed."""
        del path
        self.load()
        pipeline = self._pipeline
        if pipeline is None:
            return ()
        raw = text.expose()
        ranges = prose_ranges(raw) if language is not Language.UNKNOWN else ((0, len(raw)),)
        read = _blank_code(raw, ranges)
        starts = [start for start, _ in ranges]
        offsets = ByteOffsets(raw)
        spans: list[TypedSpan] = []
        for base, piece in _chunks(read):
            for entity in pipeline(piece).ents:
                subtype = LABELS.get(entity.label_)
                if subtype is None or entity.end_char - entity.start_char < MIN_ENTITY_CHARS:
                    continue
                first, last = base + entity.start_char, base + entity.end_char
                at = bisect_right(starts, first) - 1
                if at < 0 or ranges[at][1] < last:
                    continue  # it reaches out of the prose it starts in
                spans.append(
                    TypedSpan(
                        kind=PlaceholderKind.PII,
                        subtype=subtype,
                        start_byte=offsets.at(first),
                        end_byte=offsets.at(last),
                        confidence=Confidence.MEDIUM,
                        detector=self.id,
                    )
                )
        return spans
