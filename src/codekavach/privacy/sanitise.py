"""One slice through the privacy pipeline: detect, redact, pseudonymise, validate (E13-02, E23-03).

Owning epic: E13.

``Sanitiser`` is the only way a slice becomes a payload that holds code. The prepare stage uses it
for the first slice of every candidate and the context service for every slice a context round
widens, with the same detectors, the same placeholder numbering and the same pseudonym generator,
so that there is no second, weaker path to the provider.

**Fail closed (invariant I4).** Every failure is a ``SanitiseError`` whose only content is an item
error code: exception text is dropped, because it may quote the code that is being protected. The
mapping batch is returned rather than stored, so that this module never touches the vault; the
caller stores it before the payload may be sent.

**A listed term inside a name.** ``harvest_quota`` with ``quota`` listed cannot become
``harvest_<TERM:domain:1>``: that is no longer code, so the slice could not be renamed and the
candidate was never reviewed. The same holds where a word is syntax and no name: a loop label, the
tag of a heredoc, the path of an ``#include <...>``. Where the pseudonymiser replaces the whole
word, the term is left to it, and a public name that holds a term is renamed like a name of the
client. A keyword that only contains a term (``port`` in ``import``) stays. Anywhere else (a string,
a comment, a slice that does not parse) the placeholder is written as before. The egress guard
searches the finished payload for every term, so a name that was not replaced after all blocks the
request.

**Suppression markers.** The level L1 keeps comments, and a ``codekavach:ignore`` comment holds the
client's reason for accepting a finding. That is no part of the code and could steer the review, so
the marker and its text are cut from the slice at every level.
"""

import re
from bisect import bisect_right
from collections.abc import Sequence
from dataclasses import dataclass, replace
from typing import Final

from codekavach.config import Settings
from codekavach.core.models import Candidate, CodeSlice, RawCode
from codekavach.core.models.enums import PlaceholderKind, PrivacyLevel
from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.pipeline.items import (
    PRIVACY_PSEUDONYMISE_FAILED,
    PRIVACY_REDACTION_FAILED,
    PRIVACY_VALIDATION_FAILED,
)
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.privacy.detect.base import TypedSpan
from codekavach.privacy.detect.registry import DetectorRegistry
from codekavach.privacy.detect.runner import detect_all
from codekavach.privacy.detect.terms import TERM_WORD
from codekavach.privacy.errors import PseudonymError, RedactionError
from codekavach.privacy.payload_facts import facts_of
from codekavach.privacy.pseudonymise.engine import NameFacts, Pseudonymiser
from codekavach.privacy.pseudonymise.generator import PseudonymGenerator
from codekavach.privacy.pseudonymise.linemap import LineKind, PayloadLayout
from codekavach.privacy.pseudonymise.mapping import MappingBatch, MappingEntry
from codekavach.privacy.pseudonymise.roles import RoleSource
from codekavach.privacy.redact.numbering import PlaceholderNumbering
from codekavach.privacy.redact.redactor import RedactionResult, Redactor
from codekavach.privacy.slicing.elide import comment_prefix
from codekavach.privacy.slicing.index import ParseIndex
from codekavach.privacy.slicing.public_imports import with_public_imports
from codekavach.privacy.slicing.stubs import PAYLOAD_VOCABULARY

_RENAMED: Final = frozenset({PrivacyLevel.L2, PrivacyLevel.L3})
_WORD: Final = re.compile(TERM_WORD.encode("ascii"))
_RUN: Final = re.compile(rb"[\w$]+")


_MARKER: Final = re.compile(r"codekavach:ignore(?P<rest>.*)", re.IGNORECASE)
_BLANKS: Final = " \t"


def _comment_end(marker: "re.Match[str]") -> str:
    """What stays of the line: the end of the comment, with the blanks around it."""
    rest = marker["rest"]
    text = rest.rstrip(_BLANKS)
    for closing in ("*/", "-->"):
        if text.endswith(closing):
            text = text.removesuffix(closing).rstrip(_BLANKS)
            break
    return rest[len(text) :]


def without_markers(slice_: CodeSlice) -> CodeSlice:
    """``slice_`` without the text of its suppression markers; every line stays where it is."""
    segments = tuple(
        segment.model_copy(
            update={"text": RawCode(_MARKER.sub(_comment_end, segment.text.expose()))}
        )
        for segment in slice_.segments
    )
    return slice_.model_copy(update={"segments": segments})


def _in_names(data: bytes, span: TypedSpan, names: Sequence[tuple[int, int]]) -> bool:
    """Whether every word of ``span`` lies in one of ``names`` (ascending, not overlapping)."""
    for word in _WORD.finditer(data, span.start_byte, span.end_byte):
        at = bisect_right(names, (word.start(), len(data))) - 1
        if at < 0 or names[at][1] < word.end():
            return False
    return True


def _in_client_text(layout: PayloadLayout, spans: Sequence[TypedSpan]) -> tuple[TypedSpan, ...]:
    """``spans`` without those that lie in what CodeKavach itself wrote around the code.

    The header, a file label and the marker of left-out lines hold no client text, and the comments
    of a stub are fixed words. A business word that one of them contains (``payload``, ``budget``)
    is not the client's there, and replacing it would break the layout: every slice of a project
    with that word failed.
    """
    if not spans:
        return ()
    starts: list[int] = []
    lines: list[tuple[LineKind, bytes]] = []
    total = 0
    for line in layout.lines:
        data = line.text.encode("utf-8")
        starts.append(total)
        lines.append((line.kind, data))
        total += len(data) + 1
    comment = comment_prefix(layout.language).encode()

    def ours(span: TypedSpan) -> bool:
        at = bisect_right(starts, span.start_byte) - 1
        kind, data = lines[at]
        first, last = span.start_byte - starts[at], span.end_byte - starts[at]
        if last > len(data) or kind is LineKind.SEGMENT:
            return False
        if kind is not LineKind.STUB:
            return True
        return data.startswith(comment) and any(
            word.start() <= first
            and last <= word.end()
            and word.group().decode() in PAYLOAD_VOCABULARY
            for word in _RUN.finditer(data)
        )

    return tuple(span for span in spans if not ours(span))


class SanitiseError(Exception):
    """One slice failed at a step; ``code`` is the item error code and the only message."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True, repr=False)
class Sanitiser:
    """The detectors, the numbering and the pseudonymiser of one scan."""

    settings: Settings
    registry: DetectorRegistry
    numbering: PlaceholderNumbering
    engine: Pseudonymiser
    salt: ScanSalt
    scan_id: str
    coarse: bool = False
    """Placeholders name the class of a value only (``privacy.redact.label_detail``)."""
    index: ParseIndex | None = None
    """The parsed files, for the public imports a slice had no room for."""
    roles: RoleSource | None = None
    """Where the role hints come from; ``None`` when ``privacy.pseudonym.role_hints`` is off."""

    def __repr__(self) -> str:
        return "Sanitiser(<scan>)"

    def _without_renamed_terms(
        self,
        slice_: CodeSlice,
        level: PrivacyLevel,
        text: str,
        spans: tuple[TypedSpan, ...],
    ) -> tuple[tuple[TypedSpan, ...], NameFacts | None]:
        """``spans`` without the terms in names and tags the pseudonymiser replaces.

        The second value is what it must be given for that.
        """
        terms = [span for span in spans if span.kind is PlaceholderKind.TERM]
        if not terms or level not in _RENAMED:
            return spans, None
        names, facts = self.engine.renamed_names(
            slice_, text, [(span.start_byte, span.end_byte) for span in terms]
        )
        data = text.encode("utf-8")
        replaced = {span for span in terms if _in_names(data, span, names)}
        return tuple(span for span in spans if span not in replaced), facts

    def run(
        self,
        candidate: Candidate,
        slice_: CodeSlice,
        level: PrivacyLevel,
        *,
        generator: PseudonymGenerator,
    ) -> tuple[SanitisedPayload, MappingBatch]:
        """The payload of ``slice_`` with its prompt facts, and the mappings it needs restored.

        Raises:
            SanitiseError: a step failed; nothing of the slice may be sent.
        """
        slice_ = without_markers(slice_)
        # At L1 every name stays as it is, so none needs an import to be read as public.
        if self.index is not None and level is not PrivacyLevel.L1:
            slice_ = with_public_imports(slice_, self.index)
        try:
            layout = self.engine.layout(slice_, level)
            spans = detect_all(
                RawCode(layout.text),
                path=candidate.locations[0].path,
                language=slice_.language,
                settings=self.settings,
                registry=self.registry,
            )
            spans = _in_client_text(layout, spans)
            spans, facts = self._without_renamed_terms(slice_, level, layout.text, spans)
            redaction = Redactor().redact(
                layout.text, spans, numbering=self.numbering, coarse=self.coarse
            )
        except RedactionError:
            raise SanitiseError(PRIVACY_REDACTION_FAILED) from None
        except PseudonymError:
            raise SanitiseError(PRIVACY_PSEUDONYMISE_FAILED) from None
        try:
            result = self.engine.process(
                slice_,
                redaction,
                salt=self.salt,
                level=level,
                scan_id=self.scan_id,
                generator=generator,
                facts=facts,
                roles=None if self.roles is None else self.roles(candidate),
            )
        except PseudonymError:
            raise SanitiseError(PRIVACY_PSEUDONYMISE_FAILED) from None
        try:
            payload = result.payload.model_copy(update={"facts": facts_of(candidate, slice_)})
            payload = payload.with_detected(
                {ref.token: ref.detected for ref in redaction.placeholders if ref.detected}
            )
        except ValueError:
            raise SanitiseError(PRIVACY_VALIDATION_FAILED) from None
        return payload, self._with_terms(result.batch, redaction)

    @staticmethod
    def _with_terms(batch: MappingBatch, redaction: RedactionResult) -> MappingBatch:
        """``batch`` with the words behind each domain-term token, so an answer can be restored."""
        terms = tuple(
            MappingEntry(token, original, PlaceholderKind.TERM, scope="")
            for token, original in redaction.terms
        )
        return replace(batch, entries=(*batch.entries, *terms))
