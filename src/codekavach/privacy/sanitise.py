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
"""

from dataclasses import dataclass

from codekavach.config import Settings
from codekavach.core.models import Candidate, CodeSlice, RawCode
from codekavach.core.models.enums import PrivacyLevel
from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.pipeline.items import (
    PRIVACY_PSEUDONYMISE_FAILED,
    PRIVACY_REDACTION_FAILED,
    PRIVACY_VALIDATION_FAILED,
)
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.privacy.detect.registry import DetectorRegistry
from codekavach.privacy.detect.runner import detect_all
from codekavach.privacy.errors import PseudonymError, RedactionError
from codekavach.privacy.payload_facts import facts_of
from codekavach.privacy.pseudonymise.engine import Pseudonymiser
from codekavach.privacy.pseudonymise.generator import PseudonymGenerator
from codekavach.privacy.pseudonymise.mapping import MappingBatch
from codekavach.privacy.redact.numbering import PlaceholderNumbering
from codekavach.privacy.redact.redactor import Redactor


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

    def __repr__(self) -> str:
        return "Sanitiser(<scan>)"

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
        try:
            layout = self.engine.layout(slice_, level)
            spans = detect_all(
                RawCode(layout.text),
                path=candidate.locations[0].path,
                language=slice_.language,
                settings=self.settings,
                registry=self.registry,
            )
            redaction = Redactor().redact(layout.text, spans, numbering=self.numbering)
        except RedactionError:
            raise SanitiseError(PRIVACY_REDACTION_FAILED) from None
        try:
            result = self.engine.process(
                slice_,
                redaction,
                salt=self.salt,
                level=level,
                scan_id=self.scan_id,
                generator=generator,
            )
        except (PseudonymError, NotImplementedError):
            raise SanitiseError(PRIVACY_PSEUDONYMISE_FAILED) from None
        try:
            payload = result.payload.model_copy(update={"facts": facts_of(candidate, slice_)})
        except ValueError:
            raise SanitiseError(PRIVACY_VALIDATION_FAILED) from None
        return payload, result.batch
