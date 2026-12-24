"""A payload made of texts the ledger already holds, for the leakage evaluation (#282).

Owning epic: E12.

A model attacker reads several payloads of one scan together, as a provider that kept them could.
Only the privacy package may wrap a text as ``SanitisedText`` (invariant I2, rule R2 of the static
guard), so it builds that request here. Its caller names payloads by their hash and never hands over
a text: what is joined is read from the ledger, and each piece must still match its hash. Nothing
that an earlier scan did not record can get in, and the request goes through the guard, the ledger
and the transport like any other.
"""

from collections.abc import Sequence
from typing import Final

from codekavach.core.models.canonical import sha256_hex
from codekavach.core.models.enums import PrivacyLevel
from codekavach.core.models.ids import new_candidate_id, new_slice_id
from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.models.text import SanitisedText
from codekavach.privacy.egress.ledger import LedgerReader

SEPARATOR: Final = "\n----- next piece -----\n"


class RecordedPayloadError(ValueError):
    """A payload is not in the ledger, or its text is not the one its hash names."""


def recorded_payload(
    reader: LedgerReader, hashes: Sequence[str], level: PrivacyLevel
) -> SanitisedPayload:
    """One payload of the recorded texts ``hashes`` name, in that order.

    Raises:
        RecordedPayloadError: no hash was given, or a text is missing or was changed.
    """
    if not hashes:
        raise RecordedPayloadError("no recorded payload was named")
    pieces: list[str] = []
    for payload_hash in hashes:
        text = reader.payload_text(payload_hash)
        if text is None or sha256_hex(text.expose()) != payload_hash:
            raise RecordedPayloadError("a recorded payload is missing or was changed")
        pieces.append(text.expose())
    return SanitisedPayload.build(
        candidate_id=new_candidate_id(),
        slice_id=None if level is PrivacyLevel.L4 else new_slice_id(),
        text=SanitisedText(SEPARATOR.join(pieces)),
        level=level,
    )
