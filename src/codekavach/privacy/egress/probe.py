"""The constant payload of a provider probe (``codekavach providers test``, E22).

Owning epic: E12 (used by the provider probe of E22).

A probe must exercise the same path as a scan (guard, ledger, transport) without sending anything
of the client's. Its payload is therefore a fixed, synthetic snippet written here, at level L4 and
with no slice, built in the privacy package because only the privacy layer may wrap text as
``SanitisedText`` (invariant I2, rule R2 of the static guard).
"""

from typing import Final

from codekavach.core.models.canonical import sha256_hex
from codekavach.core.models.enums import PrivacyLevel
from codekavach.core.models.ids import new_candidate_id, new_payload_id, new_scan_id
from codekavach.core.models.payload import PayloadFacts, SanitisedPayload
from codekavach.core.models.text import SanitisedText

PROBE_SNIPPET: Final = (
    "def handler(request):\n"
    "    value = request.args.get('q')\n"
    "    return 'Hello, ' + escape(value)\n"
)
# The same shape in the stand-in names a scan sends, for the round-trip check of a conformance run:
# an answer may name only what is in here.
STAND_IN_SNIPPET: Final = (
    "def fn_1(param_1):\n"
    "    var_1 = param_1.args.get('q')\n"
    "    var_2 = fn_2(var_1)\n"
    "    return cls_1.execute('SELECT 1 WHERE q = ' + var_2)\n"
)
PROBE_RULE: Final = "CK-PROBE-001"


def probe_scan_id() -> str:
    """A fresh scan id for the ledger entries of one probe."""
    return new_scan_id()


def _payload(snippet: str, cwe: int, sink_family: str) -> SanitisedPayload:
    return SanitisedPayload(
        id=new_payload_id(),
        candidate_id=new_candidate_id(),
        slice_id=None,
        text=SanitisedText(snippet),
        level=PrivacyLevel.L4,
        payload_hash=sha256_hex(snippet),
        facts=PayloadFacts(rule=PROBE_RULE, cwe=(cwe,), sink_family=sink_family, strategy="probe"),
    )


def probe_payload() -> SanitisedPayload:
    """A fresh payload around ``PROBE_SNIPPET``; its hash is constant, its ids are new."""
    return _payload(PROBE_SNIPPET, 79, "xss")


def stand_in_payload() -> SanitisedPayload:
    """A fresh payload around ``STAND_IN_SNIPPET``, whose names are pseudonyms already."""
    return _payload(STAND_IN_SNIPPET, 89, "sql")
