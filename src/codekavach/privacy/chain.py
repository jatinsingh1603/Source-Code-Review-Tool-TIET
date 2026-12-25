"""Whether a scan's egress ledger verifies, is broken, or could not be checked at all.

An empty hash chain has no broken link, so "every entry verifies" is true of a ledger that was
deleted. This module keeps the three cases apart (``ChainCheck.status``):

- ``verified``: the ledger has entries, each links to the one before it, and the ledger holds at
  least the requests, the response tokens and the last entry that the scan's own records name.
  ``ChainCheck.guarantee`` says whether the end of the chain was checked with the ledger's key;
- ``broken``: an entry does not verify, the scan's records name requests or stored payloads that no
  entry accounts for (entries, or the whole chain file, were removed), or a stored payload of the
  scan is not the one its entry recorded;
- ``not_checked``: there is no ledger entry, and nothing in the scan's records says there should
  be one. That is not evidence of anything, so nothing may present it as a pass.

The scan's records are the ``Scan`` summary, whose egress totals were counted from the ledger when
the scan was rated, and the payload stubs. They live in the same state directory as the ledger, so
they find a ledger that was cut or deleted alone. Someone who rewrites both is found by the sealed
head (``privacy.egress.seal``), unless the ledger has none or its key was used.
A payload is read only to hash it, and none of its text is kept (I3: no vault access).
"""

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Final, Literal

from codekavach.config import Settings
from codekavach.core.log import get_logger
from codekavach.core.models.disclosure import PayloadStub
from codekavach.core.models.egress import EgressRecord
from codekavach.core.models.enums import EgressOutcome
from codekavach.core.models.scan import Scan
from codekavach.core.models.summary import ScanSummary
from codekavach.core.pipeline import keys
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.privacy.egress.ledger import LedgerReader, open_reader
from codekavach.privacy.egress.seal import SEAL_REASONS, SealState, guarantee

_log = get_logger(__name__)

type ChainStatus = Literal["verified", "broken", "not_checked"]

ENTRIES_MISSING: Final = "entries_missing"
RESPONSES_MISSING: Final = "responses_missing"
PAYLOAD_UNRECORDED: Final = "payload_unrecorded"
PAYLOAD_CHANGED: Final = "payload_changed"
UNREADABLE: Final = "unreadable"
RECORDED_ENTRY_MISSING: Final = "recorded_entry_missing"
EXPECTED_ENTRY_MISSING: Final = "expected_entry_missing"
REASON_TEXT: Final[dict[str, str]] = {
    **SEAL_REASONS,
    "header_invalid": "the ledger header is invalid",
    EXPECTED_ENTRY_MISSING: "no entry has the expected hash",
    RECORDED_ENTRY_MISSING: "the last entry that a finished scan recorded is gone or was changed",
    ENTRIES_MISSING: "the scan's own record counts more requests than the ledger holds",
    RESPONSES_MISSING: "the scan's own record counts more response tokens than the ledger holds",
    PAYLOAD_UNRECORDED: "a stored payload is named by no ledger entry",
    PAYLOAD_CHANGED: "a stored payload was changed after it was recorded",
    UNREADABLE: "the chain could not be read",
}
NOT_CHECKED_TEXT: Final = "not checked: there is no ledger entry to verify"


@dataclass(frozen=True, slots=True)
class ChainCheck:
    """The verdict on the ledger behind one scan."""

    ok: bool | None  # None: there was nothing to check
    entries: int = 0  # entries of the whole chain, which every scan of a state directory shares
    reason: str | None = None
    first_bad_seq: int | None = None
    seal: SealState = "none"  # whether the end of the chain was checked with the ledger's key
    keyed_from: int | None = None
    unsealed: int = 0

    @property
    def guarantee(self) -> str | None:
        """What a verified chain is worth, in words; ``None`` when it is not verified."""
        return guarantee(self.seal, self.keyed_from, self.unsealed) if self.ok else None

    @property
    def status(self) -> ChainStatus:
        """``verified``, ``broken`` or ``not_checked``."""
        return status_of(self.ok)

    @property
    def detail(self) -> str | None:
        """Why the chain is broken, in words; ``None`` otherwise."""
        if self.ok is not False:
            return None
        if self.first_bad_seq is not None:
            words = REASON_TEXT.get(self.reason or "", self.reason)
            return f"{words} at entry {self.first_bad_seq}"
        return REASON_TEXT.get(self.reason or "", "the chain does not verify")


def status_of(ok: bool | None) -> ChainStatus:
    """The name of a three-valued chain result."""
    if ok is None:
        return "not_checked"
    return "verified" if ok else "broken"


def _summary_of(store: OnDiskArtefactStore) -> ScanSummary | None:
    """The scan's stored summary; ``None`` when it did not finish or left no readable record."""
    if not store.has(keys.SCAN_RECORD):
        return None
    try:
        return store.get(keys.SCAN_RECORD, Scan).summary
    except Exception:  # noqa: BLE001 - an unreadable record says nothing about the ledger
        _log.warning("chain_scan_record_unreadable")
        return None


def _stub_hashes(store: OnDiskArtefactStore) -> set[str]:
    hashes: set[str] = set()
    for key in (keys.PAYLOAD_INDEX, keys.EXPANDED_INDEX):
        if store.has(key):
            hashes.update(stub.payload_hash for stub in store.get_list(key, PayloadStub))
    return hashes


def missing_evidence(
    layout: StateLayout,
    records: Iterable[EgressRecord],
    orphans: Iterable[str],
    scan_ids: Iterable[str],
) -> str | None:
    """Why the ledger holds less than ``scan_ids`` say they sent, or ``None``.

    ``orphans`` are the hashes of stored payload bodies that no entry names. A payload that was
    prepared and never sent has no stored body, so a review that was switched off, stopped at its
    limit or answered from the cache is not mistaken for a removed entry. A scan that was killed
    between storing a body and writing its entry leaves exactly one, so one is tolerated when the
    scan did not finish; ``privacy ledger verify`` still warns of it.
    """
    held: dict[str, Counter[EgressOutcome]] = {}
    answered: Counter[str] = Counter()  # completion tokens, as EgressTotals counts them
    hashes: set[str] = set()
    for record in records:
        hashes.add(record.entry_hash)
        held.setdefault(str(record.scan_id), Counter())[record.outcome] += 1
        if record.outcome is EgressOutcome.COMPLETED:
            answered[str(record.scan_id)] += record.token_counts.completion or 0
    unnamed = set(orphans)
    for scan_id in scan_ids:
        if not layout.scan_dir(scan_id).is_dir():
            continue
        store = OnDiskArtefactStore.open_existing(layout, scan_id)
        summary = _summary_of(store)
        if summary is not None:
            found = held.get(scan_id, Counter())
            said = (
                (EgressOutcome.SENT, summary.egress.requests_sent),
                (EgressOutcome.BLOCKED, summary.egress.requests_blocked),
                (EgressOutcome.FAILED, summary.egress.requests_failed),
            )
            if any(found[outcome] < count for outcome, count in said):
                return ENTRIES_MISSING
            if answered[scan_id] < summary.egress.completion_tokens:
                return RESPONSES_MISSING
        if unnamed and len(unnamed & _stub_hashes(store)) > (1 if summary is None else 0):
            return PAYLOAD_UNRECORDED
        last = None if summary is None else summary.egress.last_entry_hash
        if last is not None and last not in hashes:
            return RECORDED_ENTRY_MISSING
    return PAYLOAD_UNRECORDED if not held and len(unnamed) > 1 else None


def check_chain(
    layout: StateLayout,
    scan_ids: Iterable[str],
    settings: Settings | None = None,
    *,
    reader: LedgerReader | None = None,
    recorded_head: str | None = None,
) -> ChainCheck:
    """Walk the chain, then compare it with the payloads and with what the scans say was sent.

    ``recorded_head`` is an entry hash kept outside the state directory (the server's database).
    """
    scan_ids = tuple(scan_ids)
    try:
        reader = reader or open_reader(layout, settings=settings)
        report = reader.verify_chain()
        if not report.ok:
            return ChainCheck(False, report.entries, report.reason, report.first_bad_seq)
        orphans = reader.orphaned_payloads()
        reason = missing_evidence(layout, reader.records(), orphans, scan_ids)
        if reason is None and recorded_head is not None:
            held = any(record.entry_hash == recorded_head for record in reader.records())
            reason = None if held else RECORDED_ENTRY_MISSING
        if reason is None and reader.changed_payload(scan_ids) is not None:
            reason = PAYLOAD_CHANGED
    except Exception as error:  # noqa: BLE001 - a ledger that cannot be read is not intact
        _log.warning("chain_unreadable", error_type=type(error).__name__)
        return ChainCheck(False, 0, UNREADABLE)
    if reason is not None:
        return ChainCheck(False, report.entries, reason)
    return ChainCheck(
        True if report.entries else None,
        report.entries,
        seal=report.seal,
        keyed_from=report.keyed_from,
        unsealed=report.unsealed,
    )
