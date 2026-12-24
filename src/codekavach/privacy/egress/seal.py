"""The sealed head of the egress ledger: how a cut or rebuilt chain is told from an intact one.

Owning epic: E12.

The hashes of the chain need no key, so whoever can write the ledger directory can cut entries off
its end or recompute every hash. ``ledger/head.json`` therefore records, after every append, how
far the chain goes and the hash of its last entry, under an HMAC-SHA256 whose key is derived from
the ledger's data key. The last hash covers every entry before it, so one authentic head vouches
for the whole chain, and nobody without the key can write a head that fits another chain.

``keyed_from`` is the first entry that was written under a seal. It is 1 for a ledger that was
created with one. A ledger from an earlier release gets its seal at the next append, and its older
entries keep the weaker guarantee they were written with: they were consistent on that day.

What it does not stop: somebody who puts back an older copy of the whole directory, head included,
or who holds the key. A head hash kept elsewhere finds the first (``--expect-head``).
"""

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any, Final, Literal

from codekavach.core.models.egress import GENESIS_PREV_HASH, HEX64_PATTERN

HEAD_FILE: Final = "head.json"
SEAL_KEY_LABEL: Final = b"ck-ledger-head-v1"
_FORMAT: Final = 1
_MAX_BYTES: Final = 4096
_HEX64: Final = re.compile(HEX64_PATTERN)

type SealState = Literal["keyed", "not_run", "none"]
"""``keyed``: the head was checked with the ledger's key. ``not_run``: there is a head and its key
is not available here, so it was compared without one. ``none``: the ledger has no head."""

SEAL_MISSING: Final = "seal_missing"
SEAL_INVALID: Final = "seal_invalid"
SEAL_REMOVED: Final = "seal_removed"
SEAL_MISMATCH: Final = "seal_mismatch"
ENTRIES_CUT: Final = "entries_cut"
UNSEALED_ENTRIES: Final = "unsealed_entries"
SEAL_REASONS: Final[dict[str, str]] = {
    SEAL_MISSING: "the record of where the chain ends is missing",
    SEAL_INVALID: "the record of where the chain ends was not written with this ledger's key",
    SEAL_REMOVED: "the ledger was marked as one without a keyed check, but its payloads show "
    "that it had one",
    SEAL_MISMATCH: "the chain was rewritten: an entry differs from the one that was sealed",
    ENTRIES_CUT: "entries were removed from the end of the chain",
    UNSEALED_ENTRIES: "entries were added without the ledger's key",
}


def guarantee(seal: SealState, keyed_from: int | None, unsealed: int = 0) -> str:
    """What a passed chain check is worth, in words."""
    if seal == "none":
        return (
            "no keyed check: this ledger is not encrypted or comes from an earlier release, so its "
            "entries were checked only against each other"
        )
    if seal == "not_run":
        return (
            "keyed check not run: the ledger's key is not available here, so its entries were "
            "checked only against each other"
        )
    text = "checked with the ledger's key"
    if keyed_from is not None and keyed_from > 1:
        text += (
            f" from entry {keyed_from} on; the entries before it come from an earlier release and "
            "were checked only against each other"
        )
    if unsealed:
        text += "; the last entry was written by an interrupted append and is not sealed yet"
    return text


@dataclass(frozen=True, slots=True)
class SealedHead:
    """How far the chain goes, authenticated with the ledger's key."""

    ledger_id: str
    seq: int
    entry_hash: str
    keyed_from: int
    mac: str = ""

    def _message(self) -> bytes:
        parts = (self.ledger_id, str(self.seq), self.entry_hash, str(self.keyed_from))
        return "\x00".join(parts).encode("ascii", "replace")

    def _code(self, key: bytes) -> str:
        return hmac.new(key, self._message(), hashlib.sha256).hexdigest()

    @classmethod
    def seal(
        cls, key: bytes, ledger_id: str, *, seq: int, entry_hash: str, keyed_from: int
    ) -> "SealedHead":
        """The head of a chain whose last entry is ``seq``; 0 is a chain without entries."""
        bare = cls(ledger_id, seq, entry_hash if seq else GENESIS_PREV_HASH, keyed_from)
        return cls(bare.ledger_id, bare.seq, bare.entry_hash, bare.keyed_from, bare._code(key))

    def authentic(self, key: bytes, ledger_id: str) -> bool:
        """True when this head was written for ``ledger_id`` by a holder of ``key``."""
        return self.ledger_id == ledger_id and hmac.compare_digest(self._code(key), self.mac)

    def to_json(self) -> bytes:
        """The content of ``head.json``."""
        document = {
            "format_version": _FORMAT,
            "ledger_id": self.ledger_id,
            "seq": self.seq,
            "entry_hash": self.entry_hash,
            "keyed_from": self.keyed_from,
            "mac": self.mac,
        }
        return json.dumps(document, sort_keys=True).encode("utf-8")

    @classmethod
    def from_json(cls, raw: bytes) -> "SealedHead":
        """Read ``head.json``.

        Raises:
            ValueError: the content is not a head.
        """
        data: Any = json.loads(raw) if len(raw) <= _MAX_BYTES else None
        if not isinstance(data, dict) or data.get("format_version") != _FORMAT:
            raise ValueError("not a ledger head")
        head = cls(
            str(data.get("ledger_id")),
            data.get("seq", -1),
            str(data.get("entry_hash")),
            data.get("keyed_from", -1),
            str(data.get("mac")),
        )
        if (
            type(head.seq) is not int
            or type(head.keyed_from) is not int
            or head.seq < 0
            or head.keyed_from < 1
            or not _HEX64.fullmatch(head.entry_hash)
            or not _HEX64.fullmatch(head.mac)
        ):
            raise ValueError("not a ledger head")
        return head
