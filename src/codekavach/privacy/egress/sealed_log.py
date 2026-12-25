"""A log beside the ledger: numbered entries, each hash covering the one before, sealed at the end.

Owning epic: E12. The egress ledger records payloads sent to a provider. What leaves the machine in
another way is written down in a log of its own, so that neither is counted as the other. Each log
is one file of lines, a head that says how far they go under a key derived from the ledger's, and a
lock that serialises appends across threads and processes::

    ledger/<name>.ndjson       one entry per line
    ledger/<name>-head.json    how far the entries go
    ledger/.<name>.lock        serialises appends

The guarantee is that of the ledger (``privacy.egress.seal``): a cut, a changed or an added entry is
found with the ledger's key, and without a key (``privacy.egress.encrypt_at_rest = false``) the
entries are checked only against each other. One entry behind the sealed end is accepted, because an
interrupted append leaves one; ``LogReport.unsealed`` counts it, and whoever shows the result says
so. Removing both files leaves nothing to check, which reads as an empty log.
"""

import contextlib
import json
import os
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, ClassVar, Final, Literal

from pydantic import Field, ValidationError

from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.canonical import canonical_json, sha256_hex
from codekavach.core.models.egress import GENESIS_PREV_HASH, HEX64_PATTERN
from codekavach.core.store.layout import FILE_MODE, StateLayout, atomic_write_bytes
from codekavach.privacy.egress.ledger import (
    LEDGER_DIR,
    SEAL_ATTEMPTS,
    FileLock,
    LedgerError,
    LedgerIntegrityError,
    LedgerKeyError,
    LedgerReader,
)
from codekavach.privacy.egress.seal import (
    ENTRIES_CUT,
    SEAL_INVALID,
    SEAL_MISMATCH,
    SEAL_MISSING,
    SEAL_REASONS,
    UNSEALED_ENTRIES,
    SealedHead,
    SealState,
)

_HASH: Final = "SHA-256 over every other field."


class LogEntry(KavachModel):
    """The fields every entry has; a subclass adds what happened, and no text of it."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    format_version: Literal[1] = 1
    seq: int = Field(ge=1)
    timestamp: datetime
    prev_hash: str = Field(pattern=HEX64_PATTERN)
    entry_hash: str = Field(default="", description=_HASH)

    def computed_hash(self) -> str:
        """The hash this entry must carry."""
        return sha256_hex(canonical_json(self, exclude=frozenset({"entry_hash"})))


@dataclass(frozen=True, slots=True)
class LogReport:
    """The result of checking a log."""

    ok: bool
    entries: int
    reason: str | None = None
    first_bad_seq: int | None = None
    seal: SealState = "none"
    unsealed: int = 0  # a last entry that nothing written with the key vouches for

    @property
    def detail(self) -> str | None:
        """Why the log does not verify, in words."""
        return None if self.ok else SEAL_REASONS.get(self.reason or "", "an entry was altered")


class SealedLog[Entry: LogEntry]:
    """Reads, checks and extends one log of one state directory."""

    NAME: ClassVar[str]  # the name of the files
    KEY_LABEL: ClassVar[bytes]  # what the key of the head is derived for
    WHAT: ClassVar[str]  # the log in words, for an error
    entry_type: type[Entry]

    def __init__(self, layout: StateLayout, ledger: LedgerReader) -> None:
        self._ledger = ledger
        directory = layout.contain(layout.root / LEDGER_DIR)
        self._file = directory / f"{self.NAME}.ndjson"
        self._head = directory / f"{self.NAME}-head.json"
        self._lock = directory / f".{self.NAME}.lock"

    def __repr__(self) -> str:
        return f"{type(self).__name__}(<state directory>)"

    @property
    def exists(self) -> bool:
        """Whether an entry was ever written here."""
        return self._file.exists() or self._head.exists()

    def _read(self) -> tuple[list[Entry], str | None]:
        """Every entry that verifies, and why the walk stopped early (``None``: it did not)."""
        try:
            raw = self._file.read_bytes()
        except FileNotFoundError:
            return [], None
        found: list[Entry] = []
        previous = GENESIS_PREV_HASH
        if raw and not raw.endswith(b"\n"):
            return found, "truncated_line"
        for line in raw.splitlines():
            try:
                record = self.entry_type.model_validate_json(line)
            except ValidationError:
                return found, "malformed_line"
            if record.seq != len(found) + 1 or record.prev_hash != previous:
                return found, "seq_gap"
            if record.entry_hash != record.computed_hash():
                return found, "entry_hash"
            found.append(record)
            previous = record.entry_hash
        return found, None

    def _key(self) -> bytes | None:
        return self._ledger.purpose_key(self.KEY_LABEL)

    def _checked(  # noqa: PLR0911 - one return per reason code
        self, key: bytes | None
    ) -> tuple[list[Entry], LogReport]:
        # The head first: an append may be made meanwhile, and what it adds is no cut.
        try:
            raw: bytes | None = self._head.read_bytes()
        except FileNotFoundError:
            raw = None
        records, reason = self._read()
        count = len(records)
        if reason is not None:
            return records, LogReport(False, count, reason, count + 1)
        encrypted = self._ledger.is_encrypted
        if raw is None:
            if count and encrypted:
                return records, LogReport(False, count, SEAL_MISSING)
            return records, LogReport(True, count)
        head: SealedHead | None = None
        with contextlib.suppress(ValueError):
            head = SealedHead.from_json(raw)
        ledger_id = self._ledger.ledger_id
        if (
            head is None
            or ledger_id is None
            or (key is not None and not head.authentic(key, ledger_id))
        ):
            return records, LogReport(False, count, SEAL_INVALID)
        if count < head.seq:
            return records, LogReport(False, count, ENTRIES_CUT, count + 1)
        if count > head.seq + 1:  # one entry after it: an append that was interrupted
            return records, LogReport(False, count, UNSEALED_ENTRIES, head.seq + 1)
        sealed = records[head.seq - 1].entry_hash if head.seq else GENESIS_PREV_HASH
        if sealed != head.entry_hash:
            return records, LogReport(False, count, SEAL_MISMATCH, head.seq)
        seal: SealState = "not_run" if key is None else "keyed"
        return records, LogReport(True, count, seal=seal, unsealed=count - head.seq)

    def verify(self) -> LogReport:
        """Check every entry, and the end of the log with the ledger's key when it is here.

        No lock is taken, so a failure counts only when it is still there on another look.
        """
        try:
            key: bytes | None = None
            with contextlib.suppress(LedgerKeyError):
                key = self._key()
            report = self._checked(key)[1]
            for _attempt in range(SEAL_ATTEMPTS - 1):
                if report.ok:
                    break
                report = self._checked(key)[1]
            return report
        except LedgerIntegrityError:
            return LogReport(False, 0, "header_invalid")

    def entries(self) -> tuple[Entry, ...]:
        """The entries up to the first that does not verify."""
        return tuple(self._read()[0])

    def append(self, make: Callable[[dict[str, Any]], Entry]) -> Entry:
        """Write the entry that ``make`` builds from the fields of its place in the log.

        Returns only when the entry is on disk.

        Raises:
            LedgerError: the log cannot be extended; what it would record must not happen.
            OSError: the entry could not be written; the same holds.
        """
        with FileLock(self._lock):
            key = self._key()
            ledger_id = self._ledger.ledger_id
            if ledger_id is None:
                raise LedgerError("the ledger has no header")
            if key is not None and not self._head.exists() and not self._file.exists():
                # before the first entry, so that an append cut short is told from a lost head
                self._seal(key, ledger_id, 0, GENESIS_PREV_HASH)
            records, report = self._checked(key)
            if not report.ok:
                raise LedgerIntegrityError(
                    f"the {self.WHAT} does not verify ({report.reason}); not appending"
                )
            bare = make(
                {
                    "seq": len(records) + 1,
                    "timestamp": max([datetime.now(UTC), *(r.timestamp for r in records[-1:])]),
                    "prev_hash": records[-1].entry_hash if records else GENESIS_PREV_HASH,
                }
            )
            sealed = bare.evolve(entry_hash=bare.computed_hash())
            self._append_line(sealed)
            if key is not None:
                self._seal(key, ledger_id, sealed.seq, sealed.entry_hash)
        return sealed

    def _seal(self, key: bytes, ledger_id: str, seq: int, entry_hash: str) -> None:
        head = SealedHead.seal(key, ledger_id, seq=seq, entry_hash=entry_hash, keyed_from=1)
        atomic_write_bytes(self._head, head.to_json())

    def _append_line(self, record: Entry) -> None:
        line = json.dumps(record.model_dump(mode="json"), sort_keys=True).encode("utf-8") + b"\n"
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0)
        descriptor = os.open(self._file, flags, FILE_MODE)
        try:
            view = memoryview(line)
            while view:
                view = view[os.write(descriptor, view) :]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


__all__ = ["LogEntry", "LogReport", "SealedLog"]
