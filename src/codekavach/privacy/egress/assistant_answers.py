"""The record of what a coding assistant was told: one entry per answer of the MCP server.

Owning epic: E35.

The egress ledger records payloads that CodeKavach sends to a provider. What the MCP server
answers is another way out: the assistant that started it may send what it reads to a model of its
own. Each answer is therefore written down before it is given, beside the ledger and apart from its
entries, so that neither is counted as the other::

    ledger/answers.ndjson      one ``AssistantAnswer`` per line, each hash covering the one before
    ledger/answers-head.json   how far the entries go, under a key derived from the ledger's
    ledger/.answers.lock       serialises appends across threads and processes

An entry holds the tool, the tier, the ids of the findings that were named, the size of the answer
and its SHA-256. It never holds the text of an answer. ``record`` returns only when the entry is on
disk; a caller that gets an exception has no record and must not answer.

The guarantee is that of the ledger (``privacy.egress.seal``): a cut, a changed or an added entry is
found with the ledger's key, and without a key (``privacy.egress.encrypt_at_rest = false``) the
entries are checked only against each other. Removing both files leaves nothing to check, which
reads as no answers; the answers are therefore also counted in the attestation of the scan.
"""

import contextlib
import hashlib
import hmac
import json
import os
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import ClassVar, Final, Literal

from pydantic import Field, ValidationError

from codekavach.config import Settings
from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.canonical import canonical_json, sha256_hex
from codekavach.core.models.egress import GENESIS_PREV_HASH, HEX64_PATTERN
from codekavach.core.store.layout import FILE_MODE, StateLayout, atomic_write_bytes
from codekavach.privacy.egress.ledger import (
    LEDGER_DIR,
    FileLock,
    LedgerError,
    LedgerIntegrityError,
    LedgerKeyError,
    LedgerReader,
    open_reader,
    open_writer,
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

ANSWERS_FILE: Final = "answers.ndjson"
ANSWERS_HEAD_FILE: Final = "answers-head.json"
ANSWERS_LOCK_FILE: Final = ".answers.lock"
ANSWERS_KEY_LABEL: Final = b"ck-assistant-answers-head-v1"
FILE_TOKEN_LABEL: Final = b"ck-assistant-file-token-v1"
MAX_FINDINGS: Final = 200

type AssistantTool = Literal["scan", "list_findings", "get_finding", "privacy_summary"]


class AssistantAnswer(KavachModel):
    """One answer that was given to a coding assistant; no text of it."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    format_version: Literal[1] = 1
    kind: Literal["assistant_answer"] = "assistant_answer"
    seq: int = Field(ge=1)
    timestamp: datetime
    tool: AssistantTool
    tier: Literal["public", "private", "local"]
    paths_shared: bool = False
    code_shared: bool = False
    scan_id: str | None = Field(default=None, max_length=128)
    finding_ids: tuple[str, ...] = Field(default=(), max_length=MAX_FINDINGS)
    byte_count: int = Field(ge=0)
    answer_hash: str = Field(pattern=HEX64_PATTERN)
    prev_hash: str = Field(pattern=HEX64_PATTERN)
    entry_hash: str = Field(default="", description="SHA-256 over every other field.")

    def computed_hash(self) -> str:
        """The hash this entry must carry."""
        return sha256_hex(canonical_json(self, exclude=frozenset({"entry_hash"})))


@dataclass(frozen=True, slots=True)
class AnswersReport:
    """The result of checking the record of answers."""

    ok: bool
    entries: int
    reason: str | None = None
    first_bad_seq: int | None = None
    seal: SealState = "none"

    @property
    def detail(self) -> str | None:
        """Why the record does not verify, in words."""
        return None if self.ok else SEAL_REASONS.get(self.reason or "", "an entry was altered")


@dataclass(frozen=True, slots=True)
class AnswerTotals:
    """How much was told to assistants, for a summary."""

    answers: int = 0
    bytes: int = 0
    by_tier: tuple[tuple[str, int], ...] = ()

    @classmethod
    def of(cls, records: Iterable[AssistantAnswer]) -> "AnswerTotals":
        """The totals of ``records``."""
        kept = tuple(records)
        tiers = Counter(record.tier for record in kept)
        return cls(len(kept), sum(r.byte_count for r in kept), tuple(sorted(tiers.items())))

    @property
    def sentence(self) -> str:
        """The totals in words."""
        if not self.answers:
            return "none"
        tiers = ", ".join(f"{count} at tier {tier}" for tier, count in self.by_tier)
        return (
            f"{self.answers} {'answer' if self.answers == 1 else 'answers'} to a coding assistant "
            f"({tiers}), {self.bytes} bytes"
        )


class AnswerReader:
    """Reads and checks the record of answers of one state directory."""

    def __init__(self, layout: StateLayout, ledger: LedgerReader) -> None:
        self._ledger = ledger
        directory = layout.contain(layout.root / LEDGER_DIR)
        self._file = directory / ANSWERS_FILE
        self._head = directory / ANSWERS_HEAD_FILE
        self._lock = directory / ANSWERS_LOCK_FILE

    def __repr__(self) -> str:
        return f"{type(self).__name__}(<state directory>)"

    @property
    def exists(self) -> bool:
        """Whether an answer was ever recorded here."""
        return self._file.exists() or self._head.exists()

    def _read(self) -> tuple[list[AssistantAnswer], str | None]:
        """Every entry that verifies, and why the walk stopped early (``None``: it did not)."""
        try:
            raw = self._file.read_bytes()
        except FileNotFoundError:
            return [], None
        found: list[AssistantAnswer] = []
        previous = GENESIS_PREV_HASH
        if raw and not raw.endswith(b"\n"):
            return found, "truncated_line"
        for line in raw.splitlines():
            try:
                record = AssistantAnswer.model_validate_json(line)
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
        return self._ledger.purpose_key(ANSWERS_KEY_LABEL)

    def _checked(  # noqa: PLR0911 - one return per reason code
        self, key: bytes | None
    ) -> tuple[list[AssistantAnswer], AnswersReport]:
        records, reason = self._read()
        count = len(records)
        if reason is not None:
            return records, AnswersReport(False, count, reason, count + 1)
        try:
            raw: bytes | None = self._head.read_bytes()
        except FileNotFoundError:
            raw = None
        encrypted = self._ledger.is_encrypted
        if raw is None:
            if count and encrypted:
                return records, AnswersReport(False, count, SEAL_MISSING)
            return records, AnswersReport(True, count)
        head: SealedHead | None = None
        with contextlib.suppress(ValueError):
            head = SealedHead.from_json(raw)
        ledger_id = self._ledger.ledger_id
        if (
            head is None
            or ledger_id is None
            or (key is not None and not head.authentic(key, ledger_id))
        ):
            return records, AnswersReport(False, count, SEAL_INVALID)
        if count < head.seq:
            return records, AnswersReport(False, count, ENTRIES_CUT, count + 1)
        if count > head.seq + 1:  # one entry after it: an append that was interrupted
            return records, AnswersReport(False, count, UNSEALED_ENTRIES, head.seq + 1)
        sealed = records[head.seq - 1].entry_hash if head.seq else GENESIS_PREV_HASH
        if sealed != head.entry_hash:
            return records, AnswersReport(False, count, SEAL_MISMATCH, head.seq)
        return records, AnswersReport(True, count, seal="not_run" if key is None else "keyed")

    def verify(self) -> AnswersReport:
        """Check every entry, and the end of the record with the ledger's key when it is here."""
        try:
            key: bytes | None = None
            with contextlib.suppress(LedgerKeyError):
                key = self._key()
            return self._checked(key)[1]
        except LedgerIntegrityError:
            return AnswersReport(False, 0, "header_invalid")

    def records(self, scan_id: str | None = None) -> tuple[AssistantAnswer, ...]:
        """The entries up to the first that does not verify, of one scan or of all."""
        return tuple(r for r in self._read()[0] if scan_id is None or r.scan_id == scan_id)

    def totals(self, scan_id: str | None = None) -> AnswerTotals:
        """What was told about one scan, or in all."""
        return AnswerTotals.of(self.records(scan_id))


class AnswerWriter(AnswerReader):
    """Appends one entry per answer; the ledger's key and header are created when absent."""

    def file_token(self, path: str) -> str:
        """A name for ``path`` that is the same in every answer and says nothing about it."""
        ledger_id = self._ledger.ledger_id or ""
        key = self._ledger.purpose_key(FILE_TOKEN_LABEL) or ledger_id.encode("ascii")
        return f"file-{hmac.new(key, path.encode('utf-8'), hashlib.sha256).hexdigest()[:12]}"

    def record(
        self,
        answer: str,
        *,
        tool: AssistantTool,
        tier: Literal["public", "private", "local"],
        scan_id: str | None,
        finding_ids: tuple[str, ...] = (),
        paths_shared: bool = False,
        code_shared: bool = False,
    ) -> AssistantAnswer:
        """Write the entry of ``answer``, which must be given exactly as it is here.

        Raises:
            LedgerError: the record cannot be extended; the answer must not be given.
            OSError: the entry could not be written; the same holds.
        """
        data = answer.encode("utf-8")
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
                    f"the record of answers does not verify ({report.reason}); not appending"
                )
            bare = AssistantAnswer(
                seq=len(records) + 1,
                timestamp=max([datetime.now(UTC), *(r.timestamp for r in records[-1:])]),
                tool=tool,
                tier=tier,
                paths_shared=paths_shared,
                code_shared=code_shared,
                scan_id=scan_id,
                finding_ids=finding_ids,
                byte_count=len(data),
                answer_hash=hashlib.sha256(data).hexdigest(),
                prev_hash=records[-1].entry_hash if records else GENESIS_PREV_HASH,
            )
            sealed = bare.evolve(entry_hash=bare.computed_hash())
            self._append_line(sealed)
            if key is not None:
                self._seal(key, ledger_id, sealed.seq, sealed.entry_hash)
        return sealed

    def _seal(self, key: bytes, ledger_id: str, seq: int, entry_hash: str) -> None:
        head = SealedHead.seal(key, ledger_id, seq=seq, entry_hash=entry_hash, keyed_from=1)
        atomic_write_bytes(self._head, head.to_json())

    def _append_line(self, record: AssistantAnswer) -> None:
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


def open_answers(state_dir: Path | StateLayout, settings: Settings | None = None) -> AnswerReader:
    """The record of answers below ``state_dir``, for reading; an absent one reads as empty."""
    layout = state_dir if isinstance(state_dir, StateLayout) else StateLayout(state_dir)
    return AnswerReader(layout, open_reader(layout, settings=settings))


def open_answer_writer(state_dir: Path | StateLayout, settings: Settings) -> AnswerWriter:
    """The record of answers below ``state_dir``, for appending.

    Raises:
        LedgerError: the ledger, whose key seals the record, cannot be opened.
    """
    layout = state_dir if isinstance(state_dir, StateLayout) else StateLayout(state_dir)
    ledger = open_writer(
        layout,
        encrypt_at_rest=settings.privacy.egress.encrypt_at_rest,
        key_source=settings.privacy.vault.key_source,
        settings=settings,
    )
    return AnswerWriter(layout, ledger)


__all__ = [
    "AnswerReader",
    "AnswerTotals",
    "AnswerWriter",
    "AnswersReport",
    "AssistantAnswer",
    "AssistantTool",
    "open_answer_writer",
    "open_answers",
]
