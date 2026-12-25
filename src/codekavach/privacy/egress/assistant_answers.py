"""The record of what a coding assistant was told: one entry per answer of the MCP server.

Owning epic: E35.

The egress ledger records payloads that CodeKavach sends to a provider. What the MCP server
answers is another way out: the assistant that started it may send what it reads to a model of its
own. Each answer is therefore written down before it is given, beside the ledger and apart from its
entries, so that neither is counted as the other::

    ledger/answers.ndjson      one ``AssistantAnswer`` per line (``privacy.egress.sealed_log``)

An entry holds the tool, the tier, the ids of the findings that were named, the size of the answer
and its SHA-256. It never holds the text of an answer. ``record`` returns only when the entry is on
disk; a caller that gets an exception has no record and must not answer.

The guarantee is that of the ledger (``privacy.egress.seal``): a cut, a changed or an added entry is
found with the ledger's key, and without a key (``privacy.egress.encrypt_at_rest = false``) the
entries are checked only against each other; one entry behind the sealed end is accepted and said to
be unsealed. Removing both files leaves nothing to check, which
reads as no answers; the answers are therefore also counted in the attestation of the scan.
"""

import hashlib
import hmac
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import ClassVar, Final, Literal

from pydantic import Field

from codekavach.config import Settings
from codekavach.core.models.egress import HEX64_PATTERN
from codekavach.core.store.layout import StateLayout
from codekavach.privacy.egress.ledger import open_reader, open_writer
from codekavach.privacy.egress.sealed_log import LogEntry, SealedLog

ANSWERS_FILE: Final = "answers.ndjson"
ANSWERS_HEAD_FILE: Final = "answers-head.json"
FILE_TOKEN_LABEL: Final = b"ck-assistant-file-token-v1"
MAX_FINDINGS: Final = 200

type AssistantTool = Literal[
    "scan",
    "list_findings",
    "get_finding",
    "privacy_summary",
    "scan_changes",
    "recheck_finding",
    "hook_check",
]


class AssistantAnswer(LogEntry):
    """One answer that was given to a coding assistant; no text of it."""

    kind: Literal["assistant_answer"] = "assistant_answer"
    tool: AssistantTool
    tier: Literal["public", "private", "local"]
    paths_shared: bool = False
    code_shared: bool = False
    scan_id: str | None = Field(default=None, max_length=128)
    finding_ids: tuple[str, ...] = Field(default=(), max_length=MAX_FINDINGS)
    byte_count: int = Field(ge=0)
    answer_hash: str = Field(pattern=HEX64_PATTERN)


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


class AnswerReader(SealedLog[AssistantAnswer]):
    """Reads and checks the record of answers of one state directory."""

    NAME: ClassVar[str] = "answers"
    KEY_LABEL: ClassVar[bytes] = b"ck-assistant-answers-head-v1"
    WHAT: ClassVar[str] = "record of answers"
    entry_type = AssistantAnswer

    def records(self, scan_id: str | None = None) -> tuple[AssistantAnswer, ...]:
        """The entries up to the first that does not verify, of one scan or of all."""
        return tuple(r for r in self.entries() if scan_id is None or r.scan_id == scan_id)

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
        return self.append(
            lambda place: AssistantAnswer(
                **place,
                tool=tool,
                tier=tier,
                paths_shared=paths_shared,
                code_shared=code_shared,
                scan_id=scan_id,
                finding_ids=finding_ids,
                byte_count=len(data),
                answer_hash=hashlib.sha256(data).hexdigest(),
            )
        )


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
    "AssistantAnswer",
    "AssistantTool",
    "open_answer_writer",
    "open_answers",
]
