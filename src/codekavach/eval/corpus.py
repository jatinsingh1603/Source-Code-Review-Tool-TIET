"""What an adversary at the provider holds: the payloads of one scan, read from its egress ledger.

Owning epic: E37 (issue #281).

``PayloadCorpus.from_ledger`` never re-runs the privacy layer. It walks the ledger of the scan in
sequence order, so what is attacked is exactly what was recorded as leaving (or as blocked, or as
prepared for a scan that sends nothing), with the metadata a request carries. The text of a payload
is decrypted only when its item is reached, and an item keeps it out of its ``repr``.

``ScanFacts`` is the other half, the ground truth an attacker does not have: the symbol tables and
the file inventory the scan stored in its state directory. It names client code, so it stays in
memory and nothing here writes it anywhere.
"""

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Self

from codekavach.config import Settings
from codekavach.core.models import PrivacyLevel
from codekavach.core.models.disclosure import PayloadStub
from codekavach.core.models.egress import EgressRecord
from codekavach.core.models.enums import EgressOutcome
from codekavach.core.models.slice import CodeSlice
from codekavach.core.pipeline import keys
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.ingest.langdetect import detect_language
from codekavach.ingest.models import SourceFile
from codekavach.parsing.callgraph import CallGraph
from codekavach.parsing.symbols import SymbolsArtefact, SymbolTable
from codekavach.privacy.egress.ledger import LedgerReader, open_reader
from codekavach.privacy.slicing.forms import form_of

_PAYLOAD_OUTCOMES = frozenset(
    {EgressOutcome.SENT, EgressOutcome.BLOCKED, EgressOutcome.NOT_SENT_DRY_RUN}
)
Segment = tuple[str, int, int]


@dataclass(frozen=True)
class PayloadView:
    """One request as the provider would see it, plus the lines of code it was cut from."""

    candidate_id: str
    text: str = field(repr=False)
    outcome: str
    segments: tuple[Segment, ...] = field(default=(), repr=False)
    basis: tuple[Segment, ...] = field(default=(), repr=False)
    """The lines the payload was made from. At L4 no line is sent, so only this names them."""
    seq: int = 0
    payload_hash: str = ""
    level: str = ""
    provider: str = ""
    model: str = ""
    task: str | None = None
    prompt_tokens: int = 0
    completion_tokens: int | None = None

    @property
    def structured(self) -> bool:
        """Whether the text is a configuration file or SQL, written word by word, and no code."""
        return any(
            form_of(path, detect_language(path, b"")) is not None for path, _, _ in self.basis
        )

    @property
    def sent(self) -> bool:
        """Whether the request left; a dry run records a payload without sending it."""
        return self.outcome == "sent"

    @property
    def blocked(self) -> bool:
        """Whether the egress guard refused the request."""
        return self.outcome.startswith("blocked")


def _outcome(record: EgressRecord) -> str:
    if record.outcome is EgressOutcome.BLOCKED:
        return f"blocked:{record.block_code or 'unknown'}"
    if record.outcome is EgressOutcome.NOT_SENT_DRY_RUN:
        return "recorded"
    return "sent"


class _Segments:
    """Which lines each payload was cut from and made from, by payload hash."""

    def __init__(self, store: OnDiskArtefactStore) -> None:
        stubs: list[PayloadStub] = []
        slices: list[CodeSlice] = []
        for key in (keys.PAYLOAD_INDEX, keys.EXPANDED_INDEX):
            if store.has(key):
                stubs += store.get_list(key, PayloadStub)
        for key in (keys.SLICES, keys.EXPANDED_SLICES):
            if store.has(key):
                slices += store.get_list(key, CodeSlice)
        by_id = {str(item.id): item for item in slices}
        by_candidate = {str(item.candidate_id): item for item in slices}
        sent: dict[str, set[Segment]] = {}
        basis: dict[str, set[Segment]] = {}
        for stub in stubs:
            slice_ = by_id.get(str(stub.slice_id)) if stub.slice_id is not None else None
            abstract = stub.level is PrivacyLevel.L4
            if slice_ is None and abstract:
                slice_ = by_candidate.get(str(stub.candidate_id))
            if slice_ is None:
                continue
            spans = {(str(s.path), s.region.start_line, s.region.end_line) for s in slice_.segments}
            basis.setdefault(stub.payload_hash, set()).update(spans)
            # An L4 payload is cut from no code: its slice stays local, to derive the facts.
            if not abstract:
                sent.setdefault(stub.payload_hash, set()).update(spans)
        self._sent = {name: tuple(sorted(spans)) for name, spans in sent.items()}
        self._basis = {name: tuple(sorted(spans)) for name, spans in basis.items()}

    def of(self, payload_hash: str) -> tuple[Segment, ...]:
        return self._sent.get(payload_hash, ())

    def basis(self, payload_hash: str) -> tuple[Segment, ...]:
        return self._basis.get(payload_hash, ())


class PayloadCorpus:
    """The payloads of one stored scan, in ledger order."""

    def __init__(self, reader: LedgerReader, segments: _Segments, scan_id: str) -> None:
        self._reader = reader
        self._segments = segments
        self.scan_id = scan_id
        self.missing = 0

    @classmethod
    def from_ledger(
        cls, layout: StateLayout, *, scan_id: str, settings: Settings | None = None
    ) -> Self:
        """The corpus of ``scan_id``; ``settings`` select the key of the ledger.

        Raises:
            ArtefactMissingError, ModelError: the scan has no readable record directory.
        """
        store = OnDiskArtefactStore.open_existing(layout, scan_id)
        return cls(open_reader(layout, settings=settings), _Segments(store), scan_id)

    def __iter__(self) -> Iterator[PayloadView]:
        """Each request once, in ``seq`` order; ``missing`` counts texts the ledger dropped.

        Raises:
            LedgerKeyError, LedgerIntegrityError: a stored payload cannot be opened.
        """
        self.missing = 0
        for record in self._reader.records(self.scan_id):
            if record.outcome not in _PAYLOAD_OUTCOMES:
                continue
            text = self._reader.payload_text(record.payload_hash)
            if text is None:
                self.missing += 1
                continue
            yield PayloadView(
                candidate_id=str(record.candidate_id or ""),
                text=text.expose(),
                outcome=_outcome(record),
                segments=self._segments.of(record.payload_hash),
                basis=self._segments.basis(record.payload_hash),
                seq=record.seq,
                payload_hash=record.payload_hash,
                level=record.level.value,
                provider=record.provider,
                model=record.model,
                task=record.task,
                prompt_tokens=record.token_counts.prompt,
                completion_tokens=record.token_counts.completion,
            )


@dataclass(frozen=True, repr=False)
class ScanFacts:
    """The project's own names and the size of its files, as the scan recorded them."""

    symbols: Mapping[str, SymbolTable] = field(default_factory=dict)
    line_counts: Mapping[str, int] = field(default_factory=dict)
    calls: frozenset[tuple[str, str]] = frozenset()
    """The caller-callee pairs of the call graph, as qualified names."""

    @classmethod
    def from_store(cls, layout: StateLayout, scan_id: str) -> "ScanFacts":
        """The facts of a stored scan; empty when the scan ended before the parse stage."""
        store = OnDiskArtefactStore.open_existing(layout, scan_id)
        if not store.has(keys.SYMBOLS) or not store.has(keys.FILES):
            return cls()
        tables = store.get(keys.SYMBOLS, SymbolsArtefact).tables
        files = store.get_list(keys.FILES, SourceFile)
        calls = store.get(keys.CALL_GRAPH, CallGraph).edges if store.has(keys.CALL_GRAPH) else ()
        # Only files the parser understood: a lock file or a licence is not code a payload covers.
        return cls(
            symbols={str(path): table for path, table in tables.items()},
            line_counts={
                str(file.path): file.line_count for file in files if str(file.path) in tables
            },
            calls=frozenset(calls),
        )


def distinct(payloads: Iterable[PayloadView]) -> list[PayloadView]:
    """One view per payload text: one sent for a second task tells the provider nothing new."""
    seen: dict[str, PayloadView] = {}
    for item in payloads:
        seen.setdefault(item.payload_hash or item.text, item)
    return list(seen.values())
