"""Models of the restore stage: the raw verdict record and the restored verdict.

Owning epic: E10 (issue E10-02).

``CandidateVerdict`` (defined in ``core.models.verdict`` so that the LLM stage can write it without
importing this package, invariant I2) is the record ``verdicts.raw`` carries: one model answer, in
pseudonym space, bound to its candidate. ``RestoredVerdict`` is the answer after
de-pseudonymisation. Its text holds original names, so it is client data (RAW). It is the one
place where originals legitimately reappear (ARCHITECTURE section 6.2 step 9), and it is never
logged: its ``repr`` shows counts only. Everything that is not text (counts, drop reasons,
enums) is metadata.
"""

from typing import ClassVar, Literal

from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.enums import Confidence, ContextKind
from codekavach.core.models.finding import ModelDiscovery, ModelReading
from codekavach.core.models.ids import CandidateIdField
from codekavach.core.models.location import Location
from codekavach.core.models.taxonomy import CweId
from codekavach.core.models.verdict import ConsensusSummary, ReviewProvenance

DroppedSection = Literal[
    "reasoning",
    "impact",
    "remediation",
    "needs_context",
    "cited_lines",
    "exploit_preconditions",
    "discovered",
    "secure_example",
    "sanitiser",
]
DropReason = Literal["unknown_pseudonym", "unmappable_line"]


class DroppedClaim(KavachModel):
    """One unit of a verdict that could not be anchored, and the rule that dropped it."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    section: DroppedSection
    reason: DropReason


class RestoreStats(KavachModel):
    """Counts of what restoration did; no text, so it can reach a report."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    pseudonyms: int = 0
    secret_placeholders: int = 0
    pii_placeholders: int = 0
    term_placeholders: int = 0
    unknown_pseudonyms: int = 0
    unmappable_lines: int = 0
    # Stand-ins inside a web address, which are never replaced by the real name.
    names_kept_out_of_links: int = 0


class RestoredContext(KavachModel):
    """A request for more code, with its symbol restored to the real name."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    kind: ContextKind
    symbol: str
    reason: str

    def __repr__(self) -> str:
        return f"RestoredContext({self.kind.value})"

    __str__ = __repr__


class RestoredExample(KavachModel):
    """The corrected code a model proposed, with real names. Unchecked model text."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    code: str
    language: str = ""

    def __repr__(self) -> str:
        return f"RestoredExample({len(self.code)} characters)"

    __str__ = __repr__


class RestoredSanitiser(KavachModel):
    """What a dismissal rests on, with its real name and place.

    ``name`` is empty when the model named nothing it was shown, and ``location`` is ``None`` when
    its line is not one of the lines it was shown.
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    name: str = ""
    location: Location | None = None

    def __repr__(self) -> str:
        return f"RestoredSanitiser(named={bool(self.name)}, located={self.location is not None})"

    __str__ = __repr__


class RestoredReason(KavachModel):
    """What the dismissal of one more model rests on (``llm.consensus_models``).

    ``verdict_dropped`` says that nothing of that answer could be restored.
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    verdict_dropped: bool = False
    cited_locations: tuple[Location, ...] = ()
    sanitiser: RestoredSanitiser | None = None
    dropped_claims: tuple[DroppedClaim, ...] = ()

    def __repr__(self) -> str:
        return f"RestoredReason(dropped={self.verdict_dropped}, claims={len(self.dropped_claims)})"

    __str__ = __repr__


class RestoredVerdict(KavachModel):
    """A verdict after restoration: original names, real file lines, and what was dropped.

    When ``verdict_dropped`` is true the model's primary assertion could not be anchored, so the
    text fields are empty and the candidate keeps only its deterministic evidence (I4).
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    candidate_id: CandidateIdField
    verdict_dropped: bool
    is_vulnerable: bool | None
    confidence: Confidence
    cwe: tuple[CweId, ...] = ()
    reasoning: str = ""
    impact: str = ""
    remediation: str = ""
    exploit_preconditions: tuple[str, ...] = ()
    needs_context: tuple[RestoredContext, ...] = ()
    # Which request produced the verdict: task, prompt, payload and ledger entry (no text).
    provenance: ReviewProvenance | None = None
    # How the answers voted; ``is_vulnerable`` above is what they decided together.
    consensus: ConsensusSummary | None = None
    # What the other models said, when several judged the finding.
    others: tuple[ModelReading, ...] = ()
    # What they rest on when all of them dismiss the finding: each of these reasons is checked too.
    other_reasons: tuple[RestoredReason, ...] = ()
    cited_locations: tuple[Location, ...] = ()
    # Issues the discover task suggested, each restored to a real line; reported apart (E23-02).
    discovered: tuple[ModelDiscovery, ...] = ()
    # Both are checked on this machine before anything of them is shown (``analysis.verify``).
    secure_example: RestoredExample | None = None
    sanitiser: RestoredSanitiser | None = None
    dropped_claims: tuple[DroppedClaim, ...] = ()
    restore_stats: RestoreStats = RestoreStats()

    def __repr__(self) -> str:
        return (
            f"RestoredVerdict({self.candidate_id}, dropped={self.verdict_dropped}, "
            f"claims={len(self.dropped_claims)}, locations={len(self.cited_locations)})"
        )

    __str__ = __repr__
