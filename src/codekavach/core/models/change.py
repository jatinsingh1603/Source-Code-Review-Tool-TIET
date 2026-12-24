"""What a change did to the code, and what was decided about a finding before anyone reads it.

Owning epic: E13 (extended by E21). See ADR-0030 and ADR-0029.

``ChangeSet`` is what the ingest stage knows about a change: the base it was compared with and the
lines that differ. ``BaseAnalysis`` is what the deterministic analysers found in the base, so that
a finding is called new because the base does not have it and not because of where it stands.
``AggregateDecisions`` records every suppression and baseline entry that met a candidate, in effect
or not. All of it is client data: paths, rule patterns and the words of a justification.
"""

from datetime import date
from typing import ClassVar, Literal

from pydantic import Field, field_validator

from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.enums import ChangeState
from codekavach.core.models.fingerprint import FINGERPRINT_PATTERN
from codekavach.core.models.ids import CandidateIdField
from codekavach.core.models.paths import RepoPath

MAX_JUSTIFICATION = 2000

LineRange = tuple[int, int]
BaseKind = Literal["commit", "tree", "scan", "files"]


class FileChange(KavachModel):
    """One added or modified file; paths start at the scanned directory."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    path: RepoPath
    previous_path: RepoPath | None = Field(
        default=None, description="Where the base keeps the file, when the change renamed it."
    )
    lines: tuple[LineRange, ...] | None = Field(
        default=None,
        description=(
            "First and last line of every block the change added or rewrote; empty when it only "
            "removed lines, null when every line counts as changed."
        ),
    )

    removed_after: tuple[int, ...] = Field(
        default=(),
        description="Lines after which the change only removed something; 0 is before line 1.",
    )

    @field_validator("lines")
    @classmethod
    def _check_lines(cls, value: tuple[LineRange, ...] | None) -> tuple[LineRange, ...] | None:
        if any(start < 1 or end < start for start, end in value or ()):
            raise ValueError("a changed block needs 1 <= first line <= last line")
        return value

    def touches(self, start: int, end: int) -> bool:
        """Whether a changed line lies between ``start`` and ``end``."""
        if self.lines is None:
            return True
        return any(first <= end and start <= last for first, last in self.lines)

    def alters(self, start: int, end: int) -> bool:
        """Whether the change also counts as one of the block ``start`` to ``end``.

        That includes lines removed from it, or directly above it as a decorator is.
        """
        return self.touches(start, end) or any(start - 1 <= n <= end for n in self.removed_after)


class ChangeSet(KavachModel):
    """What differs between the scanned tree and its base (artefact ``ingest.change_set``)."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    base: str | None = Field(
        default=None, description="The base as it was asked for; null when this is no change scan."
    )
    kind: BaseKind | None = Field(
        default=None,
        description=(
            "commit: a git commit. tree: a directory that holds the base. scan: the records of an "
            "earlier scan. files: a list of changed files without the base itself. Null when there "
            "is no base or it could not be resolved."
        ),
    )
    commit: str | None = Field(default=None, pattern=r"^[0-9a-f]{40}([0-9a-f]{24})?$")
    files_only: bool = Field(
        default=False, description="Only the changed files were read (--diff-files-only)."
    )
    files: tuple[FileChange, ...] = ()
    deleted: tuple[RepoPath, ...] = ()
    unread: tuple[RepoPath, ...] = Field(
        default=(),
        description=(
            "Source files among them that were found and could not be read. Without a base every "
            "such file of the scan, because any of them may be part of the change."
        ),
    )
    tree: str | None = Field(
        default=None, description="The directory that holds the base, for the kind tree."
    )

    @property
    def asked(self) -> bool:
        """Whether the scan was asked to compare with a base."""
        return self.base is not None

    @property
    def resolved(self) -> bool:
        """Whether that base was found."""
        return self.kind is not None

    def by_path(self) -> dict[str, FileChange]:
        """The changed files by their path in the scanned tree."""
        return {file.path: file for file in self.files}


class BaseCandidate(KavachModel):
    """One result of the analysers on the base, reduced to what identifies it."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    engine: str
    rule_id: str
    fingerprint: str = Field(pattern=FINGERPRINT_PATTERN)
    path: RepoPath | None = Field(
        default=None, description="Null when the engine gave a fingerprint without its basis."
    )
    symbol: str | None = None
    snippet_hash: str | None = None
    flow: str | None = Field(
        default=None, description="Hash of the statements of the finding, for code that moved."
    )
    silenced_inline: bool = Field(
        default=False, description="A justified inline marker of the base covers it."
    )


class BaseAnalysis(KavachModel):
    """What the deterministic analysers found in the base (artefact ``analysis.base``)."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    compared: bool = Field(
        default=False, description="Whether the base was analysed; otherwise nothing is known."
    )
    reason: str | None = Field(
        default=None, pattern=r"^[a-z][a-z0-9_]{1,63}$", description="Why it was not."
    )
    same_tool: bool = Field(
        default=True,
        description=(
            "False when the base was analysed by another version or with other settings, so that "
            "a result it lacks may be due to that."
        ),
    )
    candidates: tuple[BaseCandidate, ...] = ()
    unknown_stages: tuple[str, ...] = Field(
        default=(), description="Analysers of the scan that gave no result for the base."
    )
    unknown_engines: tuple[str, ...] = Field(
        default=(), description="External engines that gave no result for the base."
    )
    commits: tuple[str, ...] = Field(
        default=(), description="Commits the base holds, when the history is searched for secrets."
    )
    rule_files: Literal["compared", "unchanged", "outside", "unknown"] = Field(
        default="unknown",
        description=(
            "compared: suppressions and baseline hold what the files say in the base. unchanged: "
            "both files are as in the base. outside: they are not part of the code under review. "
            "unknown: the base does not say."
        ),
    )
    suppressions: str | None = Field(
        default=None, description="Text of the suppressions file in the base; null when absent."
    )
    baseline: str | None = Field(
        default=None, description="Text of the baseline file in the base; null when absent."
    )


DecisionState = Literal["suppressed", "known", "proposed", "refused"]
DecisionSource = Literal["inline", "file", "baseline", "operator_baseline"]


class FindingDecision(KavachModel):
    """A suppression or baseline entry that names a finding, and whether it is in effect.

    ``suppressed`` and ``known`` are in effect: the finding is shown and the gate does not count
    it. ``proposed`` was added by the change under review and ``refused`` breaks a rule of the
    organisation: the finding counts as if the entry did not exist.
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    state: DecisionState
    source: DecisionSource
    rule: str = Field(default="", max_length=512, description="The rule pattern of the entry.")
    justification: str = Field(default="", max_length=MAX_JUSTIFICATION)
    approved_by: str | None = Field(
        default=None, max_length=200, description="Who the entry names as having approved it."
    )
    expires: date | None = None
    file: str = Field(default="", max_length=4096, description="Where the entry is written.")
    line: int | None = Field(default=None, ge=1)
    reason: str | None = Field(
        default=None, max_length=300, description="Why an entry is not in effect."
    )

    @property
    def in_effect(self) -> bool:
        """Whether the gate leaves the finding out because of it."""
        return self.state in {"suppressed", "known"}


class CandidateDecision(KavachModel):
    """The decision about one candidate."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    candidate_id: CandidateIdField
    fingerprint: str = Field(pattern=FINGERPRINT_PATTERN)
    decision: FindingDecision


class AggregateDecisions(KavachModel):
    """Every decision of one scan and what stood in the way (artefact ``aggregate.decisions``)."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    decisions: tuple[CandidateDecision, ...] = ()
    problems: tuple[str, ...] = Field(
        default=(), description="Sentences about files and entries that could not be used."
    )
    unjustified: tuple[tuple[str, int], ...] = Field(
        default=(), description="File and line of inline markers without a justification."
    )
    baseline_file: str | None = Field(default=None, description="The baseline that was read.")
    baseline_from_operator: bool = Field(
        default=False, description="Named by CODEKAVACH_BASELINE, not by the project."
    )
    rule_digests: tuple[tuple[str, str], ...] = Field(
        default=(),
        description=(
            "SHA-256 of the suppressions and the baseline file as this scan read them, so that a "
            "later scan compared with this one can tell whether they changed."
        ),
    )
    correlated: int = Field(default=0, ge=0)
    new: int = Field(default=0, ge=0)
    unchanged: int = Field(default=0, ge=0)
    fixed: tuple[str, ...] = ()

    def in_effect(self) -> dict[str, FindingDecision]:
        """The decisions that keep a finding out of the gate, by candidate id."""
        return {
            str(item.candidate_id): item.decision
            for item in self.decisions
            if item.decision.in_effect
        }


# What one finding says when several analysers report it, the strongest statement first.
CHANGE_ORDER: tuple[ChangeState, ...] = (
    ChangeState.INTRODUCED,
    ChangeState.EXPOSED,
    ChangeState.UNKNOWN,
    ChangeState.EXISTING,
)


def strongest(states: "tuple[ChangeState | None, ...]") -> ChangeState | None:
    """The state of a finding that several analysers report; ``None`` when none has one."""
    return next((state for state in CHANGE_ORDER if state in states), None)


__all__ = [
    "AggregateDecisions",
    "BaseAnalysis",
    "BaseCandidate",
    "CandidateDecision",
    "ChangeSet",
    "FileChange",
    "FindingDecision",
    "strongest",
]
