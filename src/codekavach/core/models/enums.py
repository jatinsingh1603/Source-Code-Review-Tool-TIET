"""Shared enumerations of the domain model.

Owning epic: E02. The string values are part of the public JSON contract; never rename them
without a schema version bump. Ranked enums compare by rank (their definition order), not
alphabetically, and refuse comparison with plain strings or other enums.
"""

import math
from enum import StrEnum
from functools import cache
from typing import Self


@cache
def _rank_of(member: "_RankedStrEnum") -> int:
    return list(type(member)).index(member) + 1


class _RankedStrEnum(StrEnum):
    """StrEnum whose members are ordered by definition order (first member lowest)."""

    @property
    def rank(self) -> int:
        """1-based position of the member in ascending order (the first member has rank 1).

        Cached per member: sorting thousands of detected spans by confidence asked for it tens
        of thousands of times, each time rebuilding a list of the members.
        """
        return _rank_of(self)

    def _other_rank(self, other: object) -> int:
        if type(other) is not type(self):
            raise TypeError(
                f"cannot compare {type(self).__name__} with {type(other).__name__}; "
                "ranked enums compare only with members of the same enum"
            )
        return type(self)(other).rank

    def __lt__(self, other: object) -> bool:
        return self.rank < self._other_rank(other)

    def __le__(self, other: object) -> bool:
        return self.rank <= self._other_rank(other)

    def __gt__(self, other: object) -> bool:
        return self.rank > self._other_rank(other)

    def __ge__(self, other: object) -> bool:
        return self.rank >= self._other_rank(other)

    __hash__ = StrEnum.__hash__


class Severity(_RankedStrEnum):
    """Severity of a candidate or finding, in ascending order."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @classmethod
    def from_cvss_score(cls, score: float) -> Self:
        """Map a CVSS v4.0 base score to its qualitative severity band."""
        if math.isnan(score) or not 0.0 <= score <= 10.0:
            raise ValueError("CVSS score must be between 0.0 and 10.0")
        if score == 0.0:
            return cls("info")
        if score < 4.0:
            return cls("low")
        if score < 7.0:
            return cls("medium")
        if score < 9.0:
            return cls("high")
        return cls("critical")

    def to_sarif_level(self) -> str:
        """Return the SARIF ``level`` for this severity."""
        if self in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if self is Severity.MEDIUM:
            return "warning"
        return "note"

    @classmethod
    def from_sarif_level(cls, level: str) -> Self:
        """Return the default severity for a SARIF ``level``; engines may refine it."""
        mapping = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
        if level not in mapping:
            raise ValueError("unknown SARIF level")
        return cls(mapping[level])


class Confidence(_RankedStrEnum):
    """Confidence in a candidate or verdict, in ascending order."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @classmethod
    def from_score(cls, score: float) -> Self:
        """Map a score in [0, 1] to a confidence band."""
        if math.isnan(score) or not 0.0 <= score <= 1.0:
            raise ValueError("confidence score must be between 0.0 and 1.0")
        if score >= 0.8:
            return cls("high")
        if score >= 0.5:
            return cls("medium")
        return cls("low")


class PrivacyLevel(_RankedStrEnum):
    """Privacy level, ordered by strictness, not by the digit: L1 < L2 < L3 < L4 < L0.

    Rank (ADR E03-01 decision D5): L1=1, L2=2, L3=3, L4=4, L0=5. L0 sends nothing, L4 sends
    abstract facts but no code, L3 a pseudonymised slice, L2 pseudonymised files and L1 code with
    only secrets and PII replaced. Comparisons mean "stricter than", ``strictest`` returns the
    maximum by rank, and ``at_least`` checks a floor. Ordering by the digit would make L0 the
    weakest level and silently turn a floor of L3 into permission for L1.
    """

    L1 = "L1"
    L2 = "L2"
    L3 = "L3"
    L4 = "L4"
    L0 = "L0"

    @classmethod
    def strictest(cls, *levels: "PrivacyLevel") -> "PrivacyLevel":
        """Return the strictest of ``levels``; the stricter level always wins."""
        if not levels:
            raise ValueError("strictest() needs at least one privacy level")
        return max(levels)

    @property
    def strictness(self) -> int:
        """Alias of ``rank`` for readability at call sites."""
        return self.rank

    def at_least(self, floor: "PrivacyLevel") -> bool:
        """True when this level is at least as strict as ``floor``."""
        return self.rank >= floor.rank

    @property
    def sends_code(self) -> bool:
        """True when (transformed) code leaves the machine: L1, L2 and L3."""
        return self in (PrivacyLevel.L1, PrivacyLevel.L2, PrivacyLevel.L3)

    @property
    def sends_nothing_external(self) -> bool:
        """True for L0: nothing leaves the machine."""
        return self is PrivacyLevel.L0

    @property
    def is_abstract(self) -> bool:
        """True for L4: only abstract data-flow facts leave the machine."""
        return self is PrivacyLevel.L4


class ChangeState(StrEnum):
    """What a change has to do with a finding, decided by comparing with the base (ADR-0030)."""

    INTRODUCED = "introduced"  # not in the base, and a line of it was added or rewritten
    EXPOSED = "exposed"  # not in the base, though its own lines are unchanged
    EXISTING = "existing"  # the base has it as well
    UNKNOWN = "unknown"  # the base could not be asked

    @property
    def counts(self) -> bool:
        """Whether ``--gate new`` counts it: everything the base is not known to have."""
        return self is not ChangeState.EXISTING


class FindingStatus(StrEnum):
    """Lifecycle status of a finding (unordered; transitions are defined in E02-16)."""

    OPEN = "open"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    SUPPRESSED = "suppressed"
    FIXED = "fixed"

    @property
    def is_terminal_for_sync(self) -> bool:
        """True for states in which the GitHub sync closes the issue."""
        return self in (
            FindingStatus.FALSE_POSITIVE,
            FindingStatus.ACCEPTED_RISK,
            FindingStatus.SUPPRESSED,
            FindingStatus.FIXED,
        )


_DISPLAY_NAMES = {
    "python": "Python",
    "javascript": "JavaScript",
    "typescript": "TypeScript",
    "java": "Java",
    "kotlin": "Kotlin",
    "c": "C",
    "cpp": "C++",
    "php": "PHP",
    "go": "Go",
    "csharp": "C#",
    "ruby": "Ruby",
    "dockerfile": "Dockerfile",
    "terraform": "Terraform",
    "yaml": "YAML",
    "json": "JSON",
    "toml": "TOML",
    "xml": "XML",
    "shell": "Shell",
    "sql": "SQL",
    "html": "HTML",
    "unknown": "Unknown",
}
_NOT_PROGRAMMING = frozenset({"dockerfile", "terraform", "yaml", "json", "toml", "xml", "unknown"})


class Language(StrEnum):
    """Source language of a file (unordered)."""

    PYTHON = "python"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    JAVA = "java"
    KOTLIN = "kotlin"
    C = "c"
    CPP = "cpp"
    PHP = "php"
    GO = "go"
    CSHARP = "csharp"
    RUBY = "ruby"
    DOCKERFILE = "dockerfile"
    TERRAFORM = "terraform"
    YAML = "yaml"
    JSON = "json"
    TOML = "toml"
    XML = "xml"
    SHELL = "shell"
    SQL = "sql"
    HTML = "html"
    UNKNOWN = "unknown"

    @property
    def display_name(self) -> str:
        """Human-readable name, for example ``C++`` for ``cpp``."""
        return _DISPLAY_NAMES[self.value]

    @property
    def is_programming_language(self) -> bool:
        """False for configuration and data formats and for ``unknown``."""
        return self.value not in _NOT_PROGRAMMING


class TaintRole(StrEnum):
    """Role of a step in a taint path."""

    SOURCE = "source"
    PROPAGATOR = "propagator"
    SANITISER = "sanitiser"
    SINK = "sink"


class SliceStrategy(StrEnum):
    """Strategy used to extract a code slice."""

    ENCLOSING_FUNCTION = "enclosing_function"
    TAINT_PATH = "taint_path"
    BACKWARD_SLICE = "backward_slice"
    SINK_WINDOW = "sink_window"
    FORWARD_SLICE = "forward_slice"
    HOTSPOT = "hotspot"
    WHOLE_FILE = "whole_file"  # the unminimised unit of privacy levels L1 and L2 (E25-02)


class SlicePurpose(StrEnum):
    """What a slice is for: triage of a deterministic candidate, or discovery over a hotspot.

    Discovery slices are budgeted and reported apart from triage results because their precision
    is lower (docs/research/INSIGHTS.md section 2.2 item 2).
    """

    TRIAGE = "triage"
    DISCOVER = "discover"


class CandidateKind(StrEnum):
    """Kind of candidate produced by deterministic analysis."""

    VULNERABILITY = "vulnerability"
    # pragma: allowlist nextline secret
    SECRET = "secret"  # noqa: S105 - enum value naming a candidate kind, not a password
    DEPENDENCY = "dependency"
    MISCONFIGURATION = "misconfiguration"
    HOTSPOT = "hotspot"


class ScanStatus(StrEnum):
    """Status of a scan."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    COMPLETED_WITH_ERRORS = "completed_with_errors"
    FAILED = "failed"
    CANCELLED = "cancelled"


class StageStatus(StrEnum):
    """Status of one pipeline stage run."""

    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    SKIPPED = "skipped"


class SegmentRole(StrEnum):
    """Why a segment is part of a code slice."""

    PRIMARY = "primary"
    TAINT_STEP = "taint_step"
    CONTEXT = "context"
    IMPORTS = "imports"
    DEFINITION = "definition"


class StubReason(StrEnum):
    """Why a callee was replaced by a signature-only stub."""

    OUT_OF_SLICE_CALLEE = "out_of_slice_callee"
    TOKEN_BUDGET = "token_budget"  # noqa: S105 - enum value, not a credential
    EXTERNAL_LIBRARY = "external_library"
    CROSS_FILE_CALLEE = "cross_file_callee"
    UNRESOLVED_CALLEE = "unresolved_callee"
    CLASS_CONTEXT = "class_context"
    IMPORT_CONTEXT = "import_context"


class PlaceholderKind(StrEnum):
    """Kind of redaction placeholder; upper case because it appears inside the token."""

    SECRET = "SECRET"  # noqa: S105 - enum value  # pragma: allowlist secret
    PII = "PII"
    TERM = "TERM"


class ContextKind(StrEnum):
    """Kind of additional context a model may ask for."""

    CALLEE_BODY = "callee_body"
    CALLER = "caller"
    TYPE_DEFINITION = "type_definition"
    CONFIG_VALUE = "config_value"
    OTHER = "other"


class EvidenceRole(StrEnum):
    """What an evidence snippet shows."""

    PRIMARY = "primary"
    SOURCE = "source"
    PROPAGATOR = "propagator"
    SANITISER = "sanitiser"
    SINK = "sink"
    CONTEXT = "context"


class ActorKind(StrEnum):
    """Who made a finding status change.

    There is deliberately no ``llm`` member: a model's opinion is recorded in the finding's
    provenance and adjusts confidence, but it never changes a finding's status.
    """

    SYSTEM = "system"
    HUMAN = "human"
    POLICY = "policy"


class DetectionOrigin(StrEnum):
    """Whether a finding was first detected by deterministic analysis or by a model."""

    DETERMINISTIC = "deterministic"
    LLM = "llm"


class EgressOutcome(StrEnum):
    """Outcome recorded by an egress ledger entry."""

    SENT = "sent"
    BLOCKED = "blocked"
    COMPLETED = "completed"
    FAILED = "failed"
    NOT_SENT_DRY_RUN = "not_sent_dry_run"


class TrustTier(StrEnum):
    """How far a provider sits from the client environment."""

    LOCAL = "local"
    PRIVATE = "private"
    PUBLIC = "public"

    @property
    def exposure(self) -> int:
        """0 for local, 1 for private, 2 for public."""
        return {"local": 0, "private": 1, "public": 2}[self.value]
