"""What becomes of a finding: monitored, commented on or blocking, and the team's decisions on it.

Owning epic: E03 (rules) and E32 (team decisions). See ADR-0047.

``FindingGate`` is written by the ``rate`` stage and read by everything that counts or publishes
findings: the exit code, the GitHub integration, the hooks of coding assistants, the reports and
the dashboard. ``TeamDecision`` is what a reviewer proposed and another person approved. It lowers
the mode of a finding by one step and never removes it. Both hold names of people, of files and of
functions, so they are client data and the LLM layer may not import them (I2).
"""

from datetime import date, datetime
from enum import StrEnum
from typing import Annotated, ClassVar, Final, Literal, Self

from pydantic import Field, StringConstraints, model_validator

from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.fingerprint import FINGERPRINT_PATTERN
from codekavach.core.models.paths import RepoPath
from codekavach.core.models.timeutil import UtcDatetime

MAX_DECISION_DAYS: Final = 180
"""Longest time from its approval that a team decision may last."""


class FindingMode(StrEnum):
    """What a finding does, from the mildest to the strictest."""

    MONITOR = "monitor"  # listed in the reports only
    COMMENT = "comment"  # also shown at the pull request
    BLOCK = "block"  # also fails the gate

    @property
    def rank(self) -> int:
        """0 for ``monitor`` to 2 for ``block``."""
        return ("monitor", "comment", "block").index(self.value)

    @property
    def one_step_lower(self) -> "FindingMode":
        """The next milder mode; ``monitor`` stays."""
        return {
            FindingMode.BLOCK: FindingMode.COMMENT,
            FindingMode.COMMENT: FindingMode.MONITOR,
        }.get(self, self)


class DismissalReason(StrEnum):
    """Why a reviewer says that a finding needs no fix."""

    TEST_CODE = "test_code"
    FRAMEWORK_PROTECTS = "framework_protects"
    TRUSTED_INPUT = "trusted_input"
    ACCEPTED_RISK = "accepted_risk"
    WRONG_RULE = "wrong_rule"


REASON_LABELS: Final[dict[DismissalReason, str]] = {
    DismissalReason.TEST_CODE: "Only test code",
    DismissalReason.FRAMEWORK_PROTECTS: "The framework protects it",
    DismissalReason.TRUSTED_INPUT: "The input is trusted",
    DismissalReason.ACCEPTED_RISK: "The risk is accepted",
    DismissalReason.WRONG_RULE: "The rule is wrong here",
}

DecisionKind = Literal["finding", "rule", "sanitiser", "guard"]
DecisionEffect = Literal["lowered", "expired", "refused", "changed"]
MAX_WILDCARDS: Final = 16
Person = Annotated[str, StringConstraints(min_length=1, max_length=200, strip_whitespace=True)]
DecisionId = Annotated[str, StringConstraints(pattern=r"^dec_[0-9A-Za-z]{8,40}$")]


def _check_glob(pattern: str) -> None:
    """Refuse a pattern that could not be matched against paths from the project root."""
    if (
        "\\" in pattern
        or not pattern.isprintable()
        or pattern.startswith("/")
        or pattern[1:2] == ":"
        or ".." in pattern.split("/")
    ):
        raise ValueError("a path pattern is relative to the project root, with / separators")
    if pattern.count("*") + pattern.count("?") > MAX_WILDCARDS:
        raise ValueError(f"a path pattern has at most {MAX_WILDCARDS} wildcards")


class TeamDecision(KavachModel):
    """A decision one person proposed and another approved, with its scope and its end.

    ``finding`` is about one finding, ``rule`` about one rule in the files of a pattern, and
    ``sanitiser`` and ``guard`` say that a function of the project makes a value harmless, or turns
    a caller away. Every scope names one flaw type (``cwe``) and has no effect on another.
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    id: DecisionId
    kind: DecisionKind
    reason: DismissalReason
    cwe: int = Field(ge=1, le=100_000, description="The flaw type it is about.")
    fingerprint: str | None = Field(default=None, pattern=FINGERPRINT_PATTERN)
    rule: str | None = Field(default=None, min_length=1, max_length=256)
    path: str | None = Field(
        default=None,
        min_length=1,
        max_length=512,
        description="Pattern of the files, from the project root.",
    )
    function: str | None = Field(
        default=None,
        min_length=1,
        max_length=256,
        description="The function, or a method as Class.method.",
    )
    function_file: RepoPath | None = Field(
        default=None, description="The file of the project that defines the function."
    )
    author: Person
    approver: Person
    approved_at: UtcDatetime
    expires: date = Field(description="The last day it has an effect.")

    @model_validator(mode="after")
    def _check(self) -> Self:
        needed = {
            "finding": ("fingerprint",),
            "rule": ("rule", "path"),
            "sanitiser": ("function", "function_file"),
            "guard": ("function", "function_file"),
        }[self.kind]
        scope = ("fingerprint", "rule", "path", "function", "function_file")
        given = tuple(name for name in scope if getattr(self, name) is not None)
        if set(given) != set(needed):
            raise ValueError(f"a decision about a {self.kind} names exactly {', '.join(needed)}")
        if self.path is not None:
            _check_glob(self.path)
        if self.author.casefold() == self.approver.casefold():
            raise ValueError("a decision is approved by another person than its author")
        days = (self.expires - self.approved_at.date()).days
        if not 0 <= days <= MAX_DECISION_DAYS:
            raise ValueError(f"a decision ends at most {MAX_DECISION_DAYS} days after its approval")
        return self

    def expired(self, today: date) -> bool:
        """Whether its last day has passed."""
        return today > self.expires

    @property
    def scope(self) -> str:
        """What it covers, in words."""
        flaw = f"for CWE-{self.cwe}"
        if self.kind == "finding":
            return f"this finding, {flaw}"
        if self.kind == "rule":
            return f"rule {self.rule} in {self.path}, {flaw}"
        return f"{self.function} of {self.function_file} as a {self.kind} {flaw}"


class DecisionFile(KavachModel):
    """The approved decisions of one project, as the server exports them."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    schema_version: Literal[1] = 1
    project: str = Field(default="", max_length=200)
    exported_at: datetime | None = None
    decisions: tuple[TeamDecision, ...] = Field(default=(), max_length=10_000)

    @model_validator(mode="after")
    def _ids_once(self) -> Self:
        ids = [decision.id for decision in self.decisions]
        if len(ids) != len(set(ids)):
            raise ValueError("an id appears twice")
        return self


class AppliedDecision(KavachModel):
    """A team decision that covers a finding, whether or not it had an effect."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    id: DecisionId
    kind: DecisionKind
    reason: DismissalReason
    scope: str = Field(max_length=1200)
    author: Person
    approver: Person
    expires: date
    effect: DecisionEffect = Field(
        description=(
            "lowered: the mode is one step milder because of it. expired: its last day has "
            "passed. refused: the policy of the organisation allows no team decisions. changed: "
            "the change under review touches the file of the function it is about."
        )
    )

    @classmethod
    def of(cls, decision: TeamDecision, effect: DecisionEffect) -> "AppliedDecision":
        """What a finding keeps of ``decision``."""
        return cls(
            id=decision.id,
            kind=decision.kind,
            reason=decision.reason,
            scope=decision.scope,
            author=decision.author,
            approver=decision.approver,
            expires=decision.expires,
            effect=effect,
        )

    @property
    def sentence(self) -> str:
        """Who decided what, and what came of it."""
        who = f"{self.author}, approved by {self.approver}"
        what = f"Team decision {self.id} ({REASON_LABELS[self.reason].lower()}; {self.scope}; {who}"
        end = {
            "lowered": f"until {self.expires}) makes the finding one step milder.",
            "expired": f") ended on {self.expires} and has no effect.",
            "refused": ") has no effect: the policy of the organisation allows none.",
            "changed": ") has no effect: this change touches the file of the function.",
        }[self.effect]
        return f"{what}; {end}" if self.effect == "lowered" else f"{what}{end}"


class FindingGate(KavachModel):
    """What a finding does and which rule or decision says so."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    mode: FindingMode
    source: Literal["threshold", "policy", "cli", "env", "user", "project", "untrusted"] = Field(
        description=(
            "Whose rule decided before the team decision: the organisation policy, the command "
            "line, the environment, the user file, or the project file, trusted or not. "
            "threshold: no rule matched, so the severity did."
        )
    )
    rule: str = Field(default="", max_length=300, description="The rule that decided.")
    before: FindingMode | None = Field(
        default=None, description="The mode before a team decision lowered it; null without one."
    )
    decision: AppliedDecision | None = Field(
        default=None, description="The team decision that covers the finding."
    )

    @property
    def sentence(self) -> str:
        """What the finding does, and why, in words."""
        does = {
            FindingMode.MONITOR: "Listed in the reports only",
            FindingMode.COMMENT: "Shown at the pull request, does not fail the gate",
            FindingMode.BLOCK: "Fails the gate",
        }[self.mode]
        owner = {
            "threshold": "because of its severity",
            "policy": "by a rule of the organisation",
            "cli": "by a rule of the command line",
            "env": "by a rule of the environment",
            "user": "by a rule of the user configuration",
            "project": "by a rule of the project",
            "untrusted": "by a rule of the project",
        }[self.source]
        text = f"{does}, {owner}{f' ({self.rule})' if self.rule else ''}."
        return text if self.decision is None else f"{text} {self.decision.sentence}"


__all__ = [
    "MAX_DECISION_DAYS",
    "REASON_LABELS",
    "AppliedDecision",
    "DecisionEffect",
    "DecisionFile",
    "DecisionId",
    "DecisionKind",
    "DismissalReason",
    "FindingGate",
    "FindingMode",
    "TeamDecision",
]
