"""What a change did and which findings are settled, in words (ADR-0029, ADR-0030).

Owning epic: E30 (report model). The states and decisions are made by the aggregate stage; this
module says them. Every format, the dashboard and the API use the same rows, so a suppression is
never worded in two ways. The words of a justification come from the client's files, are masked like
any other free text, and are part of the report because the reader has to judge them.
"""

from collections import Counter
from collections.abc import Iterable, Mapping
from typing import ClassVar, Final

from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.change import (
    AggregateDecisions,
    ChangeSet,
    DecisionSource,
    DecisionState,
    FindingDecision,
)
from codekavach.core.models.enums import ChangeState
from codekavach.core.models.finding import Finding
from codekavach.core.models.gate import FindingGate
from codekavach.report.model.masking import mask_text

SETTLED_TITLE: Final = "Suppressed and known findings"
SETTLED_NOTE: Final = (
    "A suppressed finding is covered by an entry of the suppressions file or a marker in the code, "
    "a known one by the baseline. Both stay in this report, do not count in the severity gate and "
    "are not reviewed by a model. An entry without effect is listed too: its finding counts."
)
CHANGE_LABELS: Final[Mapping[ChangeState, str]] = {
    ChangeState.INTRODUCED: "Introduced by this change",
    ChangeState.EXPOSED: "Exposed by this change; its own lines did not change",
    ChangeState.EXISTING: "Existed before this change",
    ChangeState.UNKNOWN: "Not compared with the base, so it counts as part of this change",
}
_STATES: Final[Mapping[DecisionState, str]] = {
    "suppressed": "Suppressed",
    "known": "Known",
    "proposed": "No effect: added by this change",
    "refused": "No effect: not allowed",
}
_VERBS: Final[Mapping[DecisionState, str]] = {"suppressed": "Suppressed by", "known": "Known from"}
_SOURCES: Final[Mapping[DecisionSource, str]] = {
    "inline": "marker in the code",
    "file": "suppressions file",
    "baseline": "baseline",
    "operator_baseline": "baseline of the operator",
}


def gate_label(gate: FindingGate | None) -> str | None:
    """What a gate rule or a team decision makes of a finding, in words; None without either.

    The names of people, rules and functions in it are masked like any other free text.
    """
    return mask_text(gate.sentence) if gate else None


class DecisionView(KavachModel):
    """One suppression or baseline entry in words: who, why, until when and where."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    state: DecisionState
    label: str
    in_effect: bool
    source: DecisionSource
    source_label: str
    rule: str = ""
    justification: str = ""
    approved_by: str | None = None
    expires: str | None = None
    place: str = ""
    reason: str | None = None

    @classmethod
    def of(cls, decision: FindingDecision) -> "DecisionView":
        """``decision`` in words."""
        return cls(
            state=decision.state,
            label=_STATES[decision.state],
            in_effect=decision.in_effect,
            source=decision.source,
            source_label=_SOURCES[decision.source],
            rule=decision.rule,
            justification=mask_text(decision.justification),
            approved_by=mask_text(decision.approved_by) if decision.approved_by else None,
            expires=decision.expires.isoformat() if decision.expires else None,
            place=f"{decision.file}:{decision.line}" if decision.line else decision.file,
            reason=decision.reason,
        )

    @property
    def why(self) -> str:
        """The justification; a baseline has none."""
        return self.justification or f"Recorded in the {self.source_label}"

    @property
    def who(self) -> str:
        """Who approved it, as far as the entry says."""
        return self.approved_by or "not stated"

    @property
    def until(self) -> str:
        """The last day it holds."""
        return self.expires or "no end"

    @property
    def sentence(self) -> str:
        """All of it in one line, for formats without a table."""
        verb = _VERBS.get(self.state, "Named, without effect, by")
        place = f" ({self.place})" if self.place else ""
        said = (
            f"{verb} the {self.source_label}{place}. {self.why.rstrip('.')}. "
            f"Approved by: {self.who}. Until: {self.until}."
        )
        return f"{said} Without effect because: {self.reason}." if self.reason else said


class SettledRow(KavachModel):
    """One finding that a suppression or the baseline names."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    report_id: str
    severity: str
    title: str
    location: str
    status: str
    decision: DecisionView


class SettledView(KavachModel):
    """Every finding that a suppression or the baseline names, and every entry that failed."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    rows: tuple[SettledRow, ...] = ()
    problems: tuple[str, ...] = ()
    baseline: str | None = None

    @classmethod
    def of(
        cls, findings: Iterable[tuple[str, Finding]], decisions: AggregateDecisions
    ) -> "SettledView":
        """The rows of ``findings`` (report id and finding), those in effect first."""
        rows = [
            SettledRow(
                report_id=report_id,
                severity=finding.severity.value,
                title=mask_text(finding.title),
                location=(f"{finding.primary_location.path}:{finding.primary_location.start_line}"),
                status=finding.status.value,
                decision=DecisionView.of(finding.decision),
            )
            for report_id, finding in findings
            if finding.decision is not None
        ]
        return cls(
            rows=tuple(sorted(rows, key=lambda row: not row.decision.in_effect)),
            problems=(
                *decisions.problems,
                *(
                    f"The marker at {path}:{line} suppresses nothing: it is not valid, not about "
                    "this rule, or gives no reason."
                    for path, line in decisions.unjustified
                ),
            ),
            baseline=(
                f"The baseline of the operator, {decisions.baseline_file}, was used "
                "(CODEKAVACH_BASELINE)."
                if decisions.baseline_from_operator and decisions.baseline_file
                else None
            ),
        )

    @property
    def shown(self) -> bool:
        """Whether there is anything to say."""
        return bool(self.rows or self.problems or self.baseline)

    def count(self, state: DecisionState) -> int:
        """How many findings have the decision ``state``."""
        return sum(1 for row in self.rows if row.decision.state == state)

    @property
    def sentences(self) -> tuple[str, ...]:
        """The totals, and what the change tried."""
        said: list[str] = []
        suppressed, known = self.count("suppressed"), self.count("known")
        if suppressed or known:
            said.append(
                f"{_findings(suppressed).capitalize()} suppressed and {known or 'none'} known from "
                "the baseline."
            )
        if proposed := self.count("proposed"):
            said.append(
                f"This change tries to suppress {_findings(proposed)}. They still count until the "
                "entry is part of the base."
            )
        if refused := self.count("refused"):
            said.append(
                f"{_findings(refused).capitalize()} would be suppressed by an entry that a rule of "
                "the organisation refuses. They still count."
            )
        if self.baseline:
            said.append(self.baseline)
        return tuple(said)


class ChangeView(KavachModel):
    """What a change scan was compared with, and its findings by what the change did."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    base: str | None = None
    commit: str | None = None
    files_only: bool = False
    introduced: int = 0
    exposed: int = 0
    existing: int = 0
    unknown: int = 0

    @classmethod
    def of(cls, change: ChangeSet, findings: Iterable[Finding]) -> "ChangeView":
        """The view of ``change``; empty for a scan that was compared with nothing."""
        counts = Counter(finding.change for finding in findings)
        return cls(
            base=change.base,
            commit=change.commit,
            files_only=change.files_only,
            introduced=counts[ChangeState.INTRODUCED],
            exposed=counts[ChangeState.EXPOSED],
            existing=counts[ChangeState.EXISTING],
            unknown=counts[ChangeState.UNKNOWN],
        )

    @property
    def asked(self) -> bool:
        """Whether this was the scan of a change."""
        return self.base is not None

    @property
    def sentence(self) -> str:
        """The comparison in words."""
        name = f"{self.base} ({self.commit[:12]})" if self.commit else str(self.base)
        if self.files_only:
            return (
                f"Only the files that changed since {name} were read. What the change does to the "
                "other files was not looked at."
            )
        said = (
            f"Compared with {name}, this change introduced {_findings(self.introduced)} and "
            f"exposed {_findings(self.exposed)} in code it did not touch. "
            f"{_findings(self.existing).capitalize()} existed before."
        )
        if self.unknown:
            said += (
                f" {_findings(self.unknown).capitalize()} could not be compared with the base and "
                "count as part of the change."
            )
        return said


def _findings(count: int) -> str:
    return "one finding" if count == 1 else f"{count or 'no'} findings"


def change_label(state: ChangeState | None) -> str | None:
    """``state`` in words."""
    return None if state is None else CHANGE_LABELS[state]


__all__ = [
    "CHANGE_LABELS",
    "SETTLED_NOTE",
    "SETTLED_TITLE",
    "ChangeView",
    "DecisionView",
    "SettledRow",
    "SettledView",
    "change_label",
]
