"""What a model's verdict may do to a finding: status note, confidence and rank, never removal.

Owning epic: E23 (E23-02), applied by the rate stage of E13 and E29.

``apply_verdict`` is the one place a verdict changes a candidate's standing, and it is built so
that it cannot drop one: it takes a candidate and returns a ``VerdictApplication`` that describes
the change, and it has no way to say "remove". The caller writes the finding from the candidate
whatever the application says. A dismissal (``is_vulnerable`` false)
records ``disposition = "llm_dismissed"``, lowers the confidence to low so the finding ranks below
every undismissed finding of the same severity, and keeps the model's justification. An uncited
dismissal of a high-confidence candidate (E24-01) and an abstention change nothing. Only
a deterministic check, in the aggregation layer, may remove a finding
(``docs/research/INSIGHTS.md`` section 2.2 rule 3).

``FindingStatus`` is not changed: the lifecycle (E02-16) gives no model a path to
``false_positive``, so ``llm_dismissed`` is a disposition shown beside the status, not a status.
"""

from dataclasses import dataclass
from typing import Final, Literal, Protocol

from codekavach.core.models.candidate import Candidate
from codekavach.core.models.enums import Confidence

Disposition = Literal["kept", "llm_dismissed", "llm_confirmed", "abstained", "ignored"]
MAX_JUSTIFICATION: Final = 4000
DISMISSED_RANK_OFFSET: Final = 1000


class VerdictLike(Protocol):
    """The verdict fields ``apply_verdict`` reads (``LLMVerdict`` and ``RestoredVerdict`` fit)."""

    @property
    def is_vulnerable(self) -> bool | None:
        """The verdict: true, false, or None for an abstention."""
        ...

    @property
    def reasoning(self) -> str:
        """The model's justification, kept with a dismissal."""
        ...


@dataclass(frozen=True, slots=True)
class VerdictApplication:
    """How one verdict changes one candidate's standing; there is no removal field."""

    candidate_id: str
    disposition: Disposition
    confidence: Confidence
    rank_offset: int
    justification: str


def apply_verdict(
    candidate: Candidate,
    verdict: VerdictLike | None,
    *,
    cited: bool,
    requires_citation: bool = True,
) -> VerdictApplication:
    """The change ``verdict`` makes to ``candidate``; ``cited`` says a cited line survived.

    ``requires_citation`` (``llm.defence.dismissal_requires_citation``) makes an uncited dismissal
    of a candidate the engine rated high confidence change nothing (E24-01), because a plausible
    rationale is not proof of a false positive.
    """
    base = candidate.engine_confidence or Confidence.MEDIUM
    identifier = str(candidate.id)
    if verdict is None:
        return VerdictApplication(identifier, "kept", base, 0, "")
    text = verdict.reasoning[:MAX_JUSTIFICATION]
    if verdict.is_vulnerable is None:
        return VerdictApplication(identifier, "abstained", base, 0, text)
    if verdict.is_vulnerable is False:
        if requires_citation and not cited and base is Confidence.HIGH:
            return VerdictApplication(identifier, "ignored", base, 0, text)
        return VerdictApplication(
            identifier, "llm_dismissed", Confidence.LOW, DISMISSED_RANK_OFFSET, text
        )
    return VerdictApplication(identifier, "llm_confirmed", base, 0, text)
