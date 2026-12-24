"""What a model's verdict may do to a finding: status note, confidence and rank, never removal.

Owning epic: E23 (E23-02), applied by the rate stage of E13 and E29.

``apply_verdict`` is the one place a verdict changes a candidate's standing, and it is built so that
it cannot drop one: it takes a candidate and returns a ``VerdictApplication`` that describes the
change, and it has no way to say "remove". The caller writes the finding from the candidate whatever
the application says. A dismissal (``is_vulnerable`` false) records ``disposition =
"llm_dismissed"``, lowers the confidence, which ranks the finding lower among those of its severity,
and keeps the model's justification. An uncited dismissal of a high-confidence candidate (E24-01)
and an abstention change nothing. The confidence itself comes from ``codekavach.risk.confidence``:
no verdict moves it more than one band from what the deterministic evidence gives, and
``risk.confidence.llm_weight`` sets how much a verdict counts. Only a deterministic check, in the
aggregation layer, may remove a finding (``docs/research/INSIGHTS.md`` section 2.2 rule 3).

``FindingStatus`` is not changed: the lifecycle (E02-16) gives no model a path to
``false_positive``, so ``llm_dismissed`` is a disposition shown beside the status, not a status.
"""

from dataclasses import dataclass
from typing import Final, Literal, Protocol

from codekavach.core.models.candidate import Candidate
from codekavach.core.models.enums import Confidence
from codekavach.risk.confidence import DEFAULT_LLM_WEIGHT, Assessed, compute_confidence

Disposition = Literal["kept", "llm_dismissed", "llm_confirmed", "abstained", "ignored"]
MAX_JUSTIFICATION: Final = 4000


class VerdictLike(Assessed, Protocol):
    """The verdict fields ``apply_verdict`` reads (``LLMVerdict`` and ``RestoredVerdict`` fit)."""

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
    justification: str


def apply_verdict(
    candidate: Candidate,
    verdict: VerdictLike | None,
    *,
    cited: bool,
    requires_citation: bool = True,
    sanitiser_inadequate: bool = False,
    agreement: float = 1.0,
    llm_weight: float = DEFAULT_LLM_WEIGHT,
) -> VerdictApplication:
    """The change ``verdict`` makes to ``candidate``; ``cited`` says a cited line survived.

    ``requires_citation`` (``llm.defence.dismissal_requires_citation``) makes an uncited dismissal
    of a candidate the engine rated high confidence change nothing (E24-01), because a plausible
    rationale is not proof of a false positive. ``agreement`` is the share of the model's answers
    behind the verdict and ``llm_weight`` its weight (``risk.confidence.llm_weight``).
    """
    disposition: Disposition = "kept"
    if verdict is not None:
        if verdict.is_vulnerable is None:
            disposition = "abstained"
        elif verdict.is_vulnerable:
            disposition = "llm_confirmed"
        elif requires_citation and not cited and candidate.engine_confidence is Confidence.HIGH:
            disposition = "ignored"
        else:
            disposition = "llm_dismissed"
    counted = verdict if disposition in {"llm_confirmed", "llm_dismissed"} else None
    return VerdictApplication(
        candidate_id=str(candidate.id),
        disposition=disposition,
        confidence=compute_confidence(
            candidate,
            counted,
            sanitiser_inadequate=sanitiser_inadequate,
            agreement=agreement,
            llm_weight=llm_weight,
        ),
        justification="" if verdict is None else verdict.reasoning[:MAX_JUSTIFICATION],
    )
