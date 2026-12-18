"""The L4 payload of one candidate, and the record the restore stage needs (E27-02).

Owning epic: E27.

``build_l4_payload`` wraps the text of ``render_l4_text`` (the rendered facts, the question set and
the question) in a ``SanitisedPayload`` at L4: no slice identifier, no line map, no placeholders,
because no code line leaves. ``FactRecord`` is the trusted-side companion kept for the restore
stage: the bundle the model saw and the raw index of where each fact came from, so a cited fact
identifier can be mapped back to a real file and line.
"""

from typing import ClassVar, Final

from codekavach.core.models import Candidate, PayloadFacts, PrivacyLevel, SanitisedPayload
from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.ids import CandidateIdField
from codekavach.core.models.text import SanitisedText
from codekavach.privacy.ir.questions import QUESTION_SET_VERSION, render_l4_text, select_question
from codekavach.privacy.ir.schema import AbstractionError, FactBundle, FactIndex, FactKind
from codekavach.privacy.ir.vocab import SinkKind
from codekavach.privacy.policy.decision import PolicyDecision

STRATEGY: Final = "abstract_facts"


class FactRecord(KavachModel):
    """The bundle sent for one candidate and the raw index of its facts (trusted side only)."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    candidate_id: CandidateIdField
    bundle: FactBundle
    index: FactIndex

    def __repr__(self) -> str:
        return f"FactRecord({self.candidate_id}, facts={len(self.bundle.facts)})"

    __str__ = __repr__


def build_l4_payload(
    bundle: FactBundle,
    candidate: Candidate,
    decision: PolicyDecision,
    *,
    rule: str = "custom-rule",
    question_set_version: int = QUESTION_SET_VERSION,
) -> SanitisedPayload:
    """The L4 payload of ``candidate``: rendered facts and one question, no code lines.

    ``rule`` is the prompt-safe rule name (``prompt_rule`` of the prepare stage). A decision that
    is not L4, or that withholds the candidate, is refused rather than rendered.

    Raises:
        AbstractionError: the decision is not L4 or is never-send, or the text cannot be proven
            closed.
    """
    if decision.never_send:
        raise AbstractionError("a never-send candidate has no payload at any level")
    if decision.level is not PrivacyLevel.L4:
        raise AbstractionError("an L4 payload is built only for an L4 decision")
    sink = next((fact.value for fact in bundle.facts if fact.kind is FactKind.SINK), None)
    text = render_l4_text(bundle, question_set_version=question_set_version)
    return SanitisedPayload.build(
        candidate_id=candidate.id,
        slice_id=None,
        text=SanitisedText(text),
        level=PrivacyLevel.L4,
        facts=PayloadFacts(
            rule=rule,
            cwe=tuple(candidate.cwe),
            sink_family=sink if sink not in (None, SinkKind.UNKNOWN.value) else None,
            strategy=STRATEGY,
            question=f"{select_question(bundle).family.value}.v{question_set_version}",
        ),
    )
