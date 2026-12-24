"""The path-free record of a policy decision, stored with the scan (E25-03).

A row names the candidate, the effective level, whether the path was withheld, the stable rule key
of the winning contribution and the hash of the policy document. It holds no path, pattern or
language. The row itself stays in the scan's state directory: ``protected`` names the labels the
operator gave to registered code, and only the counts, the levels and the rule key are reported.
"""

from __future__ import annotations

from typing import ClassVar, Literal

from pydantic import Field, field_validator

from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.enums import PrivacyLevel
from codekavach.core.models.ids import CandidateId, CandidateIdField
from codekavach.privacy.policy.engine import RULE_KEY_PATTERN, PolicyDecision

WithheldCode = Literal["policy_never_send", "protected_content", "level_unavailable"]


class PolicyDecisionRow(KavachModel):
    """One candidate's decision, without any path."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    candidate_id: CandidateIdField
    level: PrivacyLevel
    withheld: bool
    rule_key: str
    policy_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    classifications: tuple[str, ...] = ()
    # Why a withheld candidate was withheld, from the closed block-code vocabulary: a never-send
    # path, registered code (``privacy protect``), or a level whose preparer this build does not
    # deliver (L4 fails closed, E25-02).
    block_code: WithheldCode | None = None
    protected: tuple[str, ...] = ()  # the labels of the registered code the candidate touches
    # Shown to ``llm.local_provider`` and to nobody else; ``level`` is then the one it was
    # prepared at, and the policy itself said L0.
    on_site: bool = False

    @field_validator("rule_key")
    @classmethod
    def _path_free(cls, value: str) -> str:
        if not RULE_KEY_PATTERN.match(value):
            raise ValueError("rule_key must match ^[a-z_]+:[A-Za-z0-9_-]{0,64}$")
        return value

    @classmethod
    def of(
        cls,
        candidate_id: CandidateId,
        decision: PolicyDecision,
        *,
        withheld: bool,
        block_code: WithheldCode | None = None,
        on_site: PrivacyLevel | None = None,
    ) -> PolicyDecisionRow:
        """The row of ``decision`` for ``candidate_id``; ``on_site`` is the level it stays at."""
        return cls(
            candidate_id=candidate_id,
            level=on_site or decision.level,
            withheld=withheld,
            rule_key=decision.rule_key,
            policy_hash=decision.policy_hash,
            classifications=decision.classifications,
            block_code=block_code,
            protected=decision.protected_labels,
            on_site=on_site is not None,
        )
