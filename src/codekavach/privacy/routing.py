"""Who may see a finding: the default provider, or only the model on the client's own network.

Owning epic: E25. Decision: ADR-0038.

Routing is decided here, in the privacy layer, from the policy decision of the finding and from
nothing a model said. A finding whose level is L0 may be shown to ``llm.local_provider`` and to no
other provider; without one it is withheld. A never-send path is shown to nobody. With
``llm.routing = local_first`` a finding at L1 to L3 is shown to the local model first, and to the
default provider only when the review stage asks for that because the local model did not decide.

Each recipient has its own ``Desk``: its trust tier, its aggregation budget and the record of what
it has been shown. What a model on the client's network reads therefore never counts as disclosed
to a hosted one, and the other way round.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Final

from codekavach.config import Settings
from codekavach.config.models.llm import ProviderSettings, RoutingMode
from codekavach.core.models import CodeSlice, PrivacyLevel
from codekavach.core.models.enums import TrustTier
from codekavach.core.models.verdict import ReviewRoute
from codekavach.privacy.egress.aggregation import AggregationBudget, ExposureAccount
from codekavach.privacy.policy.decision import PolicyDecision
from codekavach.privacy.policy.engine import PolicyEngine
from codekavach.privacy.slicing.index import ParseIndex
from codekavach.privacy.slicing.metrics import ScanDisclosure, function_keys

# The levels at which code is sent, so that a local model may be asked before a hosted one.
_FIRST: Final = frozenset({PrivacyLevel.L1, PrivacyLevel.L2, PrivacyLevel.L3})


def exposure_budget(settings: Settings, provider_id: str) -> AggregationBudget:
    """The ceilings on how much of the repository ``provider_id`` may be shown."""
    egress = settings.privacy.egress
    ceiling = egress.aggregation_budget_pct
    lifetime = egress.lifetime_budget_pct
    return AggregationBudget(
        scan_pct=ceiling,
        engagement_pct=ceiling if lifetime is None else lifetime,
        provider_pct=egress.provider_budget_pct.get(provider_id, 100.0),
        scope=egress.aggregation_scope,
    )


@dataclass(slots=True)
class Desk:
    """One recipient of payloads, and what it has been shown in this scan."""

    provider_id: str
    provider: ProviderSettings
    budget: AggregationBudget
    disclosure: ScanDisclosure
    over_budget: set[str] = field(default_factory=set)
    prepared: int = 0

    @classmethod
    def of(
        cls, provider_id: str, provider: ProviderSettings, settings: Settings, index: ParseIndex
    ) -> Desk:
        """The desk of ``provider`` at the start of a scan."""
        return cls(
            provider_id,
            provider,
            exposure_budget(settings, provider_id),
            ScanDisclosure.for_index(index),
        )

    @property
    def tier(self) -> TrustTier:
        """The trust tier the policy is asked for."""
        return self.provider.effective_trust_tier

    def record(
        self, account: ExposureAccount, scan_id: str, slice_: CodeSlice, index: ParseIndex
    ) -> bool:
        """Count ``slice_`` as shown to this recipient; false, and nothing counted, over budget."""
        shown = function_keys(slice_, index)
        if account.would_exceed(self.budget, scan_id, self.provider_id, slice_, shown):
            return False
        account.record(scan_id, self.provider_id, slice_, shown)
        self.disclosure.record(slice_, index)
        return True


@dataclass(frozen=True, slots=True)
class Routed:
    """Where one finding goes and the decision, with the level, its payload is prepared under."""

    route: ReviewRoute
    decision: PolicyDecision

    @property
    def on_site(self) -> bool:
        """Whether only the client's own model may see it."""
        return self.route == "local"


def route(
    decision: PolicyDecision,
    policy: PolicyEngine,
    settings: Settings,
    *,
    local: Callable[[], PolicyDecision],
) -> Routed:
    """Where a finding with ``decision`` goes; ``local`` decides it for the local trust tier.

    The first route is never changed into a wider one: ``local`` findings cannot be escalated.
    """
    if settings.llm.local_review() is None or decision.never_send:
        return Routed("default", decision)
    if decision.level is PrivacyLevel.L0:
        level = policy.level_on_site(decision)
        if level is None:
            return Routed("default", decision)  # stays at L0: withheld
        return Routed("local", replace(decision, level=level))
    if settings.llm.routing is not RoutingMode.LOCAL_FIRST:
        return Routed("default", decision)
    # One payload for both models: at the stricter of the two levels, so that what the hosted one
    # may be shown later is what the policy allows it.
    here = local()
    level = PrivacyLevel.strictest(decision.level, here.level)
    if here.never_send or level not in _FIRST:
        return Routed("default", decision)
    return Routed("local_first", replace(decision, level=level))
