"""The context service: a model's request for more code becomes a new sanitised payload (E23-03).

Owning epic: E23, on the resolver of E11 and the pipeline of E13.

The review stage may ask, for one payload, for up to three more pieces of code. It hands the
request to ``ContextService.expand`` as an opaque callable and gets back a new payload or nothing.
Everything between is done here, inside the privacy package:

1. **resolve**: the requested token must occur in the payload the model was shown. Only then is
   the vault asked what it stands for, so a made-up or guessed token never reaches the vault.
2. **policy per file**: the candidate's own index view leaves out every file that is never-send, at
   L0, or under a rule stricter than the level the candidate is sent at (``policy_view``). A file
   pinned to L4 is refused to an L3 candidate; it is never sent at the weaker level.
3. **budget**: the widened slice is measured against the exposure account of the scan, the
   engagement and the provider before anything is built. What does not fit is refused.
4. **the whole pipeline again**: the first slice and the added code are joined
   (``merge_slices``), and the joined slice goes through detection, redaction, pseudonymisation
   and validation from the start. The result is one payload with its own hash and line map; no text
   is ever added to a payload that exists.
5. **mappings, then accounting, then the answer**: the new mappings are in the vault before the
   payload is returned, so the guard's vault scan of the next request knows the new names; the
   disclosure record and the exposure account are updated before the request can be sent.

**Fail closed (I4).** Any failure at any step gives no payload. **Refusals are silent**: the caller
sees ``None``, because "that file may not be sent" says something about the client's policy. The
reasons are logged and counted here, and an ``item.context`` event says how many requests were
answered, never what was asked.

One lock covers a round, because the pseudonym generator, the placeholder numbering and the
exposure account are shared. The order in which reviews ask depends on the network, so a name or a
secret first met in a round is numbered by its own digest and not by its arrival
(``PseudonymGenerator.seal``): the wider payload of a finding does not depend on what other
findings asked for (invariant I5).
"""

import re
import threading
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Protocol

from codekavach.config import Settings
from codekavach.core.log import get_logger
from codekavach.core.models import Candidate, CodeSlice, ContextRequest
from codekavach.core.models.disclosure import DisclosureRows
from codekavach.core.models.enums import PrivacyLevel, TrustTier
from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.models.verdict import MAX_CONTEXT_REQUESTS
from codekavach.core.pipeline.events import Event, ItemContext
from codekavach.privacy.egress.aggregation import ExposureAccount
from codekavach.privacy.levels import plan_for
from codekavach.privacy.policy.engine import PolicyEngine
from codekavach.privacy.protect.values import ValueMatcher
from codekavach.privacy.pseudonymise.generator import PseudonymGenerator
from codekavach.privacy.pseudonymise.mapping import MappingBatch
from codekavach.privacy.routing import Desk
from codekavach.privacy.sanitise import Sanitiser
from codekavach.privacy.slicing.base import SlicingError
from codekavach.privacy.slicing.context import (
    AggregationBudget as ScanCeiling,
)
from codekavach.privacy.slicing.context import (
    ContextRefusal,
    ContextResolver,
    SymbolSource,
)
from codekavach.privacy.slicing.expand import merge_slices
from codekavach.privacy.slicing.index import ParseIndex
from codekavach.privacy.slicing.metrics import function_keys

_log = get_logger("codekavach.privacy.context")
_WRAPPING: Final = "`'\"* \t"
_WORD: Final = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*")
Publish = Callable[[Event], None]


class MappingStore(Protocol):
    """Where the mappings of a new payload go before it may be sent (the vault)."""

    def put(self, batch: MappingBatch) -> None:
        """Store ``batch``; an error means the payload must not be sent."""
        ...


@dataclass(frozen=True, slots=True, repr=False)
class Expansion:
    """A payload a context round produced and the original slice it was built from."""

    payload: SanitisedPayload
    slice_: CodeSlice

    def __repr__(self) -> str:
        return f"Expansion({self.payload.payload_hash[:12]})"


@dataclass(slots=True)
class ContextCounts:
    """What the context rounds of one scan did, for the attestation; counts only."""

    requests: int = 0
    delivered: int = 0
    refused: int = 0


def on_site_rows(desk: Desk, findings: int) -> tuple[tuple[str, str], ...]:
    """What the client's own model was shown, for the attestation; counts only."""
    seen = desk.disclosure
    return (
        ("on_site_findings", str(findings)),
        ("on_site_files", str(seen.files)),
        ("on_site_functions", str(seen.functions)),
        ("on_site_lines", str(seen.union_lines)),
        ("on_site_fraction_pct", f"{seen.repo_pct:.2f}"),
    )


PANEL_ROW: Final = "judge_"
"""How the attestation rows of a provider of ``llm.consensus_models`` begin; its id follows."""


def panel_rows(desk: Desk) -> tuple[tuple[str, str], ...]:
    """What one more judge was shown, for the attestation; counts only."""
    seen, name = desk.disclosure, f"{PANEL_ROW}{desk.provider_id}"
    return (
        (f"{name}_findings", str(desk.prepared)),
        (f"{name}_lines", str(seen.union_lines)),
        (f"{name}_fraction_pct", f"{seen.repo_pct:.2f}"),
    )


def policy_view(
    index: ParseIndex,
    policy: PolicyEngine,
    tier: TrustTier,
    candidate: Candidate,
    level: PrivacyLevel,
    *,
    on_site: bool = False,
) -> ParseIndex:
    """``index`` without the files that may not be sent at ``level`` for ``candidate``.

    The policy of a candidate is folded over its own locations. A taint path, a stub or a context
    round can reach further files, and each has its own policy: one that is never-send or under a
    stricter level than the candidate's is treated as if it could not be read. ``on_site`` is for a
    payload that only the client's own model gets: there a file at L0 has the level of that model.
    """
    known: dict[str, bool] = {}

    def withheld(path: str) -> bool:
        if path not in known:
            decision = policy.resolve_candidate(
                [path],
                tier,
                language=candidate.language.value,
                rule_id=candidate.rule_id,
                cwes=tuple(str(c) for c in candidate.cwe),
            )
            needed = policy.level_on_site(decision) if on_site else decision.level
            known[path] = decision.never_send or needed is None or not level.at_least(needed)
        return known[path]

    return index.withholding(withheld)


class _PayloadSymbols:
    """Resolves the tokens of one payload; anything the payload does not show is unknown."""

    def __init__(
        self, payload: SanitisedPayload, vault: SymbolSource, *, names_retained: bool
    ) -> None:
        self._shown = frozenset(_WORD.findall(payload.text.expose()))
        self._vault = vault
        self._clear = names_retained

    def resolve_symbol(self, pseudonym: str) -> str | None:
        """The real name behind ``pseudonym`` when the payload shows it, else ``None``."""
        name = pseudonym.strip(_WRAPPING).split("(", 1)[0].rsplit(".", 1)[-1]
        if self._clear:  # L1 keeps the client's names: the name is the token
            return name if name in self._shown else None
        token = name.lower().replace("-", "_")
        return self._vault.resolve_symbol(token) if token in self._shown else None


class ContextService:
    """Answers the context requests of one scan.

    Built by the prepare stage, bound to the vault by ``open_review_session`` and read by the
    restore stage.
    """

    def __init__(
        self,
        *,
        settings: Settings,
        index: ParseIndex,
        policy: PolicyEngine,
        tier: TrustTier,
        sanitiser: Sanitiser,
        generator: PseudonymGenerator,
        account: ExposureAccount,
        desk: Desk,
        scan_id: str,
        candidates: Mapping[str, Candidate],
        prepared: Sequence[tuple[SanitisedPayload, CodeSlice]],
        rows: tuple[tuple[str, str], ...] = (),
        protected_values: ValueMatcher | None = None,
        local: Desk | None = None,
        panel: Sequence[Desk] = (),
        on_site: Collection[str] = (),
        first: Collection[str] = (),
        release_limit: int | None = None,
    ) -> None:
        # the default provider, and the client's own model when the settings name one
        self._desk = desk
        self._local = local
        self._panel = {each.provider_id: each for each in panel}  # ``llm.consensus_models``
        self._on_site = frozenset(on_site)  # findings nobody but the local model may see
        self._first = set(first)  # findings the default provider has not been shown yet
        self._release_limit = release_limit
        # what the guard of this scan's requests searches for; None blocks every request
        self.protected_values = protected_values
        self._settings = settings
        self._index = index
        self._policy = policy
        self._tier = tier
        self._sanitiser = sanitiser
        self._generator = generator
        self._account = account
        self._ceiling = ScanCeiling(settings.privacy.egress.aggregation_budget_pct)
        self._scan_id = scan_id
        self._candidates = candidates
        self._rows = rows
        self._lock = threading.Lock()
        self._slices = {(str(p.candidate_id), p.payload_hash): s for p, s in prepared}
        self._views: dict[str, ParseIndex] = {}
        self._made: list[Expansion] = []
        self.counts = ContextCounts()

    def __repr__(self) -> str:
        return f"ContextService({len(self._made)} expansions)"

    @property
    def expansions(self) -> tuple[Expansion, ...]:
        """Every payload the context rounds produced, in order."""
        return tuple(self._made)

    def disclosure_rows(self) -> DisclosureRows:
        """The disclosure figures of the scan with its context rounds counted.

        The rows the prepare stage recorded, with every figure a context round can move replaced
        by its value now.
        """
        with self._lock:
            now = dict(self._desk.disclosure.as_attestation_rows())
            now.update(self._account.attestation_rows(self._desk.provider_id, self._scan_id))
            if self._local is not None:
                now.update(on_site_rows(self._local, len(self._on_site)))
            for each in self._panel.values():
                now.update(panel_rows(each))
            now["context_requests"] = str(self.counts.requests)
            now["context_requests_refused"] = str(self.counts.refused)
        kept = [(name, now.pop(name, value)) for name, value in self._rows]
        return DisclosureRows(rows=(*kept, *now.items()))

    def _of(self, *, local: bool, judge: str | None = None) -> Desk:
        if judge is not None:
            return self._panel[judge]
        if not local:
            return self._desk
        if self._local is None:
            raise RuntimeError("the scan has no local model")
        return self._local

    def release(self, payload: SanitisedPayload) -> SanitisedPayload | None:
        """``payload``, when the default provider may now be shown what the local model saw first.

        ``None`` for a finding that must stay, and when a budget or the review limit has no room.
        What is released is counted as shown to the default provider before it can be sent.
        """
        key = str(payload.candidate_id)
        with self._lock:
            if key not in self._first or key in self._on_site:
                return None
            slice_ = self._slices.get((key, payload.payload_hash))
            full = self._release_limit is not None and self._desk.prepared >= self._release_limit
            if slice_ is None or full:
                return None
            if not self._desk.record(self._account, self._scan_id, slice_, self._index):
                _log.info("finding_not_released", reason="aggregation_budget")
                return None
            self._account.save()
            self._first.discard(key)
            self._desk.prepared += 1
        return payload

    def share(self, payload: SanitisedPayload, judge: str) -> SanitisedPayload | None:
        """``payload``, counted as shown to ``judge``, one more provider that judges findings.

        ``None`` for a finding that must stay or that the default provider may not see yet, and
        when the exposure budget of ``judge`` has no room.
        """
        key = str(payload.candidate_id)
        with self._lock:
            slice_ = self._slices.get((key, payload.payload_hash))
            if key in self._first or key in self._on_site or slice_ is None:
                return None
            desk = self._panel[judge]
            plan = plan_for(payload.level)
            if plan.sends_code and not desk.record(
                self._account, self._scan_id, slice_, self._index
            ):
                _log.info("finding_not_shared", reason="aggregation_budget")
                return None
            self._account.save()
            desk.prepared += 1
        return payload

    def expand(
        self,
        payload: SanitisedPayload,
        requests: tuple[ContextRequest, ...],
        *,
        store: MappingStore,
        symbols: SymbolSource,
        publish: Publish | None = None,
        stage: str = "llm-review",
        local: bool = False,
        judge: str | None = None,
    ) -> SanitisedPayload | None:
        """A payload holding ``payload``'s slice and the requested code, or ``None``.

        ``None`` for every refusal and for every failure; the reason stays in this package.
        ``local`` says that the client's own model is asking, ``judge`` that one more provider is.
        """
        desk = self._of(local=local, judge=judge)
        asked = requests[:MAX_CONTEXT_REQUESTS]
        with self._lock:
            made: Expansion | None = None
            added = 0
            try:
                made, added = self._expand(payload, asked, store, symbols, desk)
            except Exception as error:  # noqa: BLE001 - fail closed; the text may quote code
                _log.warning("context_round_failed", error_type=type(error).__name__)
                made, added = None, 0
            self.counts.requests += len(asked)
            self.counts.delivered += added
            self.counts.refused += len(asked) - added
            if made is not None:
                self._made.append(made)
                key = (str(made.payload.candidate_id), made.payload.payload_hash)
                self._slices[key] = made.slice_
            round_number = desk.disclosure.rounds_used(str(payload.candidate_id))
        if publish is not None:
            publish(
                ItemContext(
                    scan_id=self._scan_id,
                    stage=stage,
                    item_id=str(payload.candidate_id),
                    round=round_number,
                    outcome="expanded" if made is not None else "refused",
                    delivered=added,
                    refused=len(asked) - added,
                )
            )
        return None if made is None else made.payload

    # ------------------------------------------------------------------ internals

    def _expand(
        self,
        payload: SanitisedPayload,
        requests: tuple[ContextRequest, ...],
        store: MappingStore,
        symbols: SymbolSource,
        desk: Desk,
    ) -> tuple[Expansion | None, int]:
        """The expansion and how many of ``requests`` it answers (called under the lock)."""
        plan = plan_for(payload.level)
        if not plan.sends_code:
            return None, 0  # L4 states facts and L0 sends nothing: neither may be widened
        key = str(payload.candidate_id)
        if desk is not self._local and (key in self._on_site or key in self._first):
            return None, 0  # the default provider was never shown it, so it cannot ask for more
        candidate = self._candidates[key]
        base = self._slices[key, payload.payload_hash]
        if payload.structured:
            return None, 0  # a configuration file calls no function that could be shown
        view = self._view(candidate, payload.level)
        resolver = ContextResolver(
            candidate=candidate, index=view, disclosure=desk.disclosure, settings=self._settings
        )
        shown = _PayloadSymbols(payload, symbols, names_retained=plan.names_retained)
        wider, added = base, 0
        for request in requests:
            found = resolver.cut(request, vault=shown, budget=self._ceiling).slice
            joined = None if found is None else self._join(candidate, wider, found, view, desk)
            if joined is not None:
                wider, added = joined, added + 1
        if added == 0:
            return None, 0
        made, batch = self._sanitiser.run(
            candidate, wider, payload.level, generator=self._generator
        )
        limit = self._settings.llm.defence.max_payload_lines
        if made.text.line_count > limit:
            _log.info("context_request", outcome="too_long")
            return None, 0
        store.put(batch)
        self._account.record(
            self._scan_id, desk.provider_id, wider, function_keys(wider, self._index)
        )
        self._account.save()
        desk.disclosure.record(wider, self._index, expansion=True, added=added)
        return Expansion(made, wider), added

    def _view(self, candidate: Candidate, level: PrivacyLevel) -> ParseIndex:
        key = str(candidate.id)
        if key not in self._views:
            self._views[key] = policy_view(
                self._index,
                self._policy,
                self._tier,
                candidate,
                level,
                on_site=key in self._on_site,
            )
        return self._views[key]

    def _join(
        self,
        candidate: Candidate,
        wider: CodeSlice,
        found: CodeSlice,
        view: ParseIndex,
        desk: Desk,
    ) -> CodeSlice | None:
        """``wider`` with ``found``, or ``None`` when it adds nothing, breaks or costs too much."""
        try:
            joined = merge_slices(candidate, wider, (found,), view)
        except SlicingError:
            refusal: str = ContextRefusal.NOT_SLICEABLE.value
        else:
            if joined.segments == wider.segments:
                refusal = "already_shown"
            elif self._account.would_exceed(
                desk.budget,
                self._scan_id,
                desk.provider_id,
                joined,
                function_keys(joined, self._index),
            ):
                refusal = ContextRefusal.BUDGET_EXHAUSTED.value
            else:
                return joined
        _log.info("context_request", outcome=refusal)
        return None
