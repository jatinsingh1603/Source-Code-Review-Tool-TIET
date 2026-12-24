"""``LlmReviewStage``: from sanitised payloads to raw verdicts (E13-02).

Owning epic: E13. MVP; extended by E22 (hosted providers, budgets, caching) and E25 (context
rounds, consensus).

One candidate per request. For each payload the stage renders the triage task (or, in the
combined review mode, the ``review`` task that also returns impact and remediation, see
``LLMSettings.combined_review``), lets the provider prepare the request, and hands it to the
``EgressSession``, which runs the guard, writes the ledger and sends. Payloads are reviewed in the
order privacy-prepare published them (most severe first), and an ``item.reviewed`` event is
published as each verdict lands, so a live view can show critical verdicts first. The stage reads
``payloads.sanitised`` only (invariant I2): it never receives a slice, a candidate or a vault, and
the session is the one object that sees payload text. ``payloads.hints`` beside it says how much
review a candidate is worth (the engine's severity, whether a taint path is complete); it decides
the number of requests and never reaches a prompt.

Several candidates are reviewed at once where the provider allows it (``concurrency``): each
request passes the guard and gets its ledger entries under the session's lock, the verdicts are
published in review order whatever order the answers come in, and after a cancellation no further
request is started, so what is still running is at most one request per worker.

``discovery.payloads`` holds the functions no rule flagged (issue 247). They are asked about after
every candidate, and what the model suggests goes to ``discovery.raw``, never to ``verdicts.raw``.

``authz.payloads`` holds one table of stand-ins per router with routes whose guard is unclear (E17).
They are asked about last of all, and the answers go to ``authz.raw``.

**Fail closed (I4).** A request the guard blocks, a transport failure and an answer that is not a
schema-valid verdict each fail that candidate (``fail_item``) and publish no verdict for it; the
other candidates go on. ``llm.enabled = false`` publishes an empty list and opens nothing. With
``no_send`` every check runs and a ``not_sent_dry_run`` entry is written, and no verdict exists.
"""

import importlib
import math
import os
import queue
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import AbstractContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import Final, cast

from pydantic import BaseModel

from codekavach.config import Settings
from codekavach.config.models.llm import (
    MAX_CONCURRENCY,
    LLMSettings,
    ProviderSettings,
    VerifyMode,
)
from codekavach.core.log import get_logger
from codekavach.core.models.access import RouteAnswer
from codekavach.core.models.enums import TrustTier
from codekavach.core.models.ids import CandidateId
from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.models.verdict import CandidateVerdict, DiscoveryAnswer, ReviewHint
from codekavach.core.notices import ANSWERS_REUSED, answers_reused
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import ConsentDecision, RunContext
from codekavach.core.pipeline.events import ItemReviewed, LlmEstimated
from codekavach.core.pipeline.items import (
    EGRESS_BLOCKED,
    ITEM_EXCEPTION,
    LLM_OUTPUT_INVALID,
    guard_extra,
    guard_item,
)
from codekavach.core.pipeline.stage import StageCategory
from codekavach.core.store.admin import ANSWERS_DIR
from codekavach.core.store.base import ArtefactTypeError
from codekavach.core.store.usage import (
    add_notices,
    read_pace,
    read_token_ratio,
    read_usage,
    record_pace,
    record_token_ratio,
    replace_notice,
    write_usage,
)
from codekavach.llm.cache import ResponseCache
from codekavach.llm.defence.output import (
    OutputRejected,
    check_text,
    clean_prose,
    prompt_shingles,
)
from codekavach.llm.lifecycle import BUDGET_EXHAUSTED, ManagedSession
from codekavach.llm.preflight import preflight
from codekavach.llm.providers.base import (
    OfflineProvider,
    PromptTooLarge,
    ProviderError,
    ProviderRefused,
    ProviderTruncated,
    RawResponse,
)
from codekavach.llm.providers.factory import build_provider
from codekavach.llm.review import (
    CHECKS,
    OVER_BUDGET,
    PROMPT_TOO_LARGE,
    TRUNCATED,
    ContextExpander,
    Discovery,
    Outcome,
    ReviewCounts,
    ReviewDefence,
    Reviewer,
    TaskQuota,
    answer_text,
    strings_of,
    task_shares,
)
from codekavach.llm.routing import split, undecided
from codekavach.llm.schema.summarise import SummaryFacts
from codekavach.llm.schema.tasks import SummariseAnswer
from codekavach.llm.tasks import build_task
from codekavach.privacy.egress.facts_payload import FactLineRejectedError, facts_payload
from codekavach.privacy.egress.session import EgressSession

_log = get_logger("codekavach.llm.stages")
SESSION_FACTORY = ("codekavach.privacy.stages", "open_egress_session")
REVIEW_FACTORY = ("codekavach.privacy.stages", "open_review_session")
MAX_TIMEOUT_SECONDS: Final = 3600


def request_timeout(settings: Settings, provider: ProviderSettings) -> Settings:
    """``settings`` with the provider's ``options.timeout_seconds`` as ``llm.timeout_seconds``.

    For a serial gateway that keeps working on a request the client gave up on, abandoning a
    long answer only queues the retry behind it; such a provider asks for a longer timeout. The
    option can only raise the configured timeout (capped at one hour), never lower it.
    """
    raw = provider.options.get("timeout_seconds")
    if not isinstance(raw, int) or isinstance(raw, bool):
        return settings
    wanted = min(max(raw, settings.llm.timeout_seconds), MAX_TIMEOUT_SECONDS)
    if wanted == settings.llm.timeout_seconds:
        return settings
    llm = settings.llm.model_copy(update={"timeout_seconds": wanted})
    return settings.model_copy(update={"llm": llm})


def _cache_state(enabled: bool, *, no_send: bool, fresh_names: bool) -> str:
    """The verdict cache as the run summary states it."""
    if not enabled:
        return "off"
    if fresh_names:
        return "off: link mode per_request"
    return "off: nothing sent" if no_send else "on"


def _open_session(
    ctx: RunContext, settings: Settings | None = None, *, local: bool = False
) -> AbstractContextManager[tuple[EgressSession, ContextExpander]]:
    """The egress session and the context expander of this scan, built by the privacy package.

    Named and imported at run time, not at import time: the LLM layer may not import the vault,
    even through another module (I3), and what it receives cannot read a mapping record: a session
    that sends sanitised payloads, and a callable from a payload to a wider payload. A factory that
    does not exist is an error here, never a review without a context loop.
    """
    module, attribute = REVIEW_FACTORY
    factory: Callable[..., AbstractContextManager[tuple[EgressSession, ContextExpander]]] = getattr(
        importlib.import_module(module), attribute
    )
    if ctx.state_dir is None:
        raise RuntimeError("llm-review needs the state directory of the ledger")
    return factory(
        settings=settings or ctx.config,
        state_dir=ctx.state_dir,
        scan_id=ctx.scan_id,
        consent=ctx.consent,
        dry_run=ctx.no_send,
        publish=ctx.events.publish,
        stage=ctx.stage or LlmReviewStage.name,
        project_root=ctx.project_root,
        **({"local": True} if local else {}),
    )


def _label_tier(settings: Settings) -> TrustTier:
    """Whose placeholders every payload of a scan has: they are made once, for both models."""
    return settings.llm.selected_provider()[1].effective_trust_tier


LLM_REQUEST_FAILED = "llm_request_failed"
LLM_LOCAL_UNAVAILABLE = "llm_local_unavailable"  # the client's own model; asked nowhere else
NOT_RELEASED = "not_released"  # the privacy layer had no room to show it to a second provider
LLM_REFUSED = "llm_refused"  # the model declined; recorded, never retried (E22-03)
LLM_DEFENCE_HALTED = "llm_defence_halted"  # a canary leaked; no further calls (E24-01)
LLM_PAYLOAD_TOO_LONG = "llm_payload_too_long"  # over llm.defence.max_payload_lines; not sent
LLM_BUDGET_EXHAUSTED = "llm_budget_exhausted"  # a limit of llm.budget was reached; not sent
LLM_OUTPUT_TRUNCATED = "llm_output_truncated"  # cut off at the output limit, also with more room
LLM_PROMPT_TOO_LARGE = "llm_prompt_too_large"  # over the model's context window

_FAILURE_CODES: Final = {
    OVER_BUDGET: LLM_BUDGET_EXHAUSTED,
    TRUNCATED: LLM_OUTPUT_TRUNCATED,
    PROMPT_TOO_LARGE: LLM_PROMPT_TOO_LARGE,
    "halted": LLM_DEFENCE_HALTED,
    "too_long": LLM_PAYLOAD_TOO_LONG,
    "blocked": EGRESS_BLOCKED,
    "failed": LLM_REQUEST_FAILED,
    "refused": LLM_REFUSED,
    "invalid": LLM_OUTPUT_INVALID,
}


def _write_usage(
    state_dir: Path,
    scan_id: str,
    usage: dict[str, object],
    managed: ManagedSession,
    *,
    review: bool = True,
) -> None:
    """Keep the scan's request, token and cache-hit counts, its pace and its notices (E22-03)."""
    try:
        write_usage(state_dir, scan_id, usage)
        hits, sent = managed.budget.cache_hits, managed.budget.requests
        replace_notice(
            state_dir, scan_id, ANSWERS_REUSED, answers_reused(hits, sent) if hits else None
        )
    except Exception as error:  # noqa: BLE001 - the summary line is a convenience, not a result
        _log.info("llm_usage_not_written", error_type=type(error).__name__)
    _keep_notices(state_dir, scan_id, managed, review=review)


def _keep_notices(
    state_dir: Path, scan_id: str, managed: ManagedSession, *, review: bool = True
) -> None:
    """Keep what the reader must know about a provider's answers, and how long they took.

    The pace and the token count of a ``review`` are kept for the next estimate; the one request
    of the summary says little about them.
    """
    try:
        add_notices(state_dir, scan_id, managed.notices)
        if review and managed.timed:
            record_pace(state_dir, *managed.pace_key, managed.answer_seconds / managed.timed)
        if review and managed.tokens_reported:
            ratio = managed.tokens_reported / managed.tokens_estimated
            record_token_ratio(state_dir, *managed.pace_key, ratio)
    except Exception as error:  # noqa: BLE001 - the summary line is a convenience, not a result
        _log.info("llm_usage_not_written", error_type=type(error).__name__)


def _separate_cache(provider: object, egress: EgressSession) -> None:
    """Give an adapter that can use one this scan's salt for the server's prefix cache."""
    separate = getattr(provider, "separate_cache", None)
    if callable(separate):
        separate(egress.prefix_cache_salt())


def seconds_per_request(
    state_dir: Path | None, provider_id: str, provider: ProviderSettings, model: str
) -> float | None:
    """How long one request takes: as the last scan here measured it, else as the entry says it."""
    measured = None if state_dir is None else read_pace(state_dir, provider_id, model)
    stated = provider.options.get("seconds_per_request")
    return measured or (float(stated) if stated is not None else None)


def _announce_estimate(  # noqa: PLR0917 - what one line of the estimate is made of
    ctx: RunContext,
    provider: ProviderSettings,
    payloads: Sequence[SanitisedPayload],
    discovery: Sequence[SanitisedPayload] = (),
    routes: Sequence[SanitisedPayload] = (),
    pace: float | None = None,
    workers: int = 1,
    token_ratio: float | None = None,
) -> dict[str, object]:
    """Log and publish what the review is expected to use, before anything is sent."""
    planned = preflight(payloads, ctx.config, provider, discovery, routes, token_ratio=token_ratio)
    estimate = planned.estimate
    cost = estimate.cost_usd
    at_once = max(1, min(workers, len(payloads) or len(discovery)))
    seconds = None if pace is None else math.ceil(estimate.requests * pace / at_once)
    figures: dict[str, object] = {
        "requests": estimate.requests,
        "input_tokens": estimate.input_tokens,
        "output_tokens": estimate.output_tokens,
        "cost_usd": None if cost is None else round(cost, 6),
        "seconds": seconds,
        "input_basis": estimate.input_basis,
        "at_once": at_once,
        "limit": planned.limit,
    }
    _log.info("llm_preflight_estimate", summary=estimate.describe(), **figures)
    if ctx.stage is not None:
        ctx.events.publish(
            LlmEstimated(
                scan_id=ctx.scan_id,
                stage=ctx.stage,
                candidates=len(payloads),
                functions=len(discovery),
                requests=estimate.requests,
                input_tokens=estimate.input_tokens,
                output_tokens=estimate.output_tokens,
                cost_microusd=None if cost is None else round(cost * 1_000_000),
                seconds=seconds,
                input_basis=estimate.input_basis,
                limit=planned.limit,
            )
        )
    return figures


def _read[Model: BaseModel](ctx: RunContext, key: str, model: type[Model]) -> list[Model]:
    """The models under ``key``, whether stored or held transiently."""
    try:
        return ctx.artefacts.get_list(key, model)
    except ArtefactTypeError:
        value = ctx.artefacts.get_object(key)
        if isinstance(value, (list, tuple)) and all(isinstance(item, model) for item in value):
            return list(value)
        raise


def _hints(ctx: RunContext) -> dict[str, ReviewHint]:
    """How much review each candidate is worth, as the privacy layer recorded it."""
    if not ctx.artefacts.has(keys.REVIEW_HINTS):
        return {}
    found = ctx.artefacts.get_list(keys.REVIEW_HINTS, ReviewHint)
    return {str(hint.candidate_id): hint for hint in found}


CONCURRENCY_VARIABLE = "CODEKAVACH_LLM_CONCURRENCY"


def _verdict_token(outcome: Outcome) -> str:
    value = outcome.decision
    return "undecided" if value is None else ("vulnerable" if value else "not_vulnerable")


def _announce(ctx: RunContext, item: str, outcome: Outcome, done: int, total: int) -> None:
    """Publish ``item.reviewed`` for a verdict that landed (tokens only, no model text)."""
    if outcome.verdict is None or ctx.stage is None:
        return
    ctx.events.publish(
        ItemReviewed(
            scan_id=ctx.scan_id,
            stage=ctx.stage,
            item_id=item,
            verdict=_verdict_token(outcome),
            confidence=outcome.verdict.confidence.value,
            current=done,
            total=total,
        )
    )


def concurrency(provider: ProviderSettings, *, offline: bool) -> int:
    """How many candidates are reviewed at once (E22-03).

    ``CODEKAVACH_LLM_CONCURRENCY`` wins when it is a number, then ``LLMSettings.concurrency``: the
    provider's ``options.concurrency``, else three for a command provider and one for any other.
    Offline providers always use one worker, so a mock or replay run stays sequential.
    """
    if offline:
        return 1
    try:
        asked = int(os.environ.get(CONCURRENCY_VARIABLE, ""))
    except ValueError:
        return LLMSettings.concurrency(provider)
    return max(1, min(MAX_CONCURRENCY, asked))


def _discover(
    ctx: RunContext,
    payloads: Sequence[SanitisedPayload],
    pool: Sequence[Reviewer],
    *,
    workers: int,
    check: bool,
) -> list[DiscoveryAnswer]:
    """What the model suggests about the functions no rule flagged, in plan order.

    A look that fails is counted and logged, never recorded as a failed item: every finding keeps
    the evidence it had, and the report says how many functions were looked at.
    """
    if not payloads:
        return []
    reviewers: queue.SimpleQueue[Reviewer] = queue.SimpleQueue()
    for each in pool:
        reviewers.put(each)

    def look(payload: SanitisedPayload) -> Discovery:
        ctx.check_cancelled()
        reviewer = reviewers.get()
        try:
            return reviewer.discover(payload, check=check)
        finally:
            reviewers.put(reviewer)

    answers: list[DiscoveryAnswer] = []
    failures: Counter[str] = Counter()
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="llm-discover") as executor:
        futures = [executor.submit(look, payload) for payload in payloads]
        try:
            for payload, future in zip(payloads, futures, strict=True):
                with guard_extra(lambda: failures.update([ITEM_EXCEPTION])):
                    found = future.result()
                    if found.provenance is None:
                        failures[found.failure or "unknown"] += 1
                        continue
                    answers.append(
                        DiscoveryAnswer(
                            candidate_id=payload.candidate_id,
                            provenance=found.provenance,
                            hotspots=found.hotspots,
                        )
                    )
        finally:
            for future in futures:
                future.cancel()
    _log.info(
        "llm_discovery_done",
        functions=len(payloads),
        answered=len(answers),
        issues=sum(len(each.hotspots) for each in answers),
        failures=dict(failures),
    )
    return answers


def _routes(
    ctx: RunContext, payloads: Sequence[SanitisedPayload], reviewer: Reviewer
) -> list[RouteAnswer]:
    """What the model suspects about the unclear routes of each router, one request each (E17).

    A failure is counted and logged: no finding and no row of the access-control map depends on it.
    """
    answers: list[RouteAnswer] = []
    failures: Counter[str] = Counter()
    for payload in payloads:
        ctx.check_cancelled()
        with guard_extra(lambda: failures.update([ITEM_EXCEPTION])):
            found = reviewer.routes(payload)
            if found.provenance is None:
                failures[found.failure or "unknown"] += 1
                continue
            answers.append(
                RouteAnswer(
                    candidate_id=payload.candidate_id,
                    provenance=found.provenance,
                    suggestions=found.suggestions,
                )
            )
    if payloads:
        _log.info(
            "llm_routes_done",
            routers=len(payloads),
            answered=len(answers),
            suggestions=sum(len(each.suggestions) for each in answers),
            failures=dict(failures),
        )
    return answers


class LlmReviewStage:
    """Asks the selected provider for a triage verdict on every payload."""

    name = "llm-review"
    version = "1"
    requires = frozenset({keys.PAYLOADS_SANITISED})
    optional_requires = frozenset({keys.REVIEW_HINTS, keys.DISCOVERY_PAYLOADS, keys.AUTHZ_PAYLOADS})
    provides = frozenset({keys.VERDICTS_RAW, keys.DISCOVERY_RAW, keys.AUTHZ_RAW})
    category = StageCategory.LLM

    def run(self, ctx: RunContext) -> None:
        """Publish one raw verdict per candidate that was sent, answered and parsed."""
        payloads = _read(ctx, keys.PAYLOADS_SANITISED, SanitisedPayload)
        discovery = (
            _read(ctx, keys.DISCOVERY_PAYLOADS, SanitisedPayload)
            if ctx.artefacts.has(keys.DISCOVERY_PAYLOADS)
            else []
        )
        routes = (
            _read(ctx, keys.AUTHZ_PAYLOADS, SanitisedPayload)
            if ctx.artefacts.has(keys.AUTHZ_PAYLOADS)
            else []
        )
        llm = ctx.config.llm
        if not llm.enabled or not (payloads or discovery or routes):
            ctx.artefacts.put(keys.VERDICTS_RAW, [])
            ctx.artefacts.put(keys.DISCOVERY_RAW, [])
            ctx.artefacts.put(keys.AUTHZ_RAW, [])
            return
        if ctx.state_dir is None:
            raise RuntimeError("llm-review needs the state directory of the ledger")
        hints = _hints(ctx)
        sorted_ = split(payloads, hints)
        settled = _Settled(ctx, len(payloads))
        here: _Reviewed | None = None
        # The local model first, to its end: what it settles is not sent, and by the time the
        # default provider is asked nothing of the first answers is left to go with a request.
        if sorted_.local:
            own = llm.local_review()
            if own is None:
                raise RuntimeError("findings are routed to a local model that is not configured")
            here = _review(
                ctx,
                _Recipient(*own, model=None, local=True),
                _Work(sorted_.local),
                hints,
                lambda item, outcome: (
                    None
                    if item in sorted_.may_go_on and undecided(outcome)
                    else settled.take(item, outcome, local=True)
                ),
            )
        first = here.outcomes if here is not None else {}
        again = tuple(
            payload
            for payload in sorted_.local
            if (item := str(payload.candidate_id)) in sorted_.may_go_on
            and item in first
            and undecided(first[item])
        )
        asked = sorted_.default + again

        def settle(item: str, outcome: Outcome) -> None:
            if outcome.verdict is None and item in first:  # what the local model said stands
                settled.take(item, first[item], local=True)
            else:
                settled.take(item, outcome)

        there: _Reviewed | None = None
        if asked or discovery or routes:
            there = _review(
                ctx,
                _Recipient(*llm.selected_provider(), model=llm.model),
                _Work(asked, discovery, routes, frozenset(first)),
                hints,
                settle,
            )
        ctx.emit_progress(len(payloads), len(payloads), "candidates")
        _record_usage(ctx.state_dir, str(ctx.scan_id), here, there)
        ctx.artefacts.put(keys.VERDICTS_RAW, settled.in_order(payloads))
        ctx.artefacts.put(keys.DISCOVERY_RAW, there.suggested if there else [])
        ctx.artefacts.put(keys.AUTHZ_RAW, there.routers if there else [])


@dataclass(frozen=True)
class _Recipient:
    """A provider and how this scan uses it."""

    provider_id: str
    settings: ProviderSettings
    model: str | None  # overrides the entry's own
    local: bool = False  # ``llm.local_provider``


@dataclass(frozen=True)
class _Work:
    """What one provider is asked about, in order."""

    payloads: Sequence[SanitisedPayload]
    discovery: Sequence[SanitisedPayload] = ()
    routes: Sequence[SanitisedPayload] = ()
    # Findings the local model saw first: the privacy layer counts each as disclosed when it lets
    # it go on, and may refuse.
    second: frozenset[str] = frozenset()


@dataclass(frozen=True)
class _Reviewed:
    """What came of asking one provider."""

    outcomes: dict[str, Outcome]
    suggested: list[DiscoveryAnswer]
    routers: list[RouteAnswer]
    usage: dict[str, object]
    managed: ManagedSession


class _Settled:
    """The final answer of each finding, whoever gave it; announced and counted once."""

    def __init__(self, ctx: RunContext, total: int) -> None:
        self._ctx = ctx
        self._total = total
        self._done = 0
        self._verdicts: dict[str, CandidateVerdict] = {}

    def take(self, item: str, outcome: Outcome, *, local: bool = False) -> None:
        """Keep the verdict of ``outcome``, or record why the finding has none."""
        self._done += 1
        if outcome.verdict is not None:
            self._verdicts[item] = CandidateVerdict(
                candidate_id=CandidateId(item),
                verdict=outcome.verdict,
                provenance=outcome.provenance,
                exploit_preconditions=outcome.preconditions,
                discovered=outcome.discovered,
                consensus=outcome.consensus,
            )
            _announce(self._ctx, item, outcome, self._done, self._total)
        elif local and outcome.failure == "failed":
            self._ctx.fail_item(item, LLM_LOCAL_UNAVAILABLE)
        elif (code := _FAILURE_CODES.get(outcome.failure or "")) is not None:
            self._ctx.fail_item(item, code)
        self._ctx.emit_progress(self._done, self._total, "candidates")

    def in_order(self, payloads: Sequence[SanitisedPayload]) -> list[CandidateVerdict]:
        """The verdicts in the order of ``payloads``."""
        found = (self._verdicts.get(str(payload.candidate_id)) for payload in payloads)
        return [verdict for verdict in found if verdict is not None]


def _record_usage(
    state_dir: Path, scan_id: str, here: _Reviewed | None, there: _Reviewed | None
) -> None:
    """Keep the default provider's figures, with those of the local model beside them."""
    main = there or here
    if main is None:
        return
    usage = main.usage if here is None else {**main.usage, "on_site": here.usage}
    _write_usage(state_dir, scan_id, usage, main.managed)
    if here is not None and here is not main:
        _keep_notices(state_dir, scan_id, here.managed)


def _review(  # noqa: PLR0915 - one linear sequence of steps
    ctx: RunContext,
    to: _Recipient,
    work: _Work,
    hints: Mapping[str, ReviewHint],
    settle: Callable[[str, Outcome], None],
) -> _Reviewed:
    """Ask one provider about ``work`` through an egress session of its own.

    ``settle`` is called with each finding's outcome in the order of the payloads.
    """
    if ctx.state_dir is None:
        raise RuntimeError("llm-review needs the state directory of the ledger")
    payloads, provider_settings = work.payloads, to.settings
    provider = build_provider(
        to.provider_id,
        provider_settings,
        model=to.model,
        llm=ctx.config.llm,
        plugins=ctx.config.plugins,
    )
    offline = isinstance(provider, OfflineProvider)
    workers = concurrency(provider_settings, offline=offline)
    estimate = None
    if not offline:
        model = to.model or provider_settings.model or ""
        pace = seconds_per_request(ctx.state_dir, to.provider_id, provider_settings, model)
        ratio = read_token_ratio(ctx.state_dir, to.provider_id, model)
        estimate = _announce_estimate(
            ctx, provider_settings, payloads, work.discovery, work.routes, pace, workers, ratio
        )
    outcomes: dict[str, Outcome] = {}
    configured = request_timeout(ctx.config, provider_settings)
    with _open_session(ctx, configured, local=to.local) as opened:
        egress, expand = opened
        _separate_cache(provider, egress)
        # E22-03: the response cache, the scan budget and retries wrap the egress session
        llm = ctx.config.llm
        # per_request pseudonyms make every payload unique, so a cached verdict never matches
        fresh_names = ctx.config.privacy.pseudonym.link_mode == "per_request"
        if fresh_names and llm.cache:
            _log.info(
                "llm_cache_disabled",
                reason="link_mode_per_request",
                cost="every payload is sent and paid for, even on a rerun of the same scan",
            )
        seal = egress.answer_seal()
        cached = llm.cache and not ctx.no_send and not fresh_names and seal is not None
        managed = ManagedSession.for_settings(
            egress,
            provider_settings,
            limits=llm.budget,
            cache=ResponseCache(ctx.state_dir / ANSWERS_DIR, seal, ttl_days=llm.cache_ttl_days)
            if cached
            else None,
            max_retries=llm.max_retries,
            state_dir=ctx.state_dir,
            labels="coarse"
            if ctx.config.privacy.redact.coarse_for(_label_tier(ctx.config))
            else "exact",
            before_send=ctx.check_cancelled,
            sleep=ctx.cancellation.wait,  # an interrupt ends a pause before a retry
        )
        session = cast("EgressSession", managed)

        combined = llm.combined_review(provider_settings)
        # one defence for every reviewer, so a leaked canary stops all of them (E24-01)
        defence = ReviewDefence(
            canary=llm.defence.canary,
            canary_fail_closed=llm.defence.canary_fail_closed,
            datamark=llm.defence.datamark,
            max_payload_lines=llm.defence.max_payload_lines,
        )

        # E23-02: follow-up tasks share a per-scan quota, so one cannot starve triage
        quota = TaskQuota(task_shares(llm), len(payloads), {CHECKS: llm.discovery_limit})

        def make_reviewer() -> Reviewer:
            return Reviewer(
                provider,
                session,
                tasks=frozenset(task.value for task in llm.tasks) | {"triage"},
                consensus=llm.consensus,
                wait_seconds=float(llm.timeout_seconds),
                build_task=lambda name: build_task(
                    name,
                    version=llm.prompt_version,
                    few_shot_limit=llm.few_shot_examples if llm.few_shot else 0,
                ),
                repair_attempts=llm.max_repair_attempts,
                combined=combined,
                second_look=llm.verify is VerifyMode.AUTO,
                keep_tie=llm.consensus_tie == "keep_candidate",
                defence=defence,
                quota=quota,
                expand=expand,
                max_context_rounds=ctx.config.privacy.slice.max_needs_context_rounds,
            )

        # One reviewer per worker: a reviewer's tasks keep per-call state (the injection
        # report of the last render), so reviewers are never shared between threads.
        reviewers: queue.SimpleQueue[Reviewer] = queue.SimpleQueue()
        pool = [make_reviewer() for _ in range(workers)]
        for each in pool:
            reviewers.put(each)

        def review(payload: SanitisedPayload) -> Outcome:
            ctx.check_cancelled()
            key = str(payload.candidate_id)
            if key in work.second and expand(payload, ()) is None:
                return Outcome(failure=NOT_RELEASED)
            reviewer = reviewers.get()
            try:
                return reviewer.review(payload, hints.get(key))
            finally:
                reviewers.put(reviewer)

        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="llm-review") as pool_:
            futures = [pool_.submit(review, payload) for payload in payloads]
            try:
                for payload, future in zip(payloads, futures, strict=True):
                    item = str(payload.candidate_id)
                    with guard_item(ctx, item, ITEM_EXCEPTION):
                        outcome = outcomes[item] = future.result()
                        settle(item, outcome)
            finally:
                for future in futures:
                    future.cancel()
        # Last, so that a limit of the budget is met by discovery before it is met by a finding
        suggested = _discover(
            ctx, work.discovery, pool, workers=workers, check=llm.discovery_verify
        )
        routers = _routes(ctx, work.routes, pool[0])
        counts = ReviewCounts()
        for each in pool:
            for name, value in each.counts.as_dict().items():
                setattr(counts, name, getattr(counts, name) + value)
        prompts = {name: value for each in pool for name, value in each.prompts.items()}
    _log.info(
        "llm_review_done",
        provider=provider.id,
        prompts={name: f"{ver}:{digest[:12]}" for name, (ver, digest) in prompts.items()},
        workers=workers,
        mode="combined" if combined else "separate",
        **counts.as_dict(),
        usage=managed.budget.summary(),
        retries=managed.retries,
        adjusted=managed.adjusted,
        cache=_cache_state(llm.cache, no_send=ctx.no_send, fresh_names=fresh_names),
    )
    usage: dict[str, object] = {
        "provider": provider.id,
        "retries": managed.retries,
        "adjusted": managed.adjusted,
        "over_budget": counts.over_budget,
        "follow_ups_over_budget": counts.follow_ups_over_budget,
        "estimate": estimate,
        **managed.budget.summary(),
    }
    return _Reviewed(outcomes, suggested, routers, usage, managed)


SUMMARY_NOT_SENT = "summary_not_sent"  # dry run, or the request was never answered
SUMMARY_LLM_DISABLED = "llm_disabled"


@dataclass(frozen=True)
class SummaryOutcome:
    """What one summarise call came to: an answer, or a closed reason code and no answer.

    ``block_code`` is the guard's own code when the request was blocked; ``ledger_seq`` is the
    ledger entry of the request (sent or blocked), so a reader can find exactly which request
    wrote a model paragraph.
    """

    answer: SummariseAnswer | None
    failure: str | None = None
    block_code: str | None = None
    ledger_seq: int | None = None


def summarise_facts(  # noqa: PLR0911, PLR0912 - one return per outcome of the call
    facts: SummaryFacts,
    *,
    settings: Settings,
    state_dir: Path,
    scan_id: str,
    consent: ConsentDecision | None,
    dry_run: bool = False,
    within_scan: bool = False,
    project_root: Path | None = None,
) -> SummaryOutcome:
    """Ask the selected provider for the executive summary of ``facts`` (E23-02, E30-03).

    The material is the closed lines of ``facts`` and nothing else, wrapped by the privacy layer
    (``facts_payload``) and sent through the egress session of ``scan_id``, so the guard scans the
    final request body and the ledger records a ``sent`` or ``blocked`` entry as for a triage
    call. Used by the report stage of a scan and by ``codekavach report`` on a stored scan, whose
    caller passes the consent it obtained. Every failure is a reason code, never an exception:
    the caller falls back to the template summary.

    ``within_scan`` says the call belongs to the scan that is running: it then counts against what
    the review left of ``llm.budget`` and is added to the scan's usage.
    """
    llm = settings.llm
    if not llm.enabled:
        return SummaryOutcome(None, SUMMARY_LLM_DISABLED)
    try:
        payload = facts_payload(facts.as_lines())
    except FactLineRejectedError as error:
        return SummaryOutcome(None, str(error))
    provider_id, provider_settings = llm.selected_provider()
    provider = build_provider(
        provider_id, provider_settings, model=llm.model, llm=llm, plugins=settings.plugins
    )
    task = build_task("summarise", version=llm.prompt_version)
    shingles = prompt_shingles(task.rubric_text())
    module, attribute = SESSION_FACTORY
    factory: Callable[..., AbstractContextManager[EgressSession]] = getattr(
        importlib.import_module(module), attribute
    )
    session = factory(
        settings=request_timeout(settings, provider_settings),
        state_dir=state_dir,
        scan_id=scan_id,
        consent=consent,
        dry_run=dry_run,
        project_root=project_root,
    )
    with session as egress:
        _separate_cache(provider, egress)
        managed = ManagedSession.for_settings(
            egress,
            provider_settings,
            limits=llm.budget,
            cache=None,
            max_retries=llm.max_retries,
            state_dir=state_dir,
        )
        if within_scan:
            managed.budget.resume(read_usage(state_dir, scan_id))
        try:
            request = provider.prepare(task, payload)
        except PromptTooLarge:
            return SummaryOutcome(None, LLM_PROMPT_TOO_LARGE)
        respond = (
            (lambda r=request: provider.respond(r))
            if isinstance(provider, OfflineProvider)
            else None
        )
        result = cast("EgressSession", managed).dispatch(
            request,
            provider=provider.id,
            model=request.model,
            task="summarise",
            payload=payload,
            respond=respond,
            static_text=task.static_text(payload),
            wait_seconds=float(llm.timeout_seconds),
        )
    if within_scan and not isinstance(provider, OfflineProvider):
        _write_usage(state_dir, scan_id, managed.budget.summary(), managed, review=False)
    if result.error_kind == BUDGET_EXHAUSTED:
        return SummaryOutcome(None, LLM_BUDGET_EXHAUSTED)
    if result.kind == "blocked":
        return SummaryOutcome(None, EGRESS_BLOCKED, result.block_code, result.ledger_seq)
    if result.kind != "answered":
        return SummaryOutcome(None, SUMMARY_NOT_SENT, ledger_seq=result.ledger_seq)
    try:
        answer = task.parse_text(
            answer_text(provider, RawResponse(result.status or 0, result.body))
        )
        for piece in strings_of(answer):
            check_text(piece, shingles=shingles)
    except OutputRejected as rejected:
        return SummaryOutcome(None, rejected.reason, ledger_seq=result.ledger_seq)
    except ProviderTruncated:
        return SummaryOutcome(None, LLM_OUTPUT_TRUNCATED, ledger_seq=result.ledger_seq)
    except ProviderRefused:
        return SummaryOutcome(None, LLM_REFUSED, ledger_seq=result.ledger_seq)
    except PromptTooLarge:
        return SummaryOutcome(None, LLM_PROMPT_TOO_LARGE, ledger_seq=result.ledger_seq)
    except (ProviderError, ValueError):
        return SummaryOutcome(None, LLM_OUTPUT_INVALID, ledger_seq=result.ledger_seq)
    if not isinstance(answer, SummariseAnswer):
        return SummaryOutcome(None, LLM_OUTPUT_INVALID, ledger_seq=result.ledger_seq)
    _log.info("llm_summary_done", provider=provider.id, ledger_seq=result.ledger_seq)
    told = answer.model_copy(
        update={
            "headline": clean_prose(answer.headline),
            "summary": clean_prose(answer.summary),
            "top_risks": tuple(filter(None, map(clean_prose, answer.top_risks))),
            "next_steps": tuple(filter(None, map(clean_prose, answer.next_steps))),
        }
    )
    return SummaryOutcome(told, ledger_seq=result.ledger_seq)
