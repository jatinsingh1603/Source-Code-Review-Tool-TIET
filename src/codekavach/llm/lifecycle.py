"""The request lifecycle around the egress session: cache, budget and retries (E22-03).

Owning epic: E22.

``ManagedSession`` has the ``dispatch`` signature of ``EgressSession`` and wraps one, so the review
flow is unchanged while every request gains:

1. **a cache lookup** (``llm.cache``): an answer stored for the same request (``CacheKey``) is
   returned without egress and without a ledger entry, marked ``from_cache``. The sample index is
   the number of earlier requests for the same task, payload, facts and variant in this scan; a
   context round has a payload of its own and the final request a variant of its own, so none
   shares an answer;
2. **a budget reservation** (``llm.budget``): the worst case of the request is set aside first;
   once a limit would be passed, no request is sent and the dispatch fails with
   ``error_kind = "budget_exhausted"``; deterministic findings are untouched;
3. **retries with backoff** for a transient answer (408, 429, 5xx, 529 included) or a connection
   failure, up to ``llm.max_retries``, honouring ``Retry-After`` (capped) and
   ``x-should-retry: false``. An exhausted quota is not transient. A refusal is not retried (the
   caller sees it in the answer and records it). A request whose signature carries the time is
   signed again for every attempt;
4. **another request** when the answer says this one cannot work as built (``Adjustment``). A 400
   or 422 is answered with a request the model may accept: without the setting it names, with the
   output limit it names, or in the next weaker structured-output mode. When that is refused for
   another reason the change did its part, and one further change is made; the same complaint
   twice ends it. What worked is used for the rest of the scan. A 400 about the material itself (a
   content filter, a prompt that is too long, an answer the vendor could not hold to the schema)
   is never answered with a changed request. An answer cut off at the output limit is asked once
   more with twice the room, if the budget allows. Any other 4xx is final.

An answer that says the model is unknown or not offered is final whatever its status, and so is one
that says the provider does not accept this client or the API key. When no request of the scan has
been answered before, it holds for the whole scan: nothing more is sent.
That, an answer the provider says it stored, and a scan of which no request was answered are kept as
notices for the reader of the scan.

Every request, retried or rebuilt, is a fresh dispatch: the guard evaluates the body again and
issues a new ticket, the ledger records it and the budget is reserved for it.

Only answers that are 2xx and complete are cached. Offline providers are not cached: they already
answer locally.
"""

import math
import random
import threading
import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from http import HTTPStatus
from pathlib import Path
from typing import Any, Final

from codekavach.config.identity import IdentityError
from codekavach.config.models.llm import ProviderSettings
from codekavach.core.log import get_logger
from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.notices import (
    CLIENT_NOT_ACCEPTED,
    KEY_NOT_ACCEPTED,
    MODEL_NOT_AVAILABLE,
    SIGN_IN_FAILED,
    Notice,
    client_not_accepted,
    key_not_accepted,
    model_not_available,
    no_answer,
    response_stored,
    sign_in_failed,
)
from codekavach.core.store.spend import DailySpend
from codekavach.llm.budget import Reservation, ScanBudget, prices_for
from codekavach.llm.cache import CacheKey, ResponseCache, facts_digest
from codekavach.llm.providers.base import (
    Adjustment,
    PreparedRequest,
    ProviderParseError,
    RawResponse,
    Usage,
    account_spent,
    client_refused,
    complaint_of,
    cut_off_at_output_limit,
    extract_content,
    model_unknown,
    rejection_of,
    same_complaint,
    stored_by_provider,
    usage_of,
)
from codekavach.llm.providers.request import estimate_tokens
from codekavach.privacy.egress.session import Dispatch, EgressSession

_log = get_logger("codekavach.llm.lifecycle")

# 529 is what Anthropic answers when it is overloaded or cannot compile a schema right now, also
# through Bedrock and Vertex AI.
TRANSIENT_STATUSES: Final = frozenset({408, 429, 500, 502, 503, 504, 529})
REJECTED_STATUSES: Final = frozenset({400, 422})
TRANSIENT_ERRORS: Final = frozenset({"connect", "timeout", "protocol"})
BUDGET_EXHAUSTED: Final = "budget_exhausted"
MAX_RETRY_AFTER_SECONDS: Final = 60.0
# One refused request is changed at most this often.
MAX_ADJUSTMENTS: Final = 2
# After this many requests of a scan that no change could mend, none is changed any more: the cause
# is not one the adapter can remove, and each attempt would send the payload for nothing.
MAX_FAILED_ADJUSTMENTS: Final = 2
_BACKOFF_BASE: Final = 1.0
_BACKOFF_CAP: Final = 20.0


def retry_after(headers: Mapping[str, str]) -> float | None:
    """The ``Retry-After`` delay in seconds (the delta-seconds form), capped; else ``None``."""
    value = {name.lower(): text for name, text in headers.items()}.get("retry-after")
    if value is None:
        return None
    try:
        seconds = float(value.strip())
    except ValueError:
        return None
    if math.isnan(seconds):
        return None
    return min(max(seconds, 0.0), MAX_RETRY_AFTER_SECONDS)


def _most_output(changes: Sequence[Adjustment]) -> int | None:
    return min((each.most_output for each in changes if each.most_output is not None), default=None)


def _merged(known: Sequence[Adjustment], new: Sequence[Adjustment]) -> tuple[Adjustment, ...]:
    """``known`` and ``new`` in order, each once, as they hold for the other prompts of a scan."""
    return tuple(dict.fromkeys(each.for_other_prompts() for each in (*known, *new)))


class ManagedSession:
    """An ``EgressSession`` with a response cache, a scan budget and retries."""

    def __init__(
        self,
        session: EgressSession,
        *,
        provider_settings: ProviderSettings,
        budget: ScanBudget,
        cache: ResponseCache | None,
        max_retries: int,
        labels: str = "",
        sleep: Callable[[float], object] = time.sleep,
        rng: random.Random | None = None,
        before_send: Callable[[], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        # called before every request, a retry included; raises once the scan is cancelled
        self._before_send = before_send
        self._clock = clock
        self._session = session
        self._kind = provider_settings.kind.value
        self._budget = budget
        self._cache = cache
        self._labels = labels
        self._max_retries = max(0, max_retries)
        self._sleep = sleep
        self._rng = rng if rng is not None else random.Random()  # noqa: S311 - jitter only
        self._lock = threading.Lock()  # dispatch may run on several threads at once
        self._samples: Counter[tuple[str, str, str, str]] = Counter()
        # Answers waiting for the reviewer's output defence before they may be cached.
        self._pending: dict[int, tuple[Dispatch, CacheKey]] = {}
        self._learned: tuple[Adjustment, ...] = ()  # the changes a provider accepted in this scan
        self._failed_adjustments = 0
        self._answered = False  # whether the model has answered any request of this scan
        self._failed: str | None = None  # the provider, once a request failed without a notice
        self._stopped: str | None = None  # why no request of this scan can be answered
        self._notices: dict[str, Notice] = {}
        self.retries = 0
        self.adjusted = 0  # requests rebuilt after the provider refused or cut one off
        self.answer_seconds = 0.0  # the time the answered requests took, each on its own
        self.timed = 0  # how many they were
        self.tokens_estimated = 0  # the input of the answered requests, by their size
        self.tokens_reported = 0  # and as the provider counted it
        self.pace_key = ("", "")  # the provider and the model of those requests

    @classmethod
    def for_settings(
        cls,
        session: EgressSession,
        provider_settings: ProviderSettings,
        *,
        limits: Any,
        cache: ResponseCache | None,
        max_retries: int,
        state_dir: Path | None = None,
        labels: str = "",
        before_send: Callable[[], None] | None = None,
        sleep: Callable[[float], object] = time.sleep,
    ) -> "ManagedSession":
        """A managed session with a fresh budget over ``limits`` (``llm.budget``)."""
        daily = None if state_dir is None else DailySpend(state_dir)
        budget = ScanBudget(limits, prices_for(provider_settings), daily=daily)
        return cls(
            session,
            provider_settings=provider_settings,
            budget=budget,
            cache=cache,
            max_retries=max_retries,
            labels=labels,
            before_send=before_send,
            sleep=sleep,
        )

    @property
    def budget(self) -> ScanBudget:
        """What this scan has spent."""
        return self._budget

    @property
    def notices(self) -> tuple[Notice, ...]:
        """What the reader of the scan must know about the answers, each code once."""
        with self._lock:
            if self._failed is not None and not self._answered and not self._notices:
                return (no_answer(self._failed),)
            return tuple(self._notices.values())

    def _observe(self, request: Any, result: Dispatch) -> None:
        """Take from an answer what the reader must know and what stops further requests."""
        if result.kind not in {"answered", "failed"}:
            return
        status = result.status or 0
        with self._lock:
            if result.kind == "failed":
                self._failed = request.provider
            elif 200 <= status < 300:
                self._answered = True
                if stored_by_provider(result.body):
                    self._note(response_stored(request.provider))
            elif model_unknown(status, result.body):
                self._note(model_not_available(request.provider, request.model))
                self._stop(MODEL_NOT_AVAILABLE)
            elif client_refused(status, result.body):
                self._note(client_not_accepted(request.provider))
                self._stop(CLIENT_NOT_ACCEPTED)
            elif status == HTTPStatus.UNAUTHORIZED:
                self._note(key_not_accepted(request.provider))
                self._stop(KEY_NOT_ACCEPTED)
            else:
                self._failed = request.provider

    def _stop(self, code: str) -> None:
        """No further request, unless one was answered before: then the cause may pass."""
        if self._stopped is None and not self._answered:
            self._stopped = code

    def _note(self, notice: Notice) -> None:
        if notice.code not in self._notices:
            _log.warning("llm_notice", notice=notice.code)
            self._notices[notice.code] = notice

    def _key(self, request: PreparedRequest, task: str, payload: SanitisedPayload) -> CacheKey:
        facts = facts_digest(payload)
        sample_key = (task, payload.payload_hash, facts, request.variant_hash)
        with self._lock:
            sample = self._samples[sample_key]
            self._samples[sample_key] += 1
        return CacheKey(
            kind=self._kind,
            url=request.url,
            model=request.model,
            task=task,
            prompt_version=request.prompt_version,
            prompt_hash=request.prompt_hash,
            payload_hash=payload.payload_hash,
            provider=request.provider,
            facts=facts,
            sample=sample,
            variant=request.variant_hash,
            settings=request.settings_key,
            labels=self._labels,
            schema=request.schema_hash,
            account=request.account,
            scope=self._cache.scope if self._cache is not None else "",
        )

    def _backoff(self, attempt: int, result: Dispatch) -> float:
        hinted = retry_after(result.headers)
        if hinted is not None:
            return hinted
        base = min(_BACKOFF_CAP, _BACKOFF_BASE * (2**attempt))
        return float(base * self._rng.uniform(0.5, 1.5))

    @staticmethod
    def _transient(result: Dispatch) -> bool:
        if result.kind == "failed":
            return result.error_kind in TRANSIENT_ERRORS
        status = result.status or 0
        if result.kind != "answered" or status not in TRANSIENT_STATUSES:
            return False
        headers = {name.lower(): text.strip().lower() for name, text in result.headers.items()}
        if headers.get("x-should-retry") == "false" or account_spent(result.body):
            return False
        return not model_unknown(status, result.body)

    @staticmethod
    def _worst_case(request: Any) -> Reservation:
        """The estimated input and the whole output limit of ``request``."""
        input_tokens = getattr(request, "input_tokens", 0) or estimate_tokens(len(request.body))
        return Reservation(input_tokens, getattr(request, "output_limit", 0))

    @staticmethod
    def _used(need: Reservation, result: Dispatch) -> Usage | None:
        """What the request used: the provider's figures, or an estimate where it gives none."""
        if result.kind not in {"answered", "failed"}:
            return None  # blocked or dry run: nothing was sent
        told = usage_of(result.body)
        answered = result.kind == "answered" and 200 <= (result.status or 0) < 300
        guess = estimate_tokens(len(result.body)) if answered else 0
        return Usage(told.input_tokens or need.input_tokens, told.output_tokens or guess)

    @staticmethod
    def _decoded(request: Any, result: Dispatch) -> Dispatch:
        """``result`` with the envelope the adapter reads, when the answer needs translating."""
        decode = getattr(request, "decode", None)
        if decode is None or result.kind != "answered":
            return result
        raw = decode(RawResponse(result.status or 0, result.body, result.headers))
        return replace(result, status=raw.status, body=raw.body, headers=raw.headers)

    def _send(self, request: Any, *, final: bool = True, **options: Any) -> Dispatch:
        """Dispatch ``request`` with a reservation, retrying a transient failure."""
        offline = options.get("respond") is not None
        need = self._worst_case(request)
        attempt = 0
        while True:
            if self._before_send is not None:
                self._before_send()
            if self._stopped is not None:
                return Dispatch("failed", error_kind=self._stopped)
            if not offline:
                limit = self._budget.reserve(need, final=final)
                if limit is not None:
                    _log.info("llm_budget_refused", limit=limit, task=options.get("task"))
                    return Dispatch("failed", error_kind=BUDGET_EXHAUSTED)
            used: Usage | None = None
            try:
                request = self._authenticated(request)
                started = self._clock()
                result = self._session.dispatch(request, **options)
                if not offline:
                    self._time(result, self._clock() - started, options)
                result = self._decoded(request, result)
                self._count(need, result)
                used = self._used(need, result)
            except IdentityError as error:
                with self._lock:
                    self._note(sign_in_failed(request.provider, str(error)))
                    self._stop(SIGN_IN_FAILED)
                return Dispatch("failed", error_kind=SIGN_IN_FAILED)
            finally:
                if not offline:
                    self._budget.settle(need, used)
            self._observe(request, result)
            if attempt >= self._max_retries or not self._transient(result):
                return result
            delay = self._backoff(attempt, result)
            _log.info(
                "llm_retry",
                attempt=attempt + 1,
                status=result.status,
                error_kind=result.error_kind,
                delay_s=round(delay, 2),
            )
            with self._lock:
                self.retries += 1
            self._sleep(delay)
            attempt += 1

    def _authenticated(self, request: Any) -> Any:
        """``request`` with headers of this moment: the wait before it can outlive a signature.

        Raises:
            IdentityError: the entry signs in to its cloud and that failed.
        """
        sign, renew = getattr(request, "sign", None), getattr(request, "renew", None)
        if sign is not None:
            credential = self._session.credential(request.provider)
            return request if credential is None else replace(request, headers=sign(credential))
        return request if renew is None else replace(request, headers=renew())

    def _time(self, result: Dispatch, seconds: float, options: Mapping[str, Any]) -> None:
        """Count how long an answered request took, for the estimate of the next scan."""
        if result.kind == "answered" and 200 <= (result.status or 0) < 300:
            with self._lock:
                self.answer_seconds += seconds
                self.timed += 1
                self.pace_key = (str(options.get("provider")), str(options.get("model")))

    def _count(self, need: Reservation, result: Dispatch) -> None:
        """Compare the size of an answered request with the tokens the provider counted."""
        if result.kind == "answered" and 200 <= (result.status or 0) < 300:
            told = usage_of(result.body).input_tokens
            if told:
                with self._lock:
                    self.tokens_estimated += need.input_tokens
                    self.tokens_reported += told

    @staticmethod
    def _rebuilt(request: PreparedRequest, change: Adjustment) -> PreparedRequest | None:
        return None if request.adjust is None else request.adjust(change)

    @staticmethod
    def _rejected(result: Dispatch) -> bool:
        """Whether the answer says that the request was built wrongly, as far as one can tell."""
        status = result.status or 0
        return (
            result.kind == "answered"
            and status in REJECTED_STATUSES
            and not model_unknown(status, result.body)
            and complaint_of(status, result.body) is None
        )

    def _without_refused_settings(
        self,
        request: PreparedRequest,
        result: Dispatch,
        known: tuple[Adjustment, ...],
        **options: Any,
    ) -> tuple[PreparedRequest, Dispatch]:
        """After a 400 or 422: the request built differently, when the adapter can.

        ``known`` are the changes of earlier requests that ``request`` already carries.
        """
        changes: list[Adjustment] = []
        while self._rejected(result) and len(changes) < MAX_ADJUSTMENTS:
            with self._lock:
                if self._failed_adjustments >= MAX_FAILED_ADJUSTMENTS:
                    return request, result
            change = rejection_of(result.body)
            other = self._rebuilt(request, change)
            if other is None:
                break
            _log.warning(
                "llm_request_adjusted",
                status=result.status,
                before=request.settings_key,
                after=other.settings_key,
            )
            again = self._send(other, **options)
            changes.append(change)
            with self._lock:
                self.adjusted += 1
            complained = self._rejected(again) and same_complaint(result.body, again.body)
            request, result = other, again
            if complained:
                break  # the change made no difference, so the cause is another one
        if changes:
            with self._lock:
                if result.kind == "answered" and 200 <= (result.status or 0) < 300:
                    self._learned = _merged(known, changes)
                elif self._rejected(result):
                    self._failed_adjustments += 1
        return request, result

    def _with_more_room(
        self, request: PreparedRequest, result: Dispatch, **options: Any
    ) -> Dispatch:
        """After an answer cut off at the output limit: one more try with twice the room."""
        if result.kind != "answered" or not 200 <= (result.status or 0) < 300:
            return result
        if not cut_off_at_output_limit(result.body):
            return result
        other = self._rebuilt(request, Adjustment("truncated"))
        with self._lock:
            most = _most_output(self._learned)
        if other is None or (most is not None and other.output_limit > most):
            return result
        _log.info("llm_answer_cut_off", limit=request.output_limit, next_limit=other.output_limit)
        again = self._send(other, final=False, **options)
        if again.kind != "answered" or not 200 <= (again.status or 0) < 300:
            return result  # no budget or no luck: the caller reports the cut-off answer
        with self._lock:
            self.adjusted += 1
        return again

    def dispatch(
        self,
        request: Any,
        *,
        provider: str,
        model: str,
        task: str,
        payload: SanitisedPayload,
        respond: Callable[[], Any] | None = None,
        static_text: Sequence[str] = (),
        wait_seconds: float = 0.0,
    ) -> Dispatch:
        """Answer from the cache, or reserve budget and dispatch with retries."""
        options: dict[str, Any] = {
            "provider": provider,
            "model": model,
            "task": task,
            "payload": payload,
            "respond": respond,
            "static_text": (*static_text, *getattr(request, "static_text", ())),
            "wait_seconds": wait_seconds,
        }
        if respond is not None or not isinstance(request, PreparedRequest):
            return self._send(request, **options)
        key = None
        if self._cache is not None:
            key = self._key(request, task, payload)
            hit = self._cache.get(key)
            if hit is not None:
                self._budget.count_cache_hit()
                return Dispatch("answered", status=hit.status, body=hit.body, from_cache=True)
        with self._lock:
            learned = self._learned
        for change in learned:
            request = self._rebuilt(request, change) or request
        request, result = self._without_refused_settings(
            request, self._send(request, **options), learned, **options
        )
        result = self._with_more_room(request, result, **options)
        if key is not None and self._cacheable(result):
            with self._lock:
                self._pending[id(result)] = (result, key)
        return result

    def accept(self, result: Dispatch) -> None:
        """Cache ``result`` now that the output defence has passed it.

        ``dispatch`` only holds a cacheable answer back: the canary check depends on the canary
        of this run, so an answer cached before the check could be replayed into a later run
        whose fresh canary it no longer contains. An answer the reviewer rejects is never
        accepted, so it is never cached.
        """
        with self._lock:
            entry = self._pending.pop(id(result), None)
        if entry is None or entry[0] is not result or self._cache is None:
            return
        self._cache.put(entry[1], result.status or 200, result.body)

    @staticmethod
    def _cacheable(result: Dispatch) -> bool:
        if result.kind != "answered" or not 200 <= (result.status or 0) < 300:
            return False
        try:
            extract_content(result.body)
        except ProviderParseError:
            return False
        return True
