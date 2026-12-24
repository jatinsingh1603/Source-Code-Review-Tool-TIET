"""``EgressSession``: one scan's way from a prepared request to a ledger entry (E13-02).

Owning epic: E12 (used by the llm-review stage of E13). The LLM layer may not import the vault or
the guard's internals (I2, I3), and this module does not either: the vault arrives as a
``VaultOriginals`` that the caller opened and will close. The stage hands each request to this
session and gets back only what it needs: a block code, or the bytes of an answer.

For every request the session does, in this order:

1. ``EgressGuard.evaluate`` on the serialised body with the vault's originals bound to the
   scanners; a refusal is a ``blocked`` ledger entry (the payload is stored with it, so the
   operator sees what was stopped) and the request is not sent;
2. an allowed request in dry-run mode is redeemed, ledgered as ``not_sent_dry_run`` and not sent;
3. an allowed request is ledgered as ``sent`` before anything leaves, then handed to the
   transport (a network provider) or answered locally by the caller's ``respond`` (the mock and
   the replay provider, which have no endpoint); the answer is ledgered as ``completed`` and a
   failure as ``failed``, both pointing back at the ``sent`` entry.

Only ``codekavach.privacy.egress.transport`` opens a connection (I1); this module never imports a
network library. A provider of kind ``cli-bridge`` is not reached over a connection but by running
the operator's command (``codekavach.privacy.egress.command``), after the same guard, ticket and
ledger entry.

**Concurrent dispatch.** ``dispatch`` may be called from several threads (the review stage sends
several candidates at once). The guard evaluation, every ledger append and the transport's ticket
check and redemption run under one lock, so the ledger's hash chain stays a single sequence and
each ticket is redeemed exactly once; only the HTTP exchange itself runs outside the lock.

Any exception here is the caller's to turn into a failed candidate (I4), and no exception message
carries payload text.
"""

import contextlib
import hashlib
import threading
import time
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import TracebackType
from typing import TYPE_CHECKING, Any, Final, Literal, Protocol, Self

from codekavach.config import Settings
from codekavach.config.endpoints import endpoint_problem
from codekavach.config.identity import Credential
from codekavach.config.models.llm import ProviderKind
from codekavach.config.provider_terms import retention_basis
from codekavach.core.log import get_logger
from codekavach.core.models.egress import TokenCounts
from codekavach.core.models.enums import EgressOutcome
from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.models.timeutil import utc_now
from codekavach.core.pipeline.context import ConsentDecision
from codekavach.core.store.layout import StateLayout
from codekavach.privacy.detect.build import DetectorSet
from codekavach.privacy.egress.answers import ANSWERS_KEY_LABEL, AnswerSeal, prefix_cache_salt
from codekavach.privacy.egress.command import CommandRunner
from codekavach.privacy.egress.guard import EgressGuard, ScannerRegistry, VaultOriginals
from codekavach.privacy.egress.ledger import EgressDraft, LedgerWriter, open_writer
from codekavach.privacy.egress.models import (
    EgressBlocked,
    EgressDecision,
    EgressMeta,
    EgressTicket,
)
from codekavach.privacy.egress.scanners import (
    NOTHING_PROTECTED,
    register_default_scanners,
    release,
    warm,
)
from codekavach.privacy.egress.sign_ins import sign_in_log
from codekavach.privacy.egress.transport import (
    DryRunTransport,
    OutboundRequest,
    OutboundResponse,
    Transport,
    TransportError,
)
from codekavach.privacy.protect.values import ValueMatcher
from codekavach.privacy.slicing.metrics import ScanDisclosure

if TYPE_CHECKING:
    from codekavach.privacy.egress.identity import SignIn

_log = get_logger("codekavach.privacy.egress.session")
_BYTES_PER_TOKEN: Final = 4

Kind = Literal["answered", "blocked", "dry_run", "failed"]


class Reply(Protocol):
    """What an offline provider's ``respond`` returns."""

    @property
    def status(self) -> int:
        """The response status."""
        ...

    @property
    def body(self) -> bytes:
        """The response body."""
        ...


@dataclass(frozen=True, slots=True, repr=False)
class Dispatch:
    """What the stage learns about one request. It holds no payload text."""

    kind: Kind
    block_code: str | None = None
    status: int | None = None
    body: bytes = b""
    headers: Mapping[str, str] = field(default_factory=dict)
    error_kind: str | None = None
    ledger_seq: int | None = None  # the ``sent`` (or ``blocked``) entry of this request
    refusal: str | None = None  # why the transport's connection policy refused, if it did
    from_cache: bool = False  # answered by the response cache: nothing left, no ledger entry

    def __repr__(self) -> str:
        return f"Dispatch({self.kind}, block={self.block_code}, status={self.status})"

    __str__ = __repr__


def _tokens(size: int) -> int:
    return max(1, size // _BYTES_PER_TOKEN)


class EgressSession:
    """The vault, the guard, the ledger and the transport of one scan."""

    def __init__(
        self,
        *,
        settings: Settings,
        state_dir: Path,
        vault: VaultOriginals,
        scan_id: str,
        consent: ConsentDecision | None,
        dry_run: bool = False,
        http_transport: Any = None,  # an httpx.BaseTransport; tests inject a mock one
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        disclosure: ScanDisclosure | None = None,
        policy: Mapping[str, tuple[str, str]] | None = None,
        over_budget: Collection[str] = (),
        project_root: Path | None = None,
        detectors: DetectorSet | None = None,
        answer_scope: str | None = None,
        protected: ValueMatcher | None = NOTHING_PROTECTED,
        only_provider: str | None = None,
        on_site: Collection[str] = (),
    ) -> None:
        # the session of ``llm.local_provider`` and of each further judge names its provider here;
        # every session but the first names the findings that only the local one may be shown
        self._only_provider = only_provider
        self._on_site = frozenset(on_site)
        # whose cached answers this scan may use; None: no salt is known, so none may be used
        self._answer_scope = answer_scope
        # the registered values no request may hold; None (they cannot be read) blocks them all
        self._protected = protected
        # what the prepare stage redacted with; the guard checks every request with the same set
        self._detectors = detectors
        # the code under review: a command provider runs outside it and is not looked up in it
        self._project_root = project_root
        # candidates the prepare stage found over an exposure budget: blocked and ledgered here
        self._over_budget = frozenset(over_budget)
        # candidate id -> (policy hash, path-free rule key), recorded on every entry (E25-03)
        self._policy: Mapping[str, tuple[str, str]] = policy or {}
        self._settings = settings
        self._state = state_dir
        self._vault = vault
        self._scan_id = scan_id
        self._consent = consent
        self._dry_run = dry_run
        self._http_transport = http_transport
        self._sleep = sleep
        self._clock = clock
        self._disclosure = disclosure or ScanDisclosure(repo_lines=1)
        self._stack = contextlib.ExitStack()
        self._guard: EgressGuard | None = None
        self._ledger: LedgerWriter | None = None
        self._transport: Transport | DryRunTransport | None = None
        self._commands: CommandRunner | None = None
        self._registry: ScannerRegistry | None = None
        self._lock = threading.Lock()
        self._sign_ins: dict[str, SignIn] = {}  # by provider; what they hold ends with the session

    def __enter__(self) -> Self:
        state = self._state
        privacy = self._settings.privacy
        try:
            self._ledger = open_writer(
                state,
                encrypt_at_rest=privacy.egress.encrypt_at_rest,
                key_source=privacy.vault.key_source,
                settings=self._settings,
            )
            registry = register_default_scanners(
                ScannerRegistry(),
                self._disclosure,
                clock=self._clock,
                refused=self._over_budget,
                detectors=self._detectors,
                protected=self._protected,
            )
            self._registry = registry
            self._guard = EgressGuard(registry)
            warm(registry, self._vault, self._settings)
            self._commands = CommandRunner(
                self._guard, self._settings, lock=self._lock, project_root=self._project_root
            )
            if self._dry_run:
                self._transport = DryRunTransport(self._guard, self._settings)
            else:
                transport = Transport(
                    self._guard,
                    self._settings,
                    http_transport=self._http_transport,
                    lock=self._lock,
                )
                self._stack.callback(transport.close)
                self._transport = transport
        except BaseException:
            self._stack.close()
            raise
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        if self._registry is not None:
            release(self._registry)
        self._stack.close()

    def answer_seal(self) -> AnswerSeal | None:
        """How answers of this scan are cached; ``None`` when they must not be cached at all."""
        if self._ledger is None:
            raise RuntimeError("the egress session is not open")
        if self._answer_scope is None:
            return None
        return AnswerSeal(self._answer_scope, self._ledger.purpose_key(ANSWERS_KEY_LABEL))

    def credential(self, provider_id: str) -> Credential | None:
        """The short-lived credential of a provider that signs in to its cloud.

        ``None`` in a dry run, which contacts nobody, and for a request the guard is going to
        refuse because the provider is not permitted or nobody agreed to it.

        Raises:
            IdentityError: the sign-in failed or could not be written down; nothing may be sent.
        """
        ledger = self._ledger
        if ledger is None:
            raise RuntimeError("the egress session is not open")
        provider, consent = self._settings.llm.providers[provider_id], self._consent
        agreed = consent is not None and consent.granted and self._settings.llm.allow_remote
        listed = self._settings.privacy.egress.provider_host_allowlist
        if self._dry_run or not agreed or endpoint_problem(provider, listed) is not None:
            return None
        with self._lock:
            sign_in = self._sign_ins.get(provider_id)
            if sign_in is None:
                # loaded only for a provider with an identity: it holds a network client
                from codekavach.privacy.egress.identity import SignIn  # noqa: PLC0415

                log = sign_in_log(StateLayout(self._state), ledger)
                sign_in = SignIn(
                    provider,
                    lambda method, host: log.record(
                        scan_id=self._scan_id, provider=provider_id, method=method, host=host
                    ),
                    http_transport=self._http_transport,
                )
                self._sign_ins[provider_id] = sign_in
        return sign_in.credential()

    def prefix_cache_salt(self) -> str | None:
        """The salt for a model server's prefix cache; ``None`` when the pseudonyms have none."""
        return None if self._answer_scope is None else prefix_cache_salt(self._answer_scope)

    def dispatch(
        self,
        request: OutboundRequest,
        *,
        provider: str,
        model: str,
        task: str,
        payload: SanitisedPayload,
        respond: Callable[[], Reply] | None = None,
        static_text: Sequence[str] = (),
        wait_seconds: float = 0.0,
    ) -> Dispatch:
        """Guard, ledger and send ``request``; ``respond`` answers an offline provider locally.

        A request refused only for the rate limit waits for the bucket to refill, up to
        ``wait_seconds`` in all, and is evaluated again; nothing is ledgered for a wait. Any other
        refusal, or a rate refusal that outlasts the wait, is final and ledgered once.
        """
        guard, ledger, transport = self._guard, self._ledger, self._transport
        if guard is None or ledger is None or transport is None:
            raise RuntimeError("the egress session is not open")
        meta = EgressMeta(
            provider=provider,
            model=model,
            level=payload.level,
            payload_hash=payload.payload_hash,
            candidate_id=payload.candidate_id,
            task=task,
            structured=payload.structured,
        )
        text = payload.text
        decision = self._judge(guard, request, meta, payload, static_text, wait_seconds)

        def draft(
            outcome: EgressOutcome, *, block_code: str | None = None, ref_seq: int | None = None
        ) -> EgressDraft:
            return EgressDraft(
                timestamp=utc_now(),
                scan_id=self._scan_id,
                candidate_id=str(payload.candidate_id),
                provider=provider,
                model=model,
                task=task,
                level=payload.level,
                payload_hash=payload.payload_hash,
                token_counts=TokenCounts(prompt=_tokens(len(request.body))),
                outcome=outcome,
                request_hash=hashlib.sha256(request.body).hexdigest(),
                block_code=block_code,
                ref_seq=ref_seq,
                retention_basis=retention_basis(provider, self._settings),
                **self._governed(payload),
            )

        if not decision.allowed or decision.ticket is None:
            code = decision.block_code or "scanner_error"
            with self._lock:
                entry = ledger.append(draft(EgressOutcome.BLOCKED, block_code=code), text)
            return Dispatch("blocked", block_code=code, ledger_seq=entry.seq)
        ticket = decision.ticket
        if self._dry_run:
            with self._lock:
                return self._dry(
                    transport, guard, request, ticket, respond, ledger, draft, payload, model
                )
        with self._lock:
            sent = ledger.append(draft(EgressOutcome.SENT), text)
        try:
            if respond is None:
                response = self._exchange(request, ticket, text.expose(), model)
                status, body, headers = response.status, response.body, response.headers
            else:
                with self._lock:
                    guard.redeem(
                        ticket, payload_hash=meta.payload_hash, provider=provider, level=meta.level
                    )
                answer = respond()
                status, body, headers = answer.status, answer.body, {}
        except EgressBlocked as blocked:
            with self._lock:
                self._follow_up(ledger, draft, EgressOutcome.FAILED, sent.seq, 0)
            return Dispatch(
                "failed",
                block_code=blocked.block_code,
                error_kind="refused",
                ledger_seq=sent.seq,
                refusal=getattr(blocked, "reason", None),
            )
        except TransportError as error:
            with self._lock:
                self._follow_up(ledger, draft, EgressOutcome.FAILED, sent.seq, 0)
            return Dispatch("failed", error_kind=error.kind, ledger_seq=sent.seq)
        except Exception:  # noqa: BLE001 - an offline provider may raise anything; text is dropped
            with self._lock:
                self._follow_up(ledger, draft, EgressOutcome.FAILED, sent.seq, 0)
            return Dispatch("failed", error_kind="provider_error", ledger_seq=sent.seq)
        with self._lock:
            self._follow_up(ledger, draft, EgressOutcome.COMPLETED, sent.seq, len(body))
        return Dispatch(
            "answered", status=status, body=body, headers=dict(headers), ledger_seq=sent.seq
        )

    def _judge(  # noqa: PLR0917 - the request's context, passed explicitly
        self,
        guard: EgressGuard,
        request: OutboundRequest,
        meta: EgressMeta,
        payload: SanitisedPayload,
        static_text: Sequence[str],
        wait_seconds: float,
    ) -> EgressDecision:
        """The guard's decision, asked for again while only the rate limit stands in the way."""
        if self._misrouted(meta.provider, payload):
            return EgressDecision(allowed=False, block_code="level_not_permitted")
        interval = 60.0 / max(self._settings.privacy.egress.rate_per_minute, 1)
        waited = 0.0
        while True:
            with self._lock:
                decision = guard.evaluate(
                    request.body,
                    meta,
                    settings=self._settings,
                    consent=self._consent,
                    vault=self._vault,
                    payload_text=payload.text.expose(),
                    static_text=static_text,
                )
            only_rate = bool(decision.hits) and all(
                hit.block_code == "rate_budget" for hit in decision.hits
            )
            if decision.allowed or not only_rate or waited >= wait_seconds:
                return decision
            pause = min(interval, wait_seconds - waited)
            self._sleep(pause)
            waited += pause

    def _misrouted(self, provider: str, payload: SanitisedPayload) -> bool:
        """Whether ``provider`` is not one this payload was routed to."""
        if self._only_provider is not None and provider != self._only_provider:
            return True
        return str(payload.candidate_id) in self._on_site

    def _runs_command(self, provider_id: str) -> bool:
        provider = self._settings.llm.providers.get(provider_id)
        return provider is not None and provider.kind is ProviderKind.CLI_BRIDGE

    def _exchange(
        self, request: OutboundRequest, ticket: EgressTicket, payload_text: str, model: str
    ) -> OutboundResponse:
        """Send over the transport, or run the command of a ``cli-bridge`` provider."""
        if self._runs_command(ticket.provider):
            if self._commands is None:
                raise RuntimeError("the egress session is not open")
            return self._commands.send(request, ticket, model=model, payload_text=payload_text)
        if not isinstance(self._transport, Transport):
            raise RuntimeError("the transport is not open")
        return self._transport.send(request, ticket, payload_text=payload_text)

    def _governed(self, payload: SanitisedPayload) -> dict[str, str | None]:
        """The policy hash and rule key recorded for ``payload``'s candidate, if any."""
        found = self._policy.get(str(payload.candidate_id))
        return {
            "policy_hash": None if found is None else found[0],
            "policy_rule_key": None if found is None else found[1],
        }

    @staticmethod
    def _follow_up(
        ledger: LedgerWriter,
        draft: Callable[..., EgressDraft],
        outcome: EgressOutcome,
        ref_seq: int,
        size: int,
    ) -> None:
        base = draft(outcome, ref_seq=ref_seq)
        counts = TokenCounts(
            prompt=base.token_counts.prompt, completion=_tokens(size) if size else 0
        )
        ledger.append(replace(base, token_counts=counts))

    def _dry(  # noqa: PLR0917 - the request's context, passed explicitly
        self,
        transport: Transport | DryRunTransport,
        guard: EgressGuard,
        request: OutboundRequest,
        ticket: EgressTicket,
        respond: Callable[[], Reply] | None,
        ledger: LedgerWriter,
        draft: Callable[..., EgressDraft],
        payload: SanitisedPayload,
        model: str,
    ) -> Dispatch:
        try:
            if (
                respond is None
                and self._commands is not None
                and self._runs_command(ticket.provider)
            ):
                self._commands.check(
                    request, ticket, model=model, payload_text=payload.text.expose()
                )
            elif respond is None:
                transport.send(request, ticket, payload_text=payload.text.expose())
            else:
                guard.redeem(
                    ticket,
                    payload_hash=payload.payload_hash,
                    provider=ticket.provider,
                    level=payload.level,
                )
        except EgressBlocked as blocked:
            ledger.append(draft(EgressOutcome.BLOCKED, block_code=blocked.block_code), payload.text)
            return Dispatch(
                "blocked",
                block_code=blocked.block_code,
                refusal=getattr(blocked, "reason", None),
            )
        ledger.append(draft(EgressOutcome.NOT_SENT_DRY_RUN), payload.text)
        return Dispatch("dry_run")
