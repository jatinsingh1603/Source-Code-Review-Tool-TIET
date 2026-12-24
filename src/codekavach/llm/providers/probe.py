"""``probe_provider``: ask a provider one constant question through the real egress path (E22).

Owning epic: E22 (used by ``codekavach providers test`` and ``doctor --probe-providers``, E05).

The probe is a scan in miniature: the constant synthetic payload of
``codekavach.privacy.egress.probe`` is rendered by the triage task, prepared by the adapter, run
through the egress guard, written to a ledger and sent by the transport (I1). Consent is the
caller's to obtain; without it the guard blocks a remote provider. The ledger of probes lives in
``<user config dir>/probes`` so that a diagnostic call is in an audit trail too.

The outcome carries reason codes, timings and token counts only: never a response body, a header
or an error text, which some providers fill with parts of the request or the key.
"""

import os
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from codekavach.config import Settings
from codekavach.config.endpoints import endpoint_problem
from codekavach.config.models.llm import COMMANDS_NOT_ALLOWED, BudgetSettings
from codekavach.config.paths import ensure_state_dir, user_config_dir
from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.notices import CLIENT_NOT_ACCEPTED, SIGN_IN_FAILED
from codekavach.core.pipeline.context import ConsentDecision
from codekavach.llm.lifecycle import ManagedSession
from codekavach.llm.providers.base import (
    LLMProvider,
    OfflineProvider,
    PreparedRequest,
    ProviderError,
    ProviderParseError,
    ProviderRefused,
    ProviderUnavailable,
    RawResponse,
    account_spent,
    client_refused,
    model_unknown,
    usage_of,
)
from codekavach.llm.providers.cli_bridge import COMMAND_FAILED
from codekavach.llm.providers.factory import build_provider
from codekavach.llm.tasks.triage import TriageTask
from codekavach.privacy.egress.command import COMMAND_FAILED_STATUS
from codekavach.privacy.egress.ledger import LedgerError
from codekavach.privacy.egress.probe import probe_payload, probe_scan_id
from codekavach.privacy.egress.session import Dispatch, EgressSession

PROBE_DIR: Final = "probes"
PROBE_TASK: Final = "probe"  # the task label of a probe's ledger entries
_STATUS_REASONS: Final = {401: "unauthorised", 403: "unauthorised", 404: "model_not_found"}
_TRANSPORT_REASONS: Final = {
    "connect": "unreachable",
    "timeout": "timeout",
    "tls": "tls_error",
    "redirect": "bad_response",
    SIGN_IN_FAILED: SIGN_IN_FAILED,
}


@dataclass(frozen=True, slots=True)
class ProbeOutcome:
    """What a probe found; safe to print."""

    ok: bool
    provider_id: str
    kind: str
    model: str | None
    latency_ms: int | None = None
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    structured_output: str = "not-tested"
    ledger_seq: int | None = None
    reason_code: str | None = None


def _error_reason(status: int, body: bytes) -> str | None:
    """The reason code of an error answer, else ``None``; the text of the answer is not kept."""
    if 200 <= status < 300:
        return None
    said = (
        (status == COMMAND_FAILED_STATUS, COMMAND_FAILED),
        (client_refused(status, body), CLIENT_NOT_ACCEPTED),
        (model_unknown(status, body), "model_not_found"),
        (account_spent(body), "quota_exhausted"),
        (status == 429, "rate_limited"),
    )
    if (reason := next((name for applies, name in said if applies), None)) is not None:
        return reason
    if status == 408 or status >= 500:
        return "provider_unavailable"
    fallback = "request_refused" if 400 <= status < 500 else "bad_response"
    return _STATUS_REASONS.get(status, fallback)


def _refusal_reason(provider_id: str, settings: Settings, result: Dispatch) -> str:
    """Why nothing was sent: the endpoint's problem, the transport's refusal or the block code.

    A probe the egress policy stopped is not an answer from the provider, so it never reads as
    ``bad_response``.
    """
    if result.refusal is not None:
        return result.refusal
    if result.block_code == "provider_not_allowed":
        provider = settings.llm.providers[provider_id]
        if not settings.llm.permits_command(provider):
            return COMMANDS_NOT_ALLOWED
        if provider.is_remote and not settings.llm.allow_remote:
            return "remote_not_allowed"
        if settings.llm.require_zero_retention and not provider.retains_nothing:
            return "zero_retention_required"
        problem = endpoint_problem(provider, settings.privacy.egress.provider_host_allowlist)
        if problem is not None:
            return problem.value
    return result.block_code or "provider_not_allowed"


class _NoOriginals:
    """The probe has no vault: its payload is synthetic, so there is no original to look for."""

    def iter_originals(self, *, min_len: int = 4) -> Iterator[str]:
        return iter(())


def probe_state_dir(env: dict[str, str] | None = None) -> Path:
    """Where the probe ledger is kept."""
    return ensure_state_dir(user_config_dir(dict(os.environ) if env is None else env) / PROBE_DIR)


@contextmanager
def _session(
    settings: Settings,
    consent: ConsentDecision | None,
    state_dir: Path,
    project_root: Path | None,
    scan_id: str,
) -> Iterator[EgressSession]:
    with EgressSession(
        settings=settings,
        state_dir=state_dir,
        vault=_NoOriginals(),
        scan_id=scan_id,
        consent=consent,
        project_root=project_root,
    ) as session:
        yield session


def _with_timeout(settings: Settings, timeout: float) -> Settings:
    llm = settings.llm.model_copy(update={"timeout_seconds": max(1, int(timeout))})
    return settings.model_copy(update={"llm": llm})


def _in_clear(settings: Settings) -> Settings:
    """The settings with the ledger stored in clear (the probe's own fallback ledger).

    The probe payload is the synthetic snippet of ``privacy.egress.probe``, so encrypting that
    ledger protects nothing and would make ``providers test`` depend on the vault key source.
    """
    egress = settings.privacy.egress.model_copy(update={"encrypt_at_rest": False})
    privacy = settings.privacy.model_copy(update={"egress": egress})
    return settings.model_copy(update={"privacy": privacy})


def _dispatch(  # noqa: PLR0917 - one exchange's context
    settings: Settings,
    consent: ConsentDecision | None,
    state_dir: Path | None,
    project_root: Path | None,
    scan_id: str,
    send: Callable[[EgressSession], Dispatch],
) -> Dispatch:
    """Run ``send`` in a session on the project's ledger, or on the probe ledger.

    The project ledger is used when the caller names its state directory and its key opens; a
    ledger whose key is not available here falls back to ``<user config dir>/probes``.
    """
    if state_dir is not None:
        try:
            with _session(settings, consent, state_dir, project_root, scan_id) as session:
                return send(session)
        except LedgerError:
            pass
    fallback = probe_state_dir()
    with _session(_in_clear(settings), consent, fallback, project_root, scan_id) as session:
        return send(session)


@dataclass(frozen=True, slots=True, repr=False)
class ProbeExchange:
    """One probe sent: the adapter, the request it built and what the egress session returned.

    Used by ``probe_provider`` and by ``tools/record_conformance.py``, which records ``result``'s
    body as a conformance cassette (never a header).
    """

    provider: LLMProvider
    request: PreparedRequest
    result: Dispatch
    latency_ms: int


def exchange_probe(
    provider_id: str,
    settings: Settings,
    *,
    model: str | None = None,
    timeout: float = 30.0,
    consent: ConsentDecision | None = None,
    state_dir: Path | None = None,
    project_root: Path | None = None,
    limits: BudgetSettings | None = None,
    payload: SanitisedPayload | None = None,
    scan_id: str | None = None,
) -> ProbeExchange:
    """Send the constant probe payload to ``provider_id`` through the egress session.

    ``payload`` is another constant of ``codekavach.privacy.egress.probe``. ``scan_id`` is the id
    the ledger entries are written under, for a caller that shows them afterwards.

    Raises:
        ProviderError: the provider is not configured or its adapter cannot be built.
    """
    configured = settings.llm.providers.get(provider_id)
    if configured is None:
        raise ProviderError("provider_not_configured")
    chosen = model or settings.llm.model or configured.model
    provider = build_provider(
        provider_id, configured, model=chosen, llm=settings.llm, plugins=settings.plugins
    )
    task = TriageTask()
    payload = payload or probe_payload()
    request = provider.prepare(task, payload)
    static = task.static_text(payload)
    effective = _with_timeout(settings, timeout)
    started = time.monotonic()
    respond = (lambda: provider.respond(request)) if isinstance(provider, OfflineProvider) else None

    def send(session: EgressSession) -> Dispatch:
        # the request lifecycle of a scan, without its cache, retries and budget: a provider that
        # refuses a setting is asked again without it, so the probe agrees with what a scan does
        managed = ManagedSession.for_settings(
            session, configured, limits=limits or BudgetSettings(), cache=None, max_retries=0
        )
        return managed.dispatch(
            request,
            provider=provider_id,
            model=request.model,
            task=PROBE_TASK,
            payload=payload,
            respond=respond,
            static_text=static,
        )

    result = _dispatch(
        effective, consent, state_dir, project_root, scan_id or probe_scan_id(), send
    )
    latency = round((time.monotonic() - started) * 1000)
    return ProbeExchange(provider, request, result, latency)


def probe_provider(
    provider_id: str,
    settings: Settings,
    *,
    model: str | None = None,
    structured: bool = False,
    timeout: float = 30.0,
    consent: ConsentDecision | None = None,
    state_dir: Path | None = None,
    project_root: Path | None = None,
    limits: BudgetSettings | None = None,
    scan_id: str | None = None,
) -> ProbeOutcome:
    """Send the constant probe to ``provider_id`` and report what happened.

    ``project_root`` is the project the user is in: a command provider found inside it is not run.
    ``limits`` caps what one probe may cost, repeated requests included.
    """
    configured = settings.llm.providers.get(provider_id)
    if configured is None:
        return ProbeOutcome(False, provider_id, "unknown", model, reason_code="bad_response")
    kind = configured.kind.value
    chosen = model or settings.llm.model or configured.model
    try:
        sent = exchange_probe(
            provider_id,
            settings,
            model=model,
            timeout=timeout,
            consent=consent,
            state_dir=state_dir,
            project_root=project_root,
            limits=limits,
            scan_id=scan_id,
        )
    except ProviderError as error:
        reason = "unauthorised" if error.reason == "api_key_not_available" else "bad_response"
        return ProbeOutcome(False, provider_id, kind, chosen, reason_code=reason)
    return outcome_of(sent, provider_id, settings, structured=structured)


def outcome_of(
    sent: ProbeExchange, provider_id: str, settings: Settings, *, structured: bool = False
) -> ProbeOutcome:
    """What one exchange says about ``provider_id``, in reason codes and counts."""
    kind = settings.llm.providers[provider_id].kind.value
    provider, request, result, latency = sent.provider, sent.request, sent.result, sent.latency_ms
    seq = result.ledger_seq
    if result.kind == "blocked" or result.error_kind == "refused":
        reason = _refusal_reason(provider_id, settings, result)
        return ProbeOutcome(
            False, provider_id, kind, request.model, ledger_seq=seq, reason_code=reason
        )
    if result.kind == "failed":
        reason = _TRANSPORT_REASONS.get(result.error_kind or "", "unreachable")
        return ProbeOutcome(
            False, provider_id, kind, request.model, latency, ledger_seq=seq, reason_code=reason
        )
    if result.kind == "dry_run":
        return ProbeOutcome(True, provider_id, kind, request.model, latency)
    status = result.status or 0
    usage = usage_of(result.body)
    tokens_in = usage.input_tokens or None
    tokens_out = usage.output_tokens or None
    failure = _error_reason(status, result.body)
    state = "passed" if structured and failure is None else "not-tested"
    if failure is None:
        try:
            provider.parse(RawResponse(status, result.body, result.headers))
        except (ProviderRefused, ProviderUnavailable, ProviderParseError):
            failure = "bad_response"
            state = "failed" if structured else "not-tested"
    return ProbeOutcome(
        ok=failure is None,
        provider_id=provider_id,
        kind=kind,
        model=request.model,
        latency_ms=latency,
        prompt_tokens=tokens_in,
        completion_tokens=tokens_out,
        structured_output=state,
        ledger_seq=seq,
        reason_code=failure,
    )
