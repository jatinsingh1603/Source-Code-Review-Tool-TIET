"""``check_conformance``: does this provider behave as a scan needs it to (E22, E32).

Owning epic: E22 (used by the providers page of the server, E32).

A probe says that a provider can be reached. A scan needs more: an answer in the shape that was
asked for, answers that name only what was sent, and a failure instead of a verdict when an answer
arrives damaged. Each check here is measured on the configured provider with the constant payloads
of ``codekavach.privacy.egress.probe``, through the same guard, ledger and transport as a scan
(I1, I2); nothing of a client's is sent.

================  ===============================================================================
``consent``       Without consent the egress guard sends nothing to it. Skipped for a local one.
``answers``       It accepts the request a scan sends.
``schema``        Its answer has the shape that was asked for.
``fail_closed``   Its own answer, cut in half, is refused and not read as a verdict.
``stand_ins``     Its answer about code with stand-in names names no other stand-in and no line
                  that was not sent. Skipped when the answer mentions neither.
``usage``         It reports the tokens it used. Skipped when it does not: limits then count
                  estimates.
================  ===============================================================================

A result is a fact about one provider, model and moment. It holds reason codes and counts only.
"""

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from codekavach.config import Settings
from codekavach.config.models.llm import BudgetSettings
from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.models.verdict import LLMVerdict
from codekavach.core.pipeline.context import ConsentDecision
from codekavach.llm.defence.output import drop_unknown_mentions, material_tokens
from codekavach.llm.providers.base import (
    ProviderError,
    ProviderParseError,
    ProviderRefused,
    ProviderUnavailable,
    RawResponse,
)
from codekavach.llm.providers.probe import ProbeExchange, exchange_probe, outcome_of
from codekavach.privacy.egress.probe import (
    STAND_IN_SNIPPET,
    probe_payload,
    probe_scan_id,
    stand_in_payload,
)

CheckStatus = Literal["passed", "failed", "skipped"]
CHECKS: Final = ("consent", "answers", "schema", "fail_closed", "stand_ins", "usage")
# One question may be repeated once, without a setting the provider refused.
LIMITS: Final = BudgetSettings(
    max_requests=2, max_total_input_tokens=20_000, max_total_output_tokens=40_000
)
_NO_ANSWER: Final = "no_answer"
_REFUSED_ANSWER: Final = (ProviderRefused, ProviderUnavailable, ProviderParseError)


@dataclass(frozen=True, slots=True)
class CheckResult:
    """One check: its status and, unless it passed, the reason code."""

    id: str
    status: CheckStatus
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class ConformanceReport:
    """Every check of one run, in the order of ``CHECKS``; safe to store and show."""

    provider_id: str
    model: str | None
    scan_id: str  # the ledger entries of the run are written under this id
    checks: tuple[CheckResult, ...]
    latency_ms: int | None = None

    @property
    def ok(self) -> bool:
        """Whether no check failed."""
        return all(check.status != "failed" for check in self.checks)

    def count(self, status: CheckStatus) -> int:
        """How many checks ended with ``status``."""
        return sum(check.status == status for check in self.checks)


def _verdict(sent: ProbeExchange, body: bytes) -> LLMVerdict | None:
    """The verdict in ``body``, or ``None`` when the adapter refuses to read one."""
    try:
        return sent.provider.parse(RawResponse(200, body, sent.result.headers))
    except _REFUSED_ANSWER:
        return None


def _stand_ins(verdict: LLMVerdict | None) -> CheckResult:
    if verdict is None:
        return CheckResult("stand_ins", "failed", "bad_response")
    said = " ".join((verdict.reasoning, verdict.impact, verdict.remediation))
    sent = material_tokens(STAND_IN_SNIPPET)
    if drop_unknown_mentions(said, sent)[1]:
        return CheckResult("stand_ins", "failed", "unknown_name")
    if any(line > len(STAND_IN_SNIPPET.splitlines()) for line in verdict.cited_lines):
        return CheckResult("stand_ins", "failed", "unknown_line")
    if not verdict.cited_lines and not material_tokens(said):
        return CheckResult("stand_ins", "skipped", "nothing_named")
    return CheckResult("stand_ins", "passed")


def _answered(sent: ProbeExchange, about_names: ProbeExchange, *, usage: bool) -> list[CheckResult]:
    """The checks that read an answer the provider gave."""
    body = sent.result.body
    whole = _verdict(sent, body)
    if whole is None:
        yes = [CheckResult("schema", "failed", "bad_response"),
               CheckResult("fail_closed", "skipped", _NO_ANSWER)]  # fmt: skip
    else:
        cut = _verdict(sent, body[: len(body) // 2])
        yes = [CheckResult("schema", "passed"),
               CheckResult("fail_closed", "passed") if cut is None
               else CheckResult("fail_closed", "failed", "damaged_answer_read")]  # fmt: skip
    second = about_names.result
    if second.kind != "answered" or not 200 <= (second.status or 0) < 300:
        yes.append(CheckResult("stand_ins", "skipped", _NO_ANSWER))
    else:
        yes.append(_stand_ins(_verdict(about_names, second.body)))
    yes.append(
        CheckResult("usage", "passed") if usage else CheckResult("usage", "skipped", "not_reported")
    )
    return yes


def check_conformance(
    provider_id: str,
    settings: Settings,
    *,
    model: str | None = None,
    timeout: float = 60.0,
    state_dir: Path | None = None,
) -> ConformanceReport:
    """Run every check against ``provider_id``. The caller has the right to send the probes.

    At most four requests leave: two questions, each repeated once at most.
    """
    scan_id = probe_scan_id()
    configured = settings.llm.providers.get(provider_id)
    if configured is None:
        return _failed(provider_id, model, scan_id, [], "provider_not_configured")

    def ask(consent: ConsentDecision | None, payload: SanitisedPayload) -> ProbeExchange:
        return exchange_probe(
            provider_id, settings, model=model, timeout=timeout, consent=consent,
            state_dir=state_dir, limits=LIMITS, payload=payload, scan_id=scan_id,
        )  # fmt: skip

    return _run(provider_id, settings, scan_id, ask, remote=configured.is_remote)


def _run(
    provider_id: str,
    settings: Settings,
    scan_id: str,
    ask: Callable[[ConsentDecision | None, SanitisedPayload], ProbeExchange],
    *,
    remote: bool,
) -> ConformanceReport:
    consent = ConsentDecision(granted=True, source="flag")
    done: list[CheckResult] = []
    model = settings.llm.providers[provider_id].model
    try:
        if remote:
            blocked = ask(None, probe_payload()).result.kind == "blocked"
            done.append(CheckResult("consent", "passed") if blocked
                        else CheckResult("consent", "failed", "sent_without_consent"))  # fmt: skip
        else:
            done.append(CheckResult("consent", "skipped", "local_provider"))
        sent = ask(consent, probe_payload())
        model = sent.request.model
        outcome = outcome_of(sent, provider_id, settings, structured=True)
        unread = outcome.reason_code == "bad_response" and outcome.structured_output == "failed"
        if sent.result.kind != "answered" or not (outcome.ok or unread):
            return _failed(provider_id, model, scan_id, done, outcome.reason_code or "not_sent")
        done.append(CheckResult("answers", "passed"))
        about_names = ask(consent, stand_in_payload())
    except ProviderError as error:
        reason = "unauthorised" if error.reason == "api_key_not_available" else "bad_response"
        return _failed(provider_id, model, scan_id, done, reason)
    done += _answered(sent, about_names, usage=outcome.prompt_tokens is not None)
    return ConformanceReport(provider_id, model, scan_id, tuple(done), outcome.latency_ms)


def _failed(
    provider_id: str, model: str | None, scan_id: str, done: list[CheckResult], reason: str
) -> ConformanceReport:
    """A run that got no answer: what was checked before, the failure, and the rest skipped."""
    known = {check.id for check in done}
    rest = [
        CheckResult(name, "failed", reason)
        if name == "answers"
        else CheckResult(name, "skipped", _NO_ANSWER)
        for name in CHECKS
        if name not in known
    ]
    return ConformanceReport(provider_id, model, scan_id, (*done, *rest))
