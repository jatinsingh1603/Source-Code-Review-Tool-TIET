"""The per-candidate review flow of the llm-review stage (E23-02, E23-03, E24).

For one payload: triage (one sample, or several with different perspectives when
``llm.consensus > 1``), then, when the candidate looks vulnerable, an optional context round and the
``explain`` and ``remediate`` tasks. The answers are merged into one ``LLMVerdict`` in pseudonym
space, so the restore stage can translate it back to real names unchanged.

Every request goes through ``EgressSession.dispatch``; this module never opens a connection and
never sees anything but the ``SanitisedPayload`` (I1, I2). Every answer is validated as untrusted
(``defence.output``); a rejected triage answer fails that candidate and leaves its deterministic
finding untouched. A failed or rejected explain or remediate answer only leaves the verdict
without that enrichment; one that is kept has the same markup removed as a triage answer.

Combined mode (``combined=True``, ``llm.review_mode``): the first request is the ``review`` task,
which returns the triage verdict, the impact and the remediation in one answer, so a confirmed
finding costs one request instead of three. The request still carries one candidate's payload and
nothing else (no batching across candidates). The answer is folded into an ``LLMVerdict``
(``verdict_of``) and then goes through the same output defence, consensus and calibration as a
triage verdict; extra consensus samples and context rounds use the same task.

Votes (E23-03): the answers about one payload are combined by ``consensus.vote``; a tie, and a
dismissal the second look did not support, leave the candidate undecided (``Outcome.consensus``).
With ``llm.consensus_models`` every model reviews the candidate in this way on its own, and
``judged_together`` combines what they decided.
An answer that is already there is kept when a later sample is blocked or fails.

Second look (``llm.verify``): when the outcome is a dismissal worth checking or has low confidence,
one more request asks the same question about the same payload from the other side
(``consensus.needs_second_look``). The payload does not change, so no further code is disclosed; the
request passes the guard, the ledger and the budget and takes its share of ``llm.verify_share``.

Discovery (issue 247): ``Reviewer.discover`` asks the ``discover`` task about a function no rule
flagged, and one triage question about each issue it names. It returns suggestions, never a
verdict, and shares nothing with the review of a finding but the session and its limits.

Context loop (E23-03): when a verdict asks for more code and is not a high-confidence decision, the
request goes to the privacy layer through the opaque ``ContextExpander`` the stage passed in. The
expander answers with a new ``SanitisedPayload`` that holds the first slice and the added code, was
built by the whole privacy pipeline and has its own hash and line map; the review question is then
asked again about that payload, guarded and ledgered like the first request. At most
``privacy.slice.max_needs_context_rounds`` rounds are asked for (0 turns the loop off). When the cap
is reached, or the privacy layer gives nothing (a refusal, an exhausted budget), and the model is
still undecided, one closing request says that no further context is available, and the model
decides or abstains. The model is never told why nothing was given. A follow-up that is blocked or
fails ends the loop and the last answer stands. Every later request about the candidate (consensus
samples, explain, remediate) is about the payload the loop ended with, so all cited lines refer to
one payload, and ``Outcome.provenance`` names it.
"""

import hashlib
import json
import math
import threading
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, Final, cast

from pydantic import BaseModel, ValidationError

from codekavach.config.models.llm import LLMSettings
from codekavach.core.log import get_logger
from codekavach.core.models.access import RouteSuggestion
from codekavach.core.models.enums import Confidence, PrivacyLevel
from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.models.verdict import (
    ConsensusSummary,
    ContextRequest,
    DiscoveredHotspot,
    LLMVerdict,
    ModelOpinion,
    OtherAnswer,
    ReviewHint,
    ReviewProvenance,
    SampleVote,
    SecureExample,
    model_word,
)
from codekavach.llm.consensus import (
    ConsensusResult,
    ModelAnswer,
    across_models,
    calibrate,
    needs_second_look,
    settle,
    vote,
)
from codekavach.llm.defence.injection import new_canary
from codekavach.llm.defence.output import (
    NO_REASON,
    OutputRejected,
    OutputReport,
    check_text,
    clean_prose,
    prompt_shingles,
    scrub_code,
    scrub_text,
    validate_verdict,
)
from codekavach.llm.defence.spotlight import (
    BOUNDARY_FORGERY,
    BoundaryForgery,
    datamark,
    make_delimiters,
)
from codekavach.llm.lifecycle import BUDGET_EXHAUSTED
from codekavach.llm.providers.base import (
    LLMProvider,
    OfflineProvider,
    PreparedRequest,
    PromptTooLarge,
    ProviderError,
    ProviderParseError,
    ProviderRefused,
    ProviderTruncated,
    ProviderUnavailable,
    RawResponse,
    text_of,
    unwrap_json,
)
from codekavach.llm.schema.problems import (
    AnswerInvalid,
    field_names,
    problems_of,
    repair_text,
)
from codekavach.llm.schema.tasks import (
    AuthzAnswer,
    ClassifyAnswer,
    DiscoverAnswer,
    ExplainAnswer,
    RemediateAnswer,
    ReviewAnswer,
    classification_problem,
)
from codekavach.llm.schema.triage import TriageAnswer, claimed
from codekavach.llm.tasks.abstract import TASK_NAME as ABSTRACT_TASK
from codekavach.llm.tasks.abstract import AbstractTriageTask
from codekavach.llm.tasks.base import CandidateFacts
from codekavach.llm.tasks.templated import (
    PERSPECTIVES,
    Challenge,
    PromptBoundaryError,
    TemplatedTask,
)
from codekavach.privacy.egress.session import Dispatch, EgressSession

_log = get_logger("codekavach.llm.review")
# The privacy layer's answer to a request for more code: a new payload with the first slice and the
# added code, or ``None`` when nothing may or can be added. Opaque here on purpose (I2, I3).
ContextExpander = Callable[[SanitisedPayload, tuple[ContextRequest, ...]], SanitisedPayload | None]
MAX_IMPACT: Final = 2000
MAX_REMEDIATION: Final = 4000
TRIAGE_TASK: Final = "triage"
COMBINED_TASK: Final = "review"
DISCOVER_TASK: Final = "discover"
AUTHZ_TASK: Final = "authz"
SECOND_LOOK_FILE: Final = "second_look"


class _AskAgain(Exception):  # noqa: N818 - says what the caller does
    """The answer had the wrong form; ``repair`` tells the next request what to correct."""

    def __init__(self, repair: str) -> None:
        super().__init__("answer_has_the_wrong_form")
        self.repair = repair


class _Bound:
    """A task with fixed render options, so a provider's ``prepare(task, payload)`` sees them."""

    def __init__(
        self,
        task: TemplatedTask,
        *,
        perspective: str | None = None,
        prior: str = "",
        closing: bool = False,
        challenge: Challenge | None = None,
        suggestion: tuple[int, int] | None = None,
        canary: str = "",
        mark: Callable[[str], str] = str,
        repair: str = "",
    ) -> None:
        self._task = task
        self._repair = repair  # what the last answer got wrong, in our own words
        self._options: dict[str, Any] = {
            "perspective": perspective,
            "prior": mark(prior),
            "closing": closing,
            "challenge": challenge,
            "suggestion": suggestion,
            "canary": canary,
        }
        # What this request says beyond the payload; the canary and the datamark delimiters are
        # random per scan and per request, so they are left out.
        said: list[object] = [perspective, prior, closing]
        said.extend(item for item in (challenge, suggestion, repair) if item)
        material = json.dumps(said, separators=(",", ":"))
        self.look = SECOND_LOOK_FILE if challenge is not None else ""
        if suggestion is not None:
            self.look = f"suggestion_{suggestion[0]}_{suggestion[1]}"
        self.variant_hash = hashlib.sha256(material.encode("utf-8")).hexdigest()
        self.name = task.name
        self.prompt_version = task.prompt_version
        self.max_output_tokens_hint = task.max_output_tokens_hint

    @property
    def prompt_hash(self) -> str:
        return self._task.prompt_hash

    def rubric_text(self) -> str:
        return self._task.rubric_text()

    def render(self, payload: SanitisedPayload, facts: CandidateFacts) -> str:
        return "".join(self.render_parts(payload, facts))

    def render_parts(self, payload: SanitisedPayload, facts: CandidateFacts) -> tuple[str, str]:
        rubric, material = self._task.render_parts(payload, facts, **self._options)
        return rubric + self._repair, material

    def output_schema(self, *, limits: bool = False) -> dict[str, object]:
        return self._task.output_schema(limits=limits)

    def static_text(self, payload: SanitisedPayload) -> tuple[str, ...]:
        own = self._task.static_text(payload)
        return (*own, self._repair) if self._repair else own


MAX_CWES: Final = 5  # the length limit of LLMVerdict.cwe
DISCOVERY_STRATEGY: Final = "hotspot"  # the slice strategy of a discovery slice (E11-03)
MAX_DISCOVERED: Final = 5  # the length limit of CandidateVerdict.discovered
# Authorisation weaknesses (CWE-284 and its access-control children): a candidate of one of these
# classes also gets the authorisation review when ``authz`` is enabled (E23-02).
AUTHZ_CWES: Final = frozenset({284, 285, 425, 566, 639, 862, 863, 1220})
SECOND_LOOK: Final = "verify"  # the quota name of the second look (llm.verify_share)
CHECKS: Final = "discovery_checks"  # the quota name of the checks of suggested issues
_REASONING: Final = "\nreasoning: "  # between the verdict and the words of an earlier answer


def task_shares(llm: LLMSettings) -> dict[str, float]:
    """The quota of each follow-up of a scan, the second look included."""
    shares = {name.value: share for name, share in llm.task_shares.items()}
    return {**shares, SECOND_LOOK: llm.verify_share}


class TaskQuota:
    """How many follow-up calls each task may still make in this scan; shared by all workers.

    A task's limit is ``ceil(share * candidates)``, or the number ``fixed`` gives it; a task
    without either is unlimited, and triage is never counted, so a large discovery or
    classification run cannot starve it.
    """

    def __init__(
        self,
        shares: Mapping[str, float],
        candidates: int,
        fixed: Mapping[str, int] | None = None,
    ) -> None:
        self._left = {name: math.ceil(share * candidates) for name, share in shares.items()}
        self._left.update(fixed or {})
        self._lock = threading.Lock()

    def take(self, name: str) -> bool:
        """Use one call of ``name``; False when its share is spent."""
        with self._lock:
            left = self._left.get(name)
            if left is None:
                return True
            if left <= 0:
                return False
            self._left[name] = left - 1
            return True


@dataclass(slots=True)
class ReviewCounts:
    """Counters the stage logs at the end."""

    answered: int = 0
    blocked: int = 0
    dry_run: int = 0
    failed: int = 0
    rejected: int = 0
    enriched: int = 0
    context_rounds: int = 0
    context_closed: int = 0
    injection_suspected: int = 0
    calls: int = 0
    over_budget: int = 0  # candidates left without a verdict because a limit was reached
    # functions no rule flagged (issue 247): looked at, and the checks of what was suggested there
    functions_discovered: int = 0
    suggestions_checked: int = 0
    suggestions_confirmed: int = 0
    # optional requests the budget refused; the verdict they would have refined was kept
    follow_ups_over_budget: int = 0
    truncated: int = 0
    prompt_too_large: int = 0
    repaired: int = 0
    refused: int = 0
    mentions_dropped: int = 0
    abstained: int = 0
    facts_dropped: int = 0
    classified: int = 0
    classification_rejected: int = 0
    task_share_spent: int = 0
    discovered: int = 0
    authz_flagged: int = 0
    routers_asked: int = 0  # about unclear routes, in stand-ins (E17)
    second_looks: int = 0
    second_looks_unanswered: int = 0
    undecided: int = 0

    def as_dict(self) -> dict[str, int]:
        return {name: getattr(self, name) for name in self.__slots__}


@dataclass(frozen=True, slots=True)
class _Sample:
    """One accepted answer, the payload it is about and the request that produced it."""

    verdict: LLMVerdict
    payload: SanitisedPayload
    provenance: ReviewProvenance
    preconditions: tuple[str, ...] = ()


@dataclass(slots=True)
class Outcome:
    """The result of reviewing one candidate: a verdict, or the failure code."""

    verdict: LLMVerdict | None = None
    provenance: ReviewProvenance | None = None
    failure: str | None = None
    consensus: ConsensusSummary | None = None
    preconditions: tuple[str, ...] = ()
    discovered: tuple[DiscoveredHotspot, ...] = ()
    others: tuple[OtherAnswer, ...] = ()  # what further models said (``llm.consensus_models``)

    @property
    def decision(self) -> bool | None:
        """What the answers decided together, or ``None``: undecided, or no answer."""
        if self.consensus is not None:
            return self.consensus.decision
        return None if self.verdict is None else self.verdict.is_vulnerable


@dataclass(frozen=True, slots=True)
class Discovery:
    """What one look at a function no rule flagged came to: the issues, or the failure code."""

    provenance: ReviewProvenance | None = None
    hotspots: tuple[DiscoveredHotspot, ...] = ()
    failure: str | None = None


@dataclass(frozen=True, slots=True)
class RouteLook:
    """What one question about the unclear routes of a router came to, or the failure code."""

    provenance: ReviewProvenance | None = None
    suggestions: tuple[RouteSuggestion, ...] = ()
    failure: str | None = None


def wants_context(verdict: LLMVerdict) -> bool:
    """Whether ``verdict`` is worth another disclosure: it asks for code and is not already sure.

    A model that decided with high confidence gains nothing from a further slice, so its request
    is not honoured: every round shows the provider more of the client's code.
    """
    return bool(verdict.needs_context) and (
        verdict.is_vulnerable is None or verdict.confidence is not Confidence.HIGH
    )


def strings_of(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, BaseModel):
        yield from strings_of(value.model_dump())
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings_of(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from strings_of(item)


def answer_text(provider: LLMProvider, raw: RawResponse) -> str:
    """The model's text in ``raw``: the provider's own extractor when it has one."""
    extractor = getattr(provider, "extract_text", None)
    if callable(extractor):
        return str(extractor(raw))
    return text_of(raw)


HALTED: Final = "halted"
TOO_LONG: Final = "too_long"
OVER_BUDGET: Final = "over_budget"
TRUNCATED: Final = "truncated"
PROMPT_TOO_LARGE: Final = "prompt_too_large"
CANARY_LEAK: Final = "canary_in_output"


@dataclass
class ReviewDefence:
    """The ``[llm.defence]`` switches the reviewer applies (E24-01), shared by a scan's reviewers.

    ``stop`` is one event for every reviewer of the scan: once a canary leaks with
    ``canary_fail_closed`` on, no reviewer sends anything further, and the candidates not yet
    reviewed keep their deterministic findings.
    """

    canary: bool = True
    canary_fail_closed: bool = True
    datamark: bool = False
    max_payload_lines: int | None = None
    stop: threading.Event = field(default_factory=threading.Event)

    @property
    def halted(self) -> bool:
        """True once a leaked canary has stopped the scan's model calls."""
        return self.stop.is_set()

    def halt_on_canary(self) -> bool:
        """Stop further calls when the policy says so; True when this call stopped them."""
        if not self.canary_fail_closed or self.stop.is_set():
            return False
        self.stop.set()
        return True

    def too_long(self, payload: SanitisedPayload) -> bool:
        """True when the payload has more lines than ``max_payload_lines`` allows."""
        limit = self.max_payload_lines
        return limit is not None and payload.text.line_count > limit

    def mark(self, text: str) -> str:
        """``text`` datamarked when the policy asks for it; the payload never passes here."""
        if not self.datamark or not text:
            return text
        return datamark(text, make_delimiters())


class Reviewer:
    """Reviews payloads with one provider through one egress session."""

    def __init__(
        self,
        provider: LLMProvider,
        session: EgressSession,
        *,
        tasks: frozenset[str],
        consensus: int,
        wait_seconds: float,
        build_task: Callable[[str], TemplatedTask],
        canary: str | None = None,
        repair_attempts: int = 1,
        combined: bool = False,
        second_look: bool = False,
        keep_tie: bool = False,
        defence: ReviewDefence | None = None,
        quota: TaskQuota | None = None,
        expand: ContextExpander | None = None,
        max_context_rounds: int = 0,
    ) -> None:
        if max_context_rounds > 0 and expand is None:
            raise ValueError("a context loop needs the privacy layer's context expander")
        self._expand = expand
        self._rounds = max(0, max_context_rounds)
        self._defence = defence or ReviewDefence()
        self._quota = quota or TaskQuota({}, 0)
        self._canary = (canary or new_canary()) if self._defence.canary else ""
        self._first = COMBINED_TASK if combined else TRIAGE_TASK
        self._second_look = second_look
        self._keep_tie = keep_tie
        self._repairs = max(0, repair_attempts)
        self._provider = provider
        self._session = session
        self._enabled = tasks
        self._samples = max(1, consensus)
        self._wait = wait_seconds
        self._build = build_task
        self.counts = ReviewCounts()
        self.prompts: dict[str, tuple[str, str]] = {}
        self._tasks: dict[str, TemplatedTask] = {}
        self._shingles: dict[str, frozenset[tuple[str, ...]]] = {}

    # -- plumbing --------------------------------------------------------------------------

    def _task(self, name: str) -> TemplatedTask:
        if name not in self._tasks:
            task = self._build(name)
            self._tasks[name] = task
            self.prompts[name] = (task.prompt_version, task.prompt_hash)
            self._shingles[name] = prompt_shingles(task.rubric_text())
        return self._tasks[name]

    def _dispatch(
        self, bound: _Bound, payload: SanitisedPayload
    ) -> tuple[PreparedRequest, Dispatch]:
        provider = self._provider
        prepared: PreparedRequest = provider.prepare(bound, payload)
        request = replace(prepared, variant_hash=bound.variant_hash, look=bound.look)
        respond = (
            (lambda r=request: provider.respond(r))
            if isinstance(provider, OfflineProvider)
            else None
        )
        self.counts.calls += 1
        result = self._session.dispatch(
            request,
            provider=provider.id,
            model=request.model,
            task=bound.name,
            payload=payload,
            respond=respond,
            static_text=bound.static_text(payload),
            wait_seconds=self._wait,
        )
        return request, result

    def _accept(self, result: Dispatch) -> None:
        """Let the session cache an answer that passed the output defence."""
        accept = getattr(self._session, "accept", None)
        if accept is not None:
            accept(result)

    def _triage_once(
        self,
        payload: SanitisedPayload,
        facts: CandidateFacts,
        perspective: str,
        name: str | None = None,
        *,
        closing: bool = False,
        rounds: int = 0,
        challenge: Challenge | None = None,
        suggestion: tuple[int, int] | None = None,
    ) -> tuple[_Sample | None, str | None]:
        """One triage call: ``(sample, failure_code)``; both None for a dry run.

        An answer that does not parse against the schema is asked again, at most
        ``repair_attempts`` times, and the next request says what to correct (E22-03,
        ``schema.problems``): it is a request of its own, with its own cache key, guard, ledger
        entry and budget. A refusal is recorded and never asked again, and an
        answer the output defence rejects (a leaked canary, an echoed rubric) is not asked again
        either: the same material would provoke the same answer.
        """
        repair = ""
        for attempt in range(self._repairs + 1):
            try:
                return self._triage_attempt(
                    payload,
                    facts,
                    perspective,
                    name,
                    closing=closing,
                    rounds=rounds,
                    challenge=challenge,
                    suggestion=suggestion,
                    repair=repair,
                )
            except _AskAgain as again:
                repair = again.repair
            self._count_repair(attempt)
        return None, "invalid"

    def _count_repair(self, attempt: int) -> None:
        if attempt < self._repairs:
            self.counts.repaired += 1
            _log.info("llm_output_reask", attempt=attempt + 1)

    def _triage_attempt(  # noqa: PLR0911, PLR0912, PLR0915 - one return per outcome of the call
        self,
        payload: SanitisedPayload,
        facts: CandidateFacts,
        perspective: str,
        name: str | None = None,
        *,
        closing: bool = False,
        rounds: int = 0,
        challenge: Challenge | None = None,
        suggestion: tuple[int, int] | None = None,
        repair: str = "",
    ) -> tuple[_Sample | None, str | None]:
        if self._defence.halted:
            return None, HALTED
        name = name or self._first
        task = self._task(name)
        bound = _Bound(
            task,
            perspective=perspective,
            closing=closing,
            challenge=challenge,
            suggestion=suggestion,
            canary=self._canary,
            repair=repair,
        )
        try:
            request, result = self._dispatch(bound, payload)
        except (PromptBoundaryError, BoundaryForgery):
            # the material holds the delimiter twice over: nothing ambiguous is sent
            self.counts.rejected += 1
            _log.warning("llm_defence_block", code=BOUNDARY_FORGERY)
            return None, "invalid"
        except PromptTooLarge:
            # part of the prompt would be cut off by the model: nothing is sent
            self.counts.prompt_too_large += 1
            return None, PROMPT_TOO_LARGE
        if result.kind == "failed" and result.error_kind == BUDGET_EXHAUSTED:
            return None, OVER_BUDGET
        if result.kind == "blocked":
            self.counts.blocked += 1
            return None, "blocked"
        if result.kind == "failed":
            self.counts.failed += 1
            return None, "failed"
        if result.kind == "dry_run":
            self.counts.dry_run += 1
            return None, None
        self.counts.answered += 1
        try:
            raw = RawResponse(result.status or 0, result.body, result.headers)
            verdict = self._parse(name, task, raw, payload)
            if task.last_suspected:
                self.counts.injection_suspected += 1
            cleaned, _report = validate_verdict(
                verdict,
                trusted_cwes=facts.cwe,
                canaries=(self._canary,),
                shingles=self._shingles[name],
                known_tokens=task.last_tokens,
                line_count=task.last_line_count,
                own=task.last_own_words,
            )
            if _report.fields_with_request_talk:
                _log.info("llm_output_request_talk", fields=_report.fields_with_request_talk)
            if _report.mentions_dropped:
                self.counts.mentions_dropped += _report.mentions_dropped
                _log.info("llm_output_unknown_mentions", dropped=_report.mentions_dropped)
        except ProviderRefused:
            self.counts.refused += 1
            return None, "refused"
        except ProviderTruncated as error:
            # the lifecycle already asked again with more room; the same limit would cut it again
            self.counts.truncated += 1
            _log.info("llm_output_truncated", task=name, reason=error.reason)
            return None, TRUNCATED
        except PromptTooLarge:
            # the provider counted the prompt and found no room for it
            self.counts.prompt_too_large += 1
            return None, PROMPT_TOO_LARGE
        except ProviderUnavailable as error:
            # an HTTP error, not a bad answer: asking again would only re-send the payload
            self.counts.answered -= 1
            self.counts.failed += 1
            _log.info("llm_provider_error", task=name, reason=error.reason)
            return None, "failed"
        except ProviderParseError as error:
            # the reason names a check, a field and an error type, never the answer's text
            _log.info("llm_output_unparsable", task=name, reason=error.reason)
            # asked again; a rejected (unsafe) answer is not
            raise _AskAgain(repair_text(error.problems, task.output_schema())) from None
        except OutputRejected as rejected:
            self.counts.rejected += 1
            _log.warning("llm_output_rejected", reason=rejected.reason)
            if rejected.reason == CANARY_LEAK and self._defence.halt_on_canary():
                _log.warning("llm_defence_halt", code=CANARY_LEAK)
            return None, "invalid"
        self._accept(result)
        provenance = self._provenance(name, request, result, payload, rounds=rounds)
        return _Sample(cleaned, payload, provenance, self._preconditions(raw, name)), None

    def _provenance(
        self,
        name: str,
        request: PreparedRequest,
        result: Dispatch,
        payload: SanitisedPayload,
        *,
        rounds: int = 0,
    ) -> ReviewProvenance:
        """Which request an accepted answer came from."""
        task = self._task(name)
        return ReviewProvenance(
            provider=self._provider.id,
            model=request.model,
            task=name,
            prompt_version=task.prompt_version,
            prompt_hash=task.prompt_hash,
            level=payload.level,
            payload_hash=payload.payload_hash,
            ledger_seq=result.ledger_seq,
            from_cache=result.from_cache,
            context_rounds=rounds,
            injection_suspected=bool(task.last_suspected),
        )

    def _preconditions(self, raw: RawResponse, name: str) -> tuple[str, ...]:
        """The triage answer's exploit preconditions, each through the output checks.

        Only the triage task carries them (``TriageAnswer``). A precondition that leaks the canary
        or echoes the rubric is dropped on its own; the verdict it came with stands.
        """
        if name != TRIAGE_TASK:
            return ()
        try:
            text = unwrap_json(answer_text(self._provider, raw))
            answer = TriageAnswer.model_validate_json(text)
        except (ValidationError, ValueError, ProviderError):
            return ()
        kept: list[str] = []
        for item in answer.exploit_preconditions:
            try:
                check_text(item, canaries=(self._canary,), shingles=self._shingles[name])
            except OutputRejected:
                continue
            if said := clean_prose(item, self._task(name).last_own_words):
                kept.append(said[:200])
        return tuple(kept)

    def _parse(
        self, name: str, task: TemplatedTask, raw: RawResponse, payload: SanitisedPayload
    ) -> LLMVerdict:
        if name == TRIAGE_TASK:
            return self._provider.parse(raw)
        if isinstance(task, AbstractTriageTask):
            return self._abstract(task, raw, payload)
        return self._combined(task, raw)

    def _abstract(
        self, task: AbstractTriageTask, raw: RawResponse, payload: SanitisedPayload
    ) -> LLMVerdict:
        """The verdict in an L4 answer; citations of facts the payload never stated are dropped.

        Raises:
            ProviderError: as ``text_of``.
            ProviderParseError: not schema-valid, or no citation names a stated fact.
        """
        text = answer_text(self._provider, raw)
        try:
            verdict, dropped, abstained = task.verdict_of(unwrap_json(text), payload)
        except AnswerInvalid as error:
            raise ProviderParseError(str(error), error.problems) from None
        self.counts.facts_dropped += dropped
        if dropped:
            _log.info("llm_l4_citations_dropped", dropped=dropped)
        if abstained:
            self.counts.abstained += 1
        return verdict

    def _combined(self, task: TemplatedTask, raw: RawResponse) -> LLMVerdict:
        """The verdict in a combined-review answer.

        Raises:
            ProviderError: as ``text_of``.
            ProviderParseError: the answer is not a schema-valid review.
        """
        text = answer_text(self._provider, raw)
        try:
            answer = ReviewAnswer.model_validate_json(unwrap_json(text))
            return verdict_of(answer)
        except ValidationError as error:
            problems = problems_of(error)
            reason = _reason("review_violates_schema", error, task.output_schema())
            raise ProviderParseError(reason, problems) from None
        except ValueError:
            raise ProviderParseError("review_violates_schema") from None

    def _enrich_call[A: BaseModel](
        self,
        name: str,
        model: type[A],
        payload: SanitisedPayload,
        facts: CandidateFacts,
        prior: str,
    ) -> A | None:
        """One explain, remediate or classify call; None on any problem (the verdict stays).

        ``prior`` ends with the model's own reasoning. That is English, and a word of it can be a
        name of the scanned code ("the customer id reaches the query"), which the guard blocks
        without knowing that the model never saw the name. The task is then asked once more with
        the verdict alone.
        """
        if self._defence.halted:
            return None
        if not self._quota.take(name):
            self.counts.task_share_spent += 1
            return None
        task = self._task(name)

        def ask(earlier: str) -> Dispatch:
            bound = _Bound(task, prior=earlier, canary=self._canary, mark=self._defence.mark)
            return self._dispatch(bound, payload)[1]

        try:
            result = ask(prior)
            if result.kind == "blocked":
                result = ask(prior.partition(_REASONING)[0])
        except (PromptBoundaryError, BoundaryForgery, PromptTooLarge):
            return None
        if result.kind != "answered":
            if result.error_kind == BUDGET_EXHAUSTED:
                self.counts.follow_ups_over_budget += 1
            return None
        answer = self._read(name, model, result)
        if answer is not None:
            self._accept(result)
        return answer

    def _read[A: BaseModel](self, name: str, model: type[A], result: Dispatch) -> A | None:
        """The answer in ``result``, or ``None`` when it is not usable or not safe to keep."""
        try:
            return self._read_or_ask_again(name, model, result)
        except _AskAgain:
            return None

    def _read_or_ask_again[A: BaseModel](
        self, name: str, model: type[A], result: Dispatch
    ) -> A | None:
        """As ``_read``, but an answer of the wrong form raises ``_AskAgain``.

        A refusal, an HTTP error, a cut-off answer and one that is not safe to keep are ``None``:
        the same request would be answered the same way.
        """
        task = self._task(name)
        try:
            text = answer_text(self._provider, RawResponse(result.status or 0, result.body))
            answer = task.parse_text(text)
            for piece in strings_of(answer):
                check_text(piece, canaries=(self._canary,), shingles=self._shingles[name])
        except OutputRejected as rejected:
            if rejected.reason == CANARY_LEAK and self._defence.halt_on_canary():
                _log.warning("llm_defence_halt", code=CANARY_LEAK)
            return None
        except (ProviderRefused, ProviderTruncated, ProviderUnavailable):
            return None
        except (ProviderParseError, AnswerInvalid) as error:
            raise _AskAgain(repair_text(error.problems, task.output_schema())) from None
        except ProviderError:
            return None
        return answer if isinstance(answer, model) else None

    def _ask_alone[A: BaseModel](
        self, name: str, model: type[A], payload: SanitisedPayload
    ) -> tuple[A, PreparedRequest, Dispatch] | str:
        """The accepted answer of a task that stands on its own, or the failure code."""
        repair = ""
        for attempt in range(self._repairs + 1):
            sent = self._look(name, payload, repair)
            if isinstance(sent, str):
                return sent
            request, result = sent
            try:
                answer = self._read_or_ask_again(name, model, result)
            except _AskAgain as again:
                repair = again.repair
                self._count_repair(attempt)
                continue
            if answer is None:
                return "invalid"
            self._accept(result)
            return answer, request, result
        return "invalid"

    # -- the flow --------------------------------------------------------------------------

    def review(self, payload: SanitisedPayload, hint: ReviewHint | None = None) -> Outcome:
        """Review one payload; ``hint`` decides how much review it is worth and is never sent."""
        if self._defence.too_long(payload):
            return Outcome(failure=TOO_LONG)
        facts = CandidateFacts.from_payload(payload)
        # L4 carries facts, never code: its own task, and no context loop or enrichment calls,
        # each of which would ask for more than the level allows (E27-02).
        abstract = payload.level is PrivacyLevel.L4
        first = ABSTRACT_TASK if abstract else self._first
        samples: list[_Sample] = []
        for index in range(self._samples):
            perspective = PERSPECTIVES[index % len(PERSPECTIVES)]
            rounds = samples[0].provenance.context_rounds if samples else 0
            sample, failure = self._triage_once(payload, facts, perspective, first, rounds=rounds)
            if sample is None:
                if index == 0:
                    self.counts.over_budget += failure == OVER_BUDGET
                    return Outcome(failure=failure or "dry_run")
                self.counts.follow_ups_over_budget += failure == OVER_BUDGET
                if failure == "blocked":
                    break  # the answers that were given stand; the same payload blocks again
                continue
            if index == 0 and not abstract:
                sample = self._context_loop(sample, perspective)
                # every later request is about the payload this answer is about
                payload, facts = sample.payload, CandidateFacts.from_payload(sample.payload)
            samples.append(sample)
        verdicts = [sample.verdict for sample in samples]
        combined = vote(verdicts, engine_cwe=facts.cwe, keep_tie=self._keep_tie)
        if self._second_look and needs_second_look(combined, hint):
            answer = self._ask_again(payload, facts, first, combined, samples[0])
            if answer is None:
                combined = replace(combined, second_look="unanswered")
            else:
                samples.append(answer)
                verdicts.append(answer.verdict)
                combined = settle(combined, verdicts, engine_cwe=facts.cwe, keep_tie=self._keep_tie)
        summary = _summary(combined, samples)
        self.counts.undecided += summary.decision is None
        winner = samples[combined.winner]
        merged = combined.verdict
        # Any answer the decision rests on may have been steered, not only the one that is shown.
        suspected = any(sample.provenance.injection_suspected for sample in samples)
        provenance = winner.provenance.evolve(injection_suspected=suspected)
        confidence = calibrate(merged.confidence, injection_suspected=suspected)
        merged = merged.model_copy(update={"confidence": confidence})
        if abstract:
            return Outcome(verdict=merged, provenance=provenance, consensus=summary)
        if merged.is_vulnerable and self._first == COMBINED_TASK:
            merged = self._carry_enrichment(merged, verdicts)
        if summary.decision:
            # the combined answer already holds the impact and the fix, never the classification
            written = self._first == COMBINED_TASK and _enriched(merged)
            merged = self._enrich(payload, facts, merged, written=written)
        return Outcome(
            verdict=merged,
            provenance=provenance,
            consensus=summary,
            preconditions=winner.preconditions,
            discovered=(
                self._discover(payload, facts, merged) + self._authz(payload, facts, merged)
            )[:MAX_DISCOVERED],
        )

    def _ask_again(
        self,
        payload: SanitisedPayload,
        facts: CandidateFacts,
        name: str,
        first: ConsensusResult,
        sample: _Sample,
    ) -> _Sample | None:
        """The second look at ``first``: the same payload, argued from the other side.

        The payload is the one the answers are about, so nothing further is disclosed; only the
        number of requests grows, within ``llm.verify_share`` and the budget. ``None`` when a
        limit, a block or a failure left the question without an answer.
        """
        if not self._quota.take(SECOND_LOOK):
            self.counts.task_share_spent += 1
            self.counts.second_looks_unanswered += 1
            return None
        self.counts.second_looks += 1
        answer, failure = self._triage_once(
            payload,
            facts,
            PERSPECTIVES[0],
            name,
            rounds=sample.provenance.context_rounds,
            challenge="confirmation" if first.decision else "dismissal",
        )
        self.counts.follow_ups_over_budget += failure == OVER_BUDGET
        self.counts.second_looks_unanswered += answer is None
        return answer

    # -- discovery -------------------------------------------------------------------------

    def discover(self, payload: SanitisedPayload, *, check: bool = False) -> Discovery:
        """Ask what stands out in a function no rule flagged (issue 247).

        The discover task is asked directly: there is no finding, so there is nothing to triage.
        With ``check`` every issue it names is then judged on its own, over the same payload,
        within the quota of the scan. Nothing here can change a finding, whatever the answers say.
        """
        if self._defence.too_long(payload):
            return Discovery(failure=TOO_LONG)
        asked = self._ask_alone(DISCOVER_TASK, DiscoverAnswer, payload)
        if isinstance(asked, str):
            return Discovery(failure=asked)
        answer, request, result = asked
        self.counts.functions_discovered += 1
        found = self._hotspots(answer, payload)
        if check:
            found = tuple(self._checked(payload, item) for item in found)
        provenance = self._provenance(DISCOVER_TASK, request, result, payload)
        return Discovery(provenance=provenance, hotspots=found)

    def routes(self, payload: SanitisedPayload) -> RouteLook:
        """Ask about the routes of one router whose guard the analysis could not verify (E17).

        The answer names rows of the table by their stand-ins. It is a suggestion: the restore
        stage compares it with what the analysis knows, and it never changes a finding.
        """
        asked = self._ask_alone(AUTHZ_TASK, AuthzAnswer, payload)
        if isinstance(asked, str):
            return RouteLook(failure=asked)
        answer, request, result = asked
        self.counts.routers_asked += 1
        found = tuple(
            RouteSuggestion(
                route_token=item.route_token,
                missing_guard=item.missing_guard,
                broken_object_level=item.broken_object_level,
                confidence=item.confidence,
            )
            for item in answer.findings
            if item.missing_guard or item.broken_object_level
        )
        provenance = self._provenance(AUTHZ_TASK, request, result, payload)
        return RouteLook(provenance=provenance, suggestions=found)

    def _look(
        self, name: str, payload: SanitisedPayload, repair: str = ""
    ) -> tuple[PreparedRequest, Dispatch] | str:
        """One request of a task that stands on its own and its answer, or the failure code."""
        if self._defence.halted:
            return HALTED
        bound = _Bound(self._task(name), canary=self._canary, repair=repair)
        try:
            request, result = self._dispatch(bound, payload)
        except (PromptBoundaryError, BoundaryForgery):
            self.counts.rejected += 1
            return "invalid"
        except PromptTooLarge:
            self.counts.prompt_too_large += 1
            return PROMPT_TOO_LARGE
        if result.kind != "answered":
            return OVER_BUDGET if result.error_kind == BUDGET_EXHAUSTED else result.kind
        return request, result

    def _checked(self, payload: SanitisedPayload, item: DiscoveredHotspot) -> DiscoveredHotspot:
        """``item`` with the outcome of a question about it alone."""
        if not self._quota.take(CHECKS):
            return item
        facts = replace(CandidateFacts.from_payload(payload), cwe=(int(item.cwe),))
        sample, failure = self._triage_once(
            payload, facts, PERSPECTIVES[0], TRIAGE_TASK, suggestion=(int(item.cwe), item.line)
        )
        if sample is None:
            self.counts.follow_ups_over_budget += failure == OVER_BUDGET
            return item
        confirmed = sample.verdict.is_vulnerable is True
        self.counts.suggestions_checked += 1
        self.counts.suggestions_confirmed += confirmed
        return item.model_copy(
            update={"verification": "confirmed" if confirmed else "not_confirmed"}
        )

    def _hotspots(
        self, answer: DiscoverAnswer, payload: SanitisedPayload
    ) -> tuple[DiscoveredHotspot, ...]:
        """The issues of ``answer`` that name a weakness and a line the payload has."""
        lines = payload.text.line_count
        own = self._task(DISCOVER_TASK).last_own_words
        found = tuple(
            DiscoveredHotspot(
                line=item.line,
                cwe=item.cwe,
                title=clean_prose(item.title, own) or f"Possible CWE-{item.cwe}",
                reason=clean_prose(item.reason, own)[:300] or NO_REASON,
            )
            for item in answer.hotspots
            if item.cwe > 0 and item.line <= lines
        )[:MAX_DISCOVERED]
        self.counts.discovered += len(found)
        return found

    def _authz(
        self, payload: SanitisedPayload, facts: CandidateFacts, verdict: LLMVerdict
    ) -> tuple[DiscoveredHotspot, ...]:
        """The authorisation review of an access-control candidate, as unconfirmed suggestions.

        Only a candidate whose CWE is an authorisation class is asked, and only with ``authz``
        enabled and within its quota. A route reached without a guard, or an object identifier
        used without an ownership check, becomes one suggestion on its first cited line; the route
        token is a stand-in that restoration turns back into the real name.
        """
        if AUTHZ_TASK not in self._enabled or not AUTHZ_CWES.intersection(facts.cwe):
            return ()
        prior = f"is_vulnerable: {verdict.is_vulnerable}{_REASONING}{verdict.reasoning}"
        answer = self._enrich_call(AUTHZ_TASK, AuthzAnswer, payload, facts, prior)
        if answer is None:
            return ()
        found: list[DiscoveredHotspot] = []
        for item in answer.findings:
            if not (item.missing_guard or item.broken_object_level):
                continue
            cwe = next((c for c in item.cwe if c > 0), 862 if item.missing_guard else 639)
            title = (
                f"{item.route_token} reaches its handler without an authorisation guard"
                if item.missing_guard
                else f"{item.route_token} uses a request object id without an ownership check"
            )
            found.append(
                DiscoveredHotspot(
                    line=item.cited_lines[0],
                    cwe=cwe,
                    title=scrub_text(title)[:120],
                    reason=f"Model confidence: {item.confidence.value}.",
                    task="authz",
                )
            )
        self.counts.authz_flagged += len(found)
        return tuple(found[:MAX_DISCOVERED])

    def _discover(
        self, payload: SanitisedPayload, facts: CandidateFacts, verdict: LLMVerdict
    ) -> tuple[DiscoveredHotspot, ...]:
        """The discover task over a hotspot slice: at most five issues on lines the payload has.

        Only a discovery slice (strategy ``hotspot``) is asked, and only when ``discover`` is
        enabled; the call takes its share of the per-scan quota, so it cannot starve triage. A
        hotspot with no CWE is dropped here; restoration drops one whose line cannot be anchored
        to a real file line (the LLM layer never reads the payload text, I2).
        """
        if "discover" not in self._enabled or payload.facts is None:
            return ()
        if payload.facts.strategy != DISCOVERY_STRATEGY:
            return ()
        prior = f"is_vulnerable: {verdict.is_vulnerable}{_REASONING}{verdict.reasoning}"
        answer = self._enrich_call("discover", DiscoverAnswer, payload, facts, prior)
        if answer is None:
            return ()
        return self._hotspots(answer, payload)

    def _carry_enrichment(self, merged: LLMVerdict, verdicts: list[LLMVerdict]) -> LLMVerdict:
        """Combined mode: keep the impact and remediation one vulnerable sample already wrote."""
        if _enriched(merged):
            self.counts.enriched += 1
            return merged
        for each in verdicts:
            if each.is_vulnerable and _enriched(each):
                self.counts.enriched += 1
                return merged.model_copy(
                    update={
                        "impact": each.impact,
                        "remediation": each.remediation,
                        "secure_example": each.secure_example,
                    }
                )
        return merged

    def _context_loop(self, first: _Sample, perspective: str) -> _Sample:
        """Ask again with the code the model requested; the last accepted answer is returned.

        At most ``max_context_rounds`` expansions are requested, then at most one closing request,
        so a candidate's triage costs at most ``max_context_rounds + 2`` answers.
        """
        current = first
        if self._expand is None or self._rounds == 0:
            return current
        for number in range(1, self._rounds + 1):
            if not wants_context(current.verdict):
                return current
            wider = self._expand(current.payload, current.verdict.needs_context)
            if wider is None:
                break
            self.counts.context_rounds += 1
            again, failure = self._triage_once(
                wider, CandidateFacts.from_payload(wider), perspective, rounds=number
            )
            if again is None:
                self.counts.follow_ups_over_budget += failure == OVER_BUDGET
                return current  # blocked, failed or unusable: the last accepted answer stands
            current = again
        if current.verdict.is_vulnerable is None:
            self.counts.context_closed += 1
            final, failure = self._triage_once(
                current.payload,
                CandidateFacts.from_payload(current.payload),
                perspective,
                closing=True,
                rounds=current.provenance.context_rounds,
            )
            self.counts.follow_ups_over_budget += failure == OVER_BUDGET
            if final is not None:
                current = final
        return current

    def _enrich(
        self,
        payload: SanitisedPayload,
        facts: CandidateFacts,
        verdict: LLMVerdict,
        *,
        written: bool = False,
    ) -> LLMVerdict:
        """The enabled follow-up tasks; ``written``: impact and remediation are there already."""
        prior = (
            f"is_vulnerable: {verdict.is_vulnerable}\nconfidence: {verdict.confidence.value}"
            f"{_REASONING}{verdict.reasoning}"
        )
        impact, remediation = verdict.impact, verdict.remediation
        example = verdict.secure_example
        done = False
        if "explain" in self._enabled and not written:
            explained = self._enrich_call("explain", ExplainAnswer, payload, facts, prior)
            if explained is not None:
                own = self._task("explain").last_own_words
                impact = clean_prose(_impact_text(explained), own)
                done = True
        if "remediate" in self._enabled and not written:
            fixed = self._enrich_call("remediate", RemediateAnswer, payload, facts, prior)
            if fixed is not None:
                own = self._task("remediate").last_own_words
                remediation = clean_prose(_remediation_text(fixed), own)
                example = _example(fixed.secure_example, fixed.secure_example_language)
                done = True
        cwe = verdict.cwe
        if "classify" in self._enabled:
            classified = self._enrich_call("classify", ClassifyAnswer, payload, facts, prior)
            if classified is not None:
                cwe = self._classified_cwe(classified, verdict.cwe)
        if done:
            self.counts.enriched += 1
        return verdict.model_copy(
            update={
                "impact": impact[:MAX_IMPACT],
                "remediation": remediation[:MAX_REMEDIATION],
                "secure_example": example,
                "cwe": cwe,
            }
        )

    def _classified_cwe(self, answer: ClassifyAnswer, current: tuple[int, ...]) -> tuple[int, ...]:
        """The classification's CWEs first, then the triage ones; a refused answer changes nothing.

        A pillar or catch-all identifier refuses the whole answer (``classification_problem``);
        the refusal is counted, never replaced by a guess.
        """
        if classification_problem(answer) is not None or answer.primary_cwe <= 0:
            self.counts.classification_rejected += 1
            return current
        self.counts.classified += 1
        ordered = (answer.primary_cwe, *answer.related_cwes, *current)
        return tuple(dict.fromkeys(c for c in ordered if c > 0))[:MAX_CWES]


def _reason(prefix: str, error: ValidationError, schema: object) -> str:
    """``prefix`` with the first failing field and error type (our own names, never the value)."""
    first = error.errors(include_url=False, include_input=False)[:1]
    if not first:
        return prefix
    fields = [part for part in first[0].get("loc", ()) if isinstance(part, str)]
    known = field_names(schema)
    where = ".".join(part if part in known else "unknown_field" for part in fields)
    return f"{prefix}:{where or 'answer'}:{first[0].get('type', 'invalid')}"


def _summary(result: ConsensusResult, samples: Sequence[_Sample]) -> ConsensusSummary:
    """The record of a vote, with the request each answer belongs to."""
    asked_twice = result.second_look not in {None, "unanswered"}
    last = len(samples) - 1
    return ConsensusSummary(
        votes=tuple(
            SampleVote(
                is_vulnerable=sample.verdict.is_vulnerable,
                confidence=sample.verdict.confidence,
                role="second_look" if asked_twice and position == last else "sample",
                ledger_seq=sample.provenance.ledger_seq,
                from_cache=sample.provenance.from_cache,
            )
            for position, sample in enumerate(samples)
        ),
        decision=result.decision,
        tie=result.tie,
        second_look=result.second_look,
    )


def judged_together(answers: Sequence[tuple[str, str, Outcome]]) -> Outcome:
    """The outcome of one candidate that several models judged: ``(provider, model, outcome)``.

    When none of them answered it is the outcome of the first, with its failure code. Otherwise
    every model is recorded: what it decided, or why it gave no answer.
    """
    given = [each.verdict is not None and each.provenance is not None for *_, each in answers]
    judged = [outcome for (*_, outcome), took in zip(answers, given, strict=True) if took]
    if not judged:
        return answers[0][2]
    verdicts = [cast("LLMVerdict", each.verdict) for each in judged]
    result = across_models(
        [
            ModelAnswer(verdict, each.decision)
            for verdict, each in zip(verdicts, judged, strict=True)
        ]
    )
    shown = judged[result.shown]
    votes: list[SampleVote] = []
    opinions: list[ModelOpinion] = []
    for provider, model, outcome in answers:
        summary, verdict, source = outcome.consensus, outcome.verdict, outcome.provenance
        if verdict is None or source is None:
            opinions.append(
                ModelOpinion(
                    provider=provider, model=model_word(model), failure=outcome.failure or "failed"
                )
            )
            continue
        own = summary.votes if summary is not None else ()
        votes += [each.evolve(provider=provider, model=model_word(source.model)) for each in own]
        opinions.append(
            ModelOpinion(
                provider=provider,
                model=model_word(source.model),
                is_vulnerable=outcome.decision,
                confidence=verdict.confidence,
                samples=len(own),
                second_look=None if summary is None else summary.second_look,
            )
        )
    first = shown.consensus
    if first is None:
        raise ValueError("a reviewed candidate has a record of its votes")
    verdict = cast("LLMVerdict", shown.verdict)
    return replace(
        shown,
        verdict=verdict.model_copy(update={"confidence": result.confidence}),
        consensus=ConsensusSummary(
            votes=tuple(votes),
            decision=result.decision,
            tie=first.tie,
            second_look=first.second_look,
            models=tuple(opinions),
        ),
        others=tuple(
            OtherAnswer(verdict=said, provenance=cast("ReviewProvenance", each.provenance))
            for said, each in zip(verdicts, judged, strict=True)
            if each is not shown
        ),
    )


def _enriched(verdict: LLMVerdict) -> bool:
    return bool(verdict.impact.strip() or verdict.remediation.strip())


def verdict_of(answer: ReviewAnswer) -> LLMVerdict:
    """The ``LLMVerdict`` of a combined-review answer, in pseudonym space.

    The impact and remediation text is composed the way the separate explain and remediate tasks
    compose theirs, and is left empty for a verdict that is not vulnerable.

    Raises:
        ValueError: the answer breaks the verdict model (for example ``is_vulnerable`` null
            without a context request).
    """
    impact = remediation = ""
    example = None
    if answer.is_vulnerable:
        impact = _impact_text(
            ExplainAnswer(
                analysis="",
                impact=answer.impact,
                attack_scenario=answer.exploit_scenario,
                affected_assets=(),
                severity=answer.severity,
                exploit_preconditions="",
            )
        )
        if impact:
            impact = f"{impact}\n\nModel-assessed severity: {answer.severity}."
        remediation = _remediation_text(
            RemediateAnswer(
                analysis="",
                guidance=answer.remediation,
                secure_example=answer.secure_example,
                secure_example_language=answer.secure_example_language,
                defence_in_depth=(),
            )
        )
        example = _example(answer.secure_example, answer.secure_example_language)
    return LLMVerdict(
        is_vulnerable=answer.is_vulnerable,
        confidence=answer.confidence,
        cwe=tuple(number for number in answer.cwe if number >= 1)[:5],
        reasoning=answer.explanation,
        impact=impact[:MAX_IMPACT],
        remediation=remediation[:MAX_REMEDIATION],
        needs_context=answer.needs_context,
        cited_lines=answer.cited_lines,
        secure_example=example,
        claimed_sanitiser=claimed(answer.is_vulnerable, answer.sanitiser, answer.sanitiser_line),
    )


def _example(code: str, language: str) -> SecureExample | None:
    """The corrected code of an answer, kept apart from the prose so that it can be checked."""
    body = scrub_code(code).strip("\n").rstrip()
    lines = body.split("\n")
    if len(lines) > 2 and lines[0].startswith("```") and lines[-1].strip() == "```":
        # a Markdown block around the code, although only the code was asked for
        body, language = "\n".join(lines[1:-1]), language.strip() or lines[0].strip("` ")[:20]
    if not body.strip():
        return None
    return SecureExample(code=body, language=language.strip())


def _impact_text(answer: ExplainAnswer) -> str:
    parts = [answer.impact.strip()]
    if answer.attack_scenario.strip():
        parts.append(f"Attack scenario: {answer.attack_scenario.strip()}")
    if answer.affected_assets:
        parts.append("Affected: " + "; ".join(answer.affected_assets))
    if answer.exploit_preconditions.strip():
        parts.append(f"Preconditions: {answer.exploit_preconditions.strip()}")
    return "\n\n".join(part for part in parts if part)


def _remediation_text(answer: RemediateAnswer) -> str:
    parts = [answer.guidance.strip()]
    if answer.defence_in_depth:
        parts.append(
            "Defence in depth:\n" + "\n".join(f"- {item}" for item in answer.defence_in_depth)
        )
    return "\n\n".join(part for part in parts if part)


__all__ = ["Outcome", "OutputReport", "Reviewer", "answer_text", "judged_together", "verdict_of"]
