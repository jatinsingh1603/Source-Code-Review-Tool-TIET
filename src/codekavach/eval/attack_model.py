"""The model side of an attack: a question, a budget and a way to ask it (#282).

Owning epic: E37.

An attacker is a model that reads recorded payloads and answers a question about them. It is asked
over the same way out as a review: the provider layer builds the request, the egress guard reads the
whole body, the ledger records it and only the transport sends it. The request is built from the
hashes of payloads the scan recorded (``codekavach.privacy.egress.recorded``), so no text that the
scan did not send can be in it.

Two attackers exist. ``ProviderAttacker`` asks a configured provider. ``OfflineAttacker``
(``codekavach.eval.model_attacks``) is no model: it answers from the frequencies of public names and
the keyword classifier, always in the same way.

``Budgeted`` counts every request before it is made. When a budget is used up the rest goes
unasked, and the attack says that its figures are a lower bound. So it does when an answer is
missing for another reason: the guard refused the question, or the model could not be read. An
attacker that cannot be reached at all is given up after ``GIVE_UP_AFTER`` failures in a row, and an
attack that got no answer has no figures: silence says nothing about what a payload gives away.
Answers hold guesses of client names: they stay in memory, are reused within a run for the same
question, and are never written.
"""

import hashlib
import importlib
import json
import tempfile
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any, Final, Literal, Protocol

from codekavach.config import Settings
from codekavach.core.log import get_logger
from codekavach.core.models import PrivacyLevel
from codekavach.core.models.canonical import sha256_hex
from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.pipeline.context import ConsentDecision
from codekavach.core.store.layout import StateLayout
from codekavach.llm.lifecycle import ManagedSession
from codekavach.llm.providers.base import OfflineProvider, ProviderError, RawResponse, unwrap_json
from codekavach.llm.providers.factory import build_provider
from codekavach.llm.providers.request import estimate_tokens
from codekavach.llm.review import answer_text
from codekavach.llm.stages import request_timeout
from codekavach.llm.tasks.base import CandidateFacts
from codekavach.privacy.egress.facts_payload import facts_payload
from codekavach.privacy.egress.ledger import LedgerReader, open_reader
from codekavach.privacy.egress.recorded import recorded_payload

_log = get_logger("codekavach.eval.attack")
SESSION: Final = ("codekavach.privacy.stages", "open_egress_session")
VAULT: Final = "codekavach.privacy.vault.store"
VAULT_PATH: Final = "codekavach.privacy.vault.salt"
OFFLINE: Final = "offline"
QuestionName = Literal["names", "domain", "judge", "rewrite"]
PROMPT_VERSIONS: Final[Mapping[QuestionName, str]] = {
    "names": "v2", "domain": "v2", "judge": "v1", "rewrite": "v2",
}  # fmt: skip
GIVE_UP_AFTER: Final = 3
"""Failures in a row, each with the retries of the provider layer, after which nobody is asked."""
_ONE_QUESTION: Final = frozenset({"unreadable", "not_prepared", "no_judge"})
_ANSWER_TOKENS: Final[Mapping[QuestionName, int]] = {
    "names": 2000, "domain": 1500, "judge": 200, "rewrite": 4000,
}  # fmt: skip


def _strings(limit: int) -> dict[str, object]:
    return {"type": "array", "items": {"type": "string"}, "maxItems": limit}


def _object(properties: Mapping[str, object]) -> dict[str, object]:
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": dict(properties),
        "required": list(properties),
    }


_SCHEMAS: Final[Mapping[QuestionName, dict[str, object]]] = {
    "names": _object(
        {
            "names": {
                "type": "array",
                "items": _object({"token": {"type": "string"}, "guess": {"type": "string"}}),
            }
        }
    ),
    "domain": _object(
        {
            "sector": _strings(3),
            "organisation_type": _strings(3),
            "purpose": _strings(3),
            "entities": _strings(10),
            "summary": {"type": "string"},
        }
    ),
    "judge": _object(
        {name: {"type": "integer"} for name in ("domain", "purpose", "entities", "rules")}
    ),
    "rewrite": _object({"code": {"type": "string"}}),
}


def template(name: QuestionName) -> str:
    """The published wording of a question."""
    file = resources.files("codekavach.eval") / "prompts" / f"{name}_{PROMPT_VERSIONS[name]}.md"
    return file.read_text(encoding="utf-8")


@dataclass(frozen=True, repr=False)
class Question:
    """One question about recorded payloads; the texts are here only for the offline attacker."""

    name: QuestionName
    hashes: tuple[str, ...]
    texts: tuple[str, ...]
    variables: Mapping[str, str] = field(default_factory=dict)
    seed: int = 0
    own: tuple[str, ...] = ()
    """The names of the variables whose text is a constant of the tool, such as a list of labels."""
    structured: bool = False
    """Whether one of the payloads is a configuration file or SQL and no code."""

    def __repr__(self) -> str:
        return f"Question({self.name}, {len(self.hashes)} payloads)"

    def rendered(self, code: str) -> str:
        """The prompt with ``code`` as its material."""
        text = template(self.name)
        for key, value in self.variables.items():
            text = text.replace(f"{{{{{key}}}}}", value)
        return text.replace("{{CODE}}", code)

    @property
    def key(self) -> str:
        """What makes an answer reusable: the payloads, the wording and what was asked of them."""
        parts = [self.name, sha256_hex(template(self.name)), *self.hashes, str(self.seed)]
        parts += [f"{key}={value}" for key, value in sorted(self.variables.items())]
        return hashlib.sha256("\x00".join(parts).encode()).hexdigest()


@dataclass(frozen=True, repr=False)
class Answer:
    """What came back: a JSON object, or the reason there is none."""

    data: Mapping[str, Any] | None = None
    missing: str | None = None
    size: int = 0

    def __repr__(self) -> str:
        return f"Answer({'given' if self.data is not None else self.missing})"


class Attacker(Protocol):
    """Whoever answers the questions."""

    provider: str
    model: str

    def ask(self, question: Question) -> Answer:
        """The answer to ``question``; a failure is an answer without data, never an exception."""
        ...


def read_answer(text: str) -> Answer:
    """The JSON object of an answer; anything else is a missing answer.

    An escaped half of a surrogate pair is valid JSON and no text that can be encoded: it becomes
    a question mark, so that one answer cannot end the run.
    """
    try:
        data = json.loads(unwrap_json(text))
        whole = json.dumps(data, ensure_ascii=False).encode("utf-8", "replace")
        data = json.loads(whole)
    except (ValueError, RecursionError):
        return Answer(missing="unreadable", size=len(text))
    if not isinstance(data, dict):
        return Answer(missing="unreadable", size=len(text))
    return Answer(data, size=len(text))


def _is_outage(missing: str) -> bool:
    """Whether a missing answer says something of the attacker and not of this one question."""
    return missing not in _ONE_QUESTION


@dataclass
class _Outage:
    """Failures in a row; the attacks of one level share it, as they share the attacker."""

    in_a_row: int = 0


@dataclass
class Budgeted:
    """An attacker with a limit on requests and tokens, and the answers it already gave."""

    attacker: Attacker
    max_calls: int
    max_tokens: int
    calls: int = 0
    tokens: int = 0
    not_asked: int = 0
    reused: int = 0
    failures: dict[str, int] = field(default_factory=dict)
    answered: int = 0
    """Questions of the attack itself that got an answer; those to the judge are not counted."""
    unanswered: int = 0
    _answers: dict[str, Answer] = field(default_factory=dict, repr=False)
    _outage: _Outage = field(default_factory=_Outage, repr=False)

    def fresh(self) -> "Budgeted":
        """The same attacker and answers with nothing spent: each attack has its own budget."""
        return Budgeted(
            self.attacker,
            self.max_calls,
            self.max_tokens,
            _answers=self._answers,
            _outage=self._outage,
        )

    def ask(self, question: Question) -> Answer:
        """The answer, or one that says why there is none: ``budget``, ``given_up`` or a failure."""
        answer = self._ask(question)
        if question.name != "judge":
            self.answered += answer.data is not None
            self.unanswered += answer.data is None
        return answer

    def _ask(self, question: Question) -> Answer:
        known = self._answers.get(question.key)
        if known is not None:
            self.reused += 1
            return known
        if self._outage.in_a_row >= GIVE_UP_AFTER:
            self.failures["given_up"] = self.failures.get("given_up", 0) + 1
            return Answer(missing="given_up")
        prompt = question.rendered("\n".join(question.texts))
        need = estimate_tokens(len(prompt.encode("utf-8")))
        if self.calls >= self.max_calls or self.tokens + need > self.max_tokens:
            self.not_asked += 1
            return Answer(missing="budget")
        self.calls += 1
        answer = self.attacker.ask(question)
        self.tokens += need + (estimate_tokens(answer.size) if answer.size else 0)
        if answer.data is None:
            reason = answer.missing or "unknown"
            self.failures[reason] = self.failures.get(reason, 0) + 1
            if not reason.startswith("blocked:"):  # then the attacker was not reached at all
                self._outage.in_a_row = self._outage.in_a_row + 1 if _is_outage(reason) else 0
        else:
            self._outage.in_a_row = 0
            self._answers[question.key] = answer
        return answer

    @property
    def limited(self) -> bool:
        """Whether the budget left something unasked."""
        return self.not_asked > 0

    @property
    def incomplete(self) -> bool:
        """Whether a question of the attack has no answer, so that its figures are a lower bound."""
        return self.unanswered > 0

    @property
    def silent(self) -> str | None:
        """Why the attack has no figures at all, or ``None`` when a question was answered."""
        if self.answered or not self.unanswered:
            return None
        reasons = dict(self.failures)
        if self.not_asked:
            reasons["budget"] = self.not_asked
        said = ", ".join(f"{name} {count}" for name, count in sorted(reasons.items()))
        return f"the attacker answered no question ({said})"

    def record(self, name: QuestionName, seeds: Sequence[int]) -> dict[str, Any]:
        """What a results file says about how the answers came about."""
        return {
            "provider": self.attacker.provider,
            "model": self.attacker.model,
            "prompt": name,
            "prompt_version": PROMPT_VERSIONS[name],
            "prompt_sha256": sha256_hex(template(name)),
            "seeds": list(seeds),
            "calls": self.calls,
            "answers_reused": self.reused,
            "tokens_estimated": self.tokens,
            "max_calls": self.max_calls,
            "max_tokens": self.max_tokens,
            "not_asked": self.not_asked,
            "without_answer": dict(sorted(self.failures.items())),
            "budget_limited": self.limited,
        }


class _Task:
    """A ``Question`` as the provider layer wants a review task."""

    def __init__(self, question: Question) -> None:
        self._question = question
        self.name = f"attack-{question.name}"
        self.prompt_version = PROMPT_VERSIONS[question.name]
        self.max_output_tokens_hint = _ANSWER_TOKENS[question.name]

    def render(self, payload: SanitisedPayload, candidate_facts: CandidateFacts) -> str:
        """The prompt around the recorded text; an attack states no fact about a candidate."""
        del candidate_facts
        return self._question.rendered(payload.text.expose())

    def output_schema(self, *, limits: bool = False) -> dict[str, object]:
        """The JSON Schema of the answer."""
        del limits
        return _SCHEMAS[self._question.name]

    @property
    def prompt_hash(self) -> str:
        """SHA-256 of the wording."""
        return sha256_hex(template(self._question.name))

    def static_text(self, payload: SanitisedPayload) -> tuple[str, ...]:
        """The wording itself. What fills it in is not in here, so the guard reads that too.

        The closed lists of labels are wording: a client's class ``Claims`` is not disclosed by the
        label ``claims-handling``, and a guard that thought so blocked the whole attack.
        """
        del payload
        pieces = template(self._question.name).split("{{")
        lists = (self._question.variables[name] for name in self._question.own)
        return (pieces[0], *(piece.partition("}}")[2] for piece in pieces[1:]), *lists)


class ProviderAttacker:
    """A configured provider that is asked about the payloads of one scan."""

    def __init__(
        self,
        provider_id: str,
        settings: Settings,
        *,
        reader: LedgerReader,
        level: PrivacyLevel,
        dispatch: ManagedSession,
        judge: Callable[[], ManagedSession],
    ) -> None:
        chosen = settings.llm.providers[provider_id]
        self._provider = build_provider(
            provider_id, chosen, model=chosen.model, llm=settings.llm, plugins=settings.plugins
        )
        self._settings = settings
        self._reader = reader
        self._level = level
        self._session = dispatch
        self._judge = judge
        self.provider = provider_id
        self.model = chosen.model or "default"

    def ask(self, question: Question) -> Answer:
        """Send ``question`` through the egress session of the scan."""
        task = _Task(question)
        apart = question.name == "judge"
        try:
            payload = (
                facts_payload([f"payloads: {max(1, len(question.hashes))}"])
                if apart
                else recorded_payload(
                    self._reader, question.hashes, self._level, structured=question.structured
                )
            )
            request = self._provider.prepare(task, payload)
        except (ProviderError, ValueError) as error:
            _log.info("attack_not_prepared", reason=type(error).__name__)
            return Answer(missing="not_prepared")
        self.model = request.model
        provider = self._provider
        respond = (
            (lambda: provider.respond(request)) if isinstance(provider, OfflineProvider) else None
        )
        session = self._judge() if apart else self._session
        result = session.dispatch(
            request,
            provider=provider.id,
            model=request.model,
            task=task.name,
            payload=payload,
            respond=respond,
            static_text=task.static_text(payload),
            wait_seconds=float(self._settings.llm.timeout_seconds),
        )
        if result.kind == "blocked":
            return Answer(missing=f"blocked:{result.block_code}")
        if result.kind != "answered" or not 200 <= (result.status or 0) < 300:
            return Answer(missing=result.error_kind or f"status_{result.status}")
        try:
            text = answer_text(provider, RawResponse(result.status or 0, result.body))
        except (ProviderError, ValueError):
            return Answer(missing="unreadable", size=len(result.body))
        return read_answer(text)


@dataclass(frozen=True, repr=False)
class LiveScan:
    """A scan whose throw-away state directory still exists."""

    state_dir: Path
    scan_id: str
    settings: Settings

    def __repr__(self) -> str:
        return f"LiveScan({self.scan_id})"


@contextmanager
def provider_attacker(
    provider_id: str, live: LiveScan, consent: ConsentDecision | None
) -> Iterator[ProviderAttacker]:
    """``provider_id`` as the attacker of the scan in ``live``, over that scan's vault and ledger.

    The guard therefore refuses a request that holds an original of the scan, and the ledger of the
    throw-away directory shows what the attack sent. The judge compares two descriptions of the
    dataset, which are words of its ground truth: its requests go through a session of their own
    whose vault is empty, because the words of a description may well be names in the code.
    """
    settings = live.settings
    chosen = settings.llm.providers[provider_id]
    module, attribute = SESSION
    opened = getattr(importlib.import_module(module), attribute)

    def session(stack: ExitStack, state: Path) -> ManagedSession:
        egress = stack.enter_context(
            opened(
                settings=request_timeout(settings, chosen),
                state_dir=state,
                scan_id=live.scan_id,
                consent=consent,
            )
        )
        return ManagedSession.for_settings(
            egress,
            chosen,
            limits=settings.llm.budget,
            cache=None,
            max_retries=settings.llm.max_retries,
        )

    with ExitStack() as stack:
        apart: list[ManagedSession] = []

        def judge() -> ManagedSession:
            if not apart:
                state = Path(
                    stack.enter_context(tempfile.TemporaryDirectory(prefix="kavach-judge-"))
                )
                StateLayout(state).ensure()
                path = importlib.import_module(VAULT_PATH).vault_path(state)
                stack.enter_context(
                    importlib.import_module(VAULT).Vault(
                        path,
                        settings.privacy.vault.key_source,
                        settings=settings,
                        create=True,
                    )
                )
                apart.append(session(stack, state))
            return apart[0]

        yield ProviderAttacker(
            provider_id,
            settings,
            reader=open_reader(StateLayout(live.state_dir), settings=settings),
            level=settings.privacy.level,
            dispatch=session(stack, live.state_dir),
            judge=judge,
        )
