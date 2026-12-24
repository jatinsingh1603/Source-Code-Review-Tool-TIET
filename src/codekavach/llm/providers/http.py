"""Shared machinery of the hosted adapters: one request shape, many wire formats (E22-02).

Owning epic: E22.

Every hosted adapter does the same three things: it renders the task prompt for a
``SanitisedPayload`` (never anything else, invariant I2), serialises a vendor-specific body around
it, and adds the authentication and fixed headers. It never sends: the ``PreparedRequest`` goes to
the egress session, which runs the guard, writes the ledger and hands it to the transport (I1).
No module here imports a network library.

**Bodies are canonical JSON** (sorted keys, compact separators, the fields of the answer schema in
their own order) so that the same payload gives the
same bytes, the golden-file tests compare them byte for byte, and the schema text the task reports
as static occurs in the body exactly as the task serialises it.

**Requests are non-streaming.** The guard and the ledger reason about one complete request and one
complete response; every adapter sets the vendor's non-streaming form and a test asserts it.

**Keys live in headers only.** The key is a ``SecretStr`` resolved when the adapter is built; it
goes into the ``authorization``-style header of the prepared request, whose ``repr`` shows no
header, and is never put into a body, a URL or a log line.

**A request can be built differently.** ``prepare`` builds the request the settings ask for. It
also gives the request an ``adjust`` function that builds the request a provider's answer can call
for: without a field the provider refused, with the output limit it names, in the next weaker
structured-output mode, or with more room after a cut-off answer. The lifecycle decides whether to
send it, and it goes through the guard, the ledger and the budget like any other request.

**A prompt that does not fit is not sent.** The size of the body is checked against the model's
context window (``options.context_window`` overrides the adapter's figure); too little room for the
answer the task needs is ``PromptTooLarge``.
"""

import hashlib
from collections.abc import Mapping
from dataclasses import replace
from types import MappingProxyType
from typing import Any, ClassVar, Final

from pydantic import SecretStr

from codekavach import __version__
from codekavach.config.identity import Credential, IdentityMethod
from codekavach.config.models.llm import (
    ProviderKind,
    ProviderSettings,
    ReasoningEffort,
)
from codekavach.core.models.payload import SanitisedPayload, require_sanitised
from codekavach.core.models.verdict import LLMVerdict
from codekavach.llm.providers.base import (
    Adjustment,
    PreparedRequest,
    PromptTooLarge,
    ProviderCapabilities,
    ProviderError,
    RawResponse,
    StructuredMode,
    parse_response,
)
from codekavach.llm.providers.request import RequestSettings, estimate_tokens
from codekavach.llm.schema.dialect import SchemaDialect, SchemaNotPortable, to_dialect
from codekavach.llm.schema.portable import canonical_text
from codekavach.llm.tasks.base import CandidateFacts, ReviewTask

SYSTEM_PROMPT: Final = (
    "You are a meticulous application security reviewer. Follow the user's instructions exactly "
    "and answer only with the JSON object they describe."
)
TOOL_NAME: Final = "record_verdict"
TOOL_DESCRIPTION: Final = "Record the security verdict for the code under review."
TOOL_INSTRUCTION: Final = (
    "Give your answer by calling the record_verdict tool exactly once, and write nothing else."
)
SCHEMA_INSTRUCTION: Final = (
    "Answer with exactly one JSON object and nothing else. It must match this JSON Schema:"
)
# Every request says which program sends it. A provider that accepts only its own list of clients
# has to add this one; CodeKavach never sends the name of another program.
USER_AGENT: Final = f"codekavach/{__version__}"
DEFAULT_ANSWER_TOKENS: Final = 1500  # for a task that does not say how much room it needs
_LIMIT_FIELDS: Final = frozenset({"max_tokens", "max_completion_tokens"})


def schema_text(task: ReviewTask) -> str:
    """The answer schema as the task reports it in its static text, for use inside a string."""
    return canonical_text(task.output_schema())


def schema_hash(text: str) -> str:
    """What tells two answer schemas apart in the response cache; ``text`` is the schema sent."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def account_of(identity: str | None) -> str:
    """What tells two credentials apart in the response cache: a digest, held in memory only."""
    if identity is None:
        return ""
    return hashlib.sha256(b"ck-llm-account-v1\x00" + identity.encode("utf-8")).hexdigest()


def _identity_name(settings: ProviderSettings, secret: SecretStr | None) -> str | None:
    """Who an entry with an ``identity`` signs in as, for ``account_of``; ``None`` without one."""
    found = settings.identity
    if found is None:
        return None
    # the key file of a service account is the account; the other secrets change and it does not
    own = secret if found.method is IdentityMethod.SERVICE_ACCOUNT else None
    parts = (found.method, found.tenant_id, found.client_id, found.role_arn, settings.aws_profile)
    return "\x00".join([*(part or "" for part in parts), own.get_secret_value() if own else ""])


def choose_strategy(capabilities: ProviderCapabilities, pinned: str | None = None) -> str:
    """The structured-output mode to use: the strongest supported, or ``pinned`` if supported.

    Raises:
        ProviderError: ``pinned`` is not a mode this adapter supports.
    """
    if pinned is None:
        return capabilities.best_structured_mode
    if pinned not in StructuredMode.ORDER or pinned not in capabilities.structured_modes:
        raise ProviderError(f"structured_mode_not_supported {pinned}")
    return pinned


def canonical_json(document: Mapping[str, Any]) -> bytes:
    """The body bytes: sorted keys, but an answer's fields in their order; compact, UTF-8."""
    return canonical_text(document).encode("utf-8")


def render(task: ReviewTask, payload: SanitisedPayload) -> tuple[str, str]:
    """``(system, user)``: the task's instructions and its delimited material.

    A task with ``render_parts`` (the templated review tasks) keeps its public rubric in the
    system or instructions slot, apart from the client material, which is the separation its
    injection defence relies on. A task with only ``render`` gets ``SYSTEM_PROMPT``.
    """
    facts = CandidateFacts.from_payload(payload)
    parts = getattr(task, "render_parts", None)
    if callable(parts):
        system, user = parts(payload, facts)
        return str(system), str(user)
    return SYSTEM_PROMPT, task.render(payload, facts)


def schema_name(task: ReviewTask) -> str:
    """The name of the structured-output schema of ``task`` (``triage_verdict``)."""
    return f"{task.name}_verdict"


class HttpProvider:
    """Base class of the hosted adapters; subclasses supply the URL, the body and the auth."""

    kind: ClassVar[ProviderKind]
    capabilities: ProviderCapabilities
    needs_key: ClassVar[bool] = True
    # The reasoning-effort levels the wire format has a word for.
    efforts: ClassVar[frozenset[str]] = frozenset(level.value for level in ReasoningEffort)
    # The mode to try when the provider refuses a mode; other modes step down ``ORDER`` by one.
    weaker_modes: ClassVar[Mapping[str, str]] = MappingProxyType({})
    has_two_limit_fields: ClassVar[bool] = False
    # Whose structured-output mode the schema is written for (``schema.dialect``).
    dialect: ClassVar[SchemaDialect] = SchemaDialect.OPENAI
    signs_requests: ClassVar[bool] = False  # the authentication headers are valid for minutes only

    def __init__(
        self,
        provider_id: str,
        settings: ProviderSettings,
        *,
        api_key: SecretStr | None = None,
        model: str | None = None,
        request: RequestSettings | None = None,
    ) -> None:
        chosen = model or settings.model
        if chosen is None:
            raise ProviderError("model_not_configured")
        base = settings.endpoint  # the host the egress guard checks (ADR-0012)
        if base is None:
            raise ProviderError("base_url_not_configured")
        if self.needs_key and api_key is None and settings.identity is None:
            raise ProviderError("api_key_not_available")
        self.id = provider_id
        self._settings = settings
        self._model = chosen
        self._base = base.rstrip("/")
        # With an identity ``api_key`` is what the egress session signs in with; it is no key that
        # the provider may see, so all this adapter keeps of it is whose it is.
        self._key = api_key if settings.identity is None else None
        self._identity = _identity_name(settings, api_key)
        options = settings.options
        self._options = options
        wanted = request or RequestSettings.resolve(settings)
        if wanted.reasoning_effort is not None and wanted.reasoning_effort not in self.efforts:
            raise ProviderError(f"reasoning_effort_not_supported {wanted.reasoning_effort}")
        self._pinned = wanted.structured_mode is not None
        self._request = replace(
            wanted,
            structured_mode=choose_strategy(self.capabilities, wanted.structured_mode),
            context_window=wanted.context_window or self.capabilities.context_window,
        )

    @property
    def model(self) -> str:
        """The model this adapter asks."""
        return self._model

    # -- what subclasses provide -----------------------------------------------------------

    def url(self) -> str:
        """The endpoint URL of one request."""
        raise NotImplementedError

    def body(
        self, task: ReviewTask, system: str, prompt: str, request: RequestSettings
    ) -> dict[str, Any]:
        """The vendor body around ``prompt`` with the settings of ``request``."""
        raise NotImplementedError

    def schema(self, task: ReviewTask) -> dict[str, object]:
        """The answer schema of ``task`` in the words this service knows."""
        dialect = self.schema_dialect()
        bounds = dialect is SchemaDialect.GRAMMAR
        try:
            return to_dialect(task.output_schema(limits=bounds), dialect)
        except SchemaNotPortable as error:  # names a keyword of the schema, nothing else
            raise ProviderError(str(error)) from None

    def schema_dialect(self) -> SchemaDialect:
        """The dialect for this entry; a subclass may choose by its options."""
        return self.dialect

    def system_text(self, task: ReviewTask, system: str, request: RequestSettings) -> str:
        """``system`` with what the structured-output mode has to state in words."""
        if request.structured_mode == StructuredMode.TOOL:
            return f"{system}\n\n{TOOL_INSTRUCTION}"
        if request.structured_mode in {StructuredMode.JSON_OBJECT, StructuredMode.PROMPT}:
            return f"{system}\n\n{SCHEMA_INSTRUCTION}\n{schema_text(task)}"
        return system

    def shared_head(self, task: ReviewTask, text: str) -> str:
        """The start of the instructions ``text`` that the other requests of ``task`` share."""
        rubric = getattr(task, "rubric_text", None)
        head = str(rubric()) if callable(rubric) else ""
        return head if head and text.startswith(head) else text

    def auth_headers(self, method: str, url: str, body: bytes) -> dict[str, str]:
        """The authentication headers (bearer token unless a subclass says otherwise)."""
        if self._key is None:
            return {}
        return {"authorization": f"Bearer {self._key.get_secret_value()}"}

    def account(self) -> str:
        """Whose credential signs the requests; answers are never shared between two of them."""
        if self._identity is not None:
            return account_of(self._identity)
        return account_of(self._key.get_secret_value() if self._key else None)

    def signed_in_headers(
        self, credential: Credential, method: str, url: str, body: bytes
    ) -> dict[str, str]:
        """The authentication headers with a credential from a sign-in: a bearer token."""
        return {"authorization": f"Bearer {credential.token.get_secret_value()}"}

    # -- the protocol ----------------------------------------------------------------------

    def prepare(self, task: ReviewTask, payload: SanitisedPayload) -> PreparedRequest:
        """The request for ``payload``; does not send."""
        payload = require_sanitised(payload, entry=f"{self.id}.prepare")
        system, prompt = render(task, payload)
        return self._build(task, payload, (system, prompt), self._request)

    def _build(
        self,
        task: ReviewTask,
        payload: SanitisedPayload,
        text: tuple[str, str],
        wanted: RequestSettings,
    ) -> PreparedRequest:
        """The request with ``wanted``, its output limit lowered to what the window leaves."""
        body = canonical_json(self.body(task, *text, wanted))
        input_tokens = estimate_tokens(len(body))
        room = (wanted.context_window or self.capabilities.context_window) - input_tokens
        needed = getattr(task, "max_output_tokens_hint", DEFAULT_ANSWER_TOKENS)
        if room < min(needed, wanted.max_output_tokens):
            raise PromptTooLarge("prompt_exceeds_context_window")
        if room < wanted.max_output_tokens:
            wanted = replace(wanted, max_output_tokens=room)
            body = canonical_json(self.body(task, *text, wanted))
        url = self.url()
        sent_schema = canonical_text(self.schema(task))

        def headers(credential: Credential | None = None) -> dict[str, str]:
            return {
                "content-type": "application/json",
                "accept": "application/json",
                "user-agent": USER_AGENT,
                **(
                    self.auth_headers("POST", url, body)
                    if credential is None
                    else self.signed_in_headers(credential, "POST", url, body)
                ),
            }

        def adjust(change: Adjustment) -> PreparedRequest | None:
            other = self._adjusted(wanted, change)
            if other is None:
                return None
            try:
                built = self._build(task, payload, text, other)
            except PromptTooLarge:  # a weaker mode states the schema in the prompt
                return None
            return None if built.body == body else built

        return PreparedRequest(
            provider=self.id,
            model=self._model,
            method="POST",
            url=url,
            headers=headers(),
            body=body,
            payload_hash=payload.payload_hash,
            task=task.name,
            prompt_version=task.prompt_version,
            prompt_hash=task.prompt_hash,
            candidate_id=str(payload.candidate_id),
            static_text=(*self.static_text(), sent_schema),
            input_tokens=input_tokens,
            output_limit=wanted.max_output_tokens,
            settings_key=wanted.key,
            schema_hash=schema_hash(sent_schema),
            account=self.account(),
            renew=headers if self.signs_requests and self._identity is None else None,
            sign=headers if self._identity is not None else None,
            adjust=adjust,
        )

    def _adjusted(self, sent: RequestSettings, change: Adjustment) -> RequestSettings | None:
        """The settings to try after ``change``, or ``None`` when nothing else is worth sending.

        A refused request loses exactly the settings the answer names, and an output limit above
        what the model gives, or what the prompt leaves of the context window, becomes the figure
        the answer states. When it names none of them
        the structured-output mode is the likely cause, so the next weaker one is tried, without
        the optional settings. A mode the operator pinned stays as it is.
        """
        if change.reason == "truncated":
            return sent.with_more_output()
        if change.states_a_limit:
            return sent.within(change.room or change.most_output, change.window)
        named = change.named
        other = sent
        if "temperature" in named:
            other = replace(other, temperature=None)
        if "effort" in named:
            other = replace(other, reasoning_effort=None)
        if self.has_two_limit_fields and named & _LIMIT_FIELDS:
            other = replace(other, other_limit_field=not sent.other_limit_field)
        if other != sent:
            return other
        if named & _LIMIT_FIELDS:
            return None  # the output limit itself was refused; another mode would not change it
        mode = sent.structured_mode if self._pinned else self._weaker(str(sent.structured_mode))
        return replace(sent, structured_mode=mode, temperature=None, reasoning_effort=None)

    def _weaker(self, mode: str) -> str:
        if mode in self.weaker_modes:
            return self.weaker_modes[mode]
        order: list[str] = [
            m for m in StructuredMode.ORDER if m in self.capabilities.structured_modes
        ]
        return order[min(order.index(mode) + 1, len(order) - 1)]

    def parse(self, raw: RawResponse) -> LLMVerdict:
        """The verdict in ``raw``."""
        return parse_response(raw)

    def static_text(self) -> tuple[str, ...]:
        """Fixed text this adapter adds to every body; none of it derives from client code."""
        return (SYSTEM_PROMPT, TOOL_NAME, TOOL_DESCRIPTION, TOOL_INSTRUCTION, SCHEMA_INSTRUCTION)
