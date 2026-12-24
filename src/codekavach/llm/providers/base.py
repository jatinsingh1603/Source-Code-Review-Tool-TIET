"""The provider protocol: build a request from a sanitised payload, parse a response.

Owning epic: E13. MVP; extended by E22, which adds the hosted adapters, token budgets, cost
estimation and response caching.

**A provider prepares and parses; it does not send.** ``prepare`` takes a
``SanitisedPayload`` (never a slice or a candidate, invariant I2) and returns a
``PreparedRequest``: the serialised body that the egress guard will scan and the transport will
send. ``parse`` turns a ``RawResponse`` into an ``LLMVerdict``. Opening a connection belongs to
``codekavach.privacy.egress.transport`` alone (I1), and a provider cannot send because it never
holds a ticket. The two offline providers, ``mock`` and
``replay``, add a ``respond`` method that answers from memory or from disk; the stage calls it only
for a provider whose settings say it is not remote.

``PreparedRequest`` carries what a ledger entry and a provenance record need (provider, model,
payload hash, task, prompt version and hash) and nothing from the client's code.
"""

import json
import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, Final, Literal, Protocol, runtime_checkable

from pydantic import ValidationError

from codekavach.config import Settings
from codekavach.config.models.llm import COMMANDS_NOT_ALLOWED, ProviderKind
from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.models.verdict import LLMVerdict
from codekavach.llm.schema.portable import canonical_text
from codekavach.llm.schema.problems import Problem, problems_of
from codekavach.llm.schema.triage import TriageAnswer
from codekavach.llm.tasks.base import ReviewTask

MAX_RESPONSE_BYTES: Final = 1_048_576
OFFLINE_KINDS: Final = frozenset({ProviderKind.MOCK, ProviderKind.REPLAY})
SUPPORTED_KINDS: Final = frozenset(ProviderKind)  # every kind has an adapter (see registry)


class ProviderError(Exception):
    """A provider could not prepare a request or parse a response; ``reason`` is the message."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class ProviderParseError(ProviderError):
    """The response is not a schema-valid verdict. The message never repeats the response text.

    ``problems`` says what the next request should ask to correct, when that is known.
    """

    def __init__(self, reason: str, problems: tuple[Problem, ...] = ()) -> None:
        super().__init__(reason)
        self.problems = problems


class ProviderRefused(ProviderParseError):  # noqa: N818 - the name is the issue's wording
    """The model declined to answer (a content-policy refusal); never retried or repaired."""


class ProviderTruncated(ProviderParseError):  # noqa: N818 - named like its siblings
    """The answer was cut off: the output limit was reached, or the context window was full."""


class PromptTooLarge(ProviderError):  # noqa: N818 - named like its siblings
    """The prompt leaves no room for an answer in the model's context window.

    Raised before anything is sent, or for an answer in which the provider says so.
    """


class ProviderUnavailable(ProviderParseError):  # noqa: N818 - the name is the issue's wording
    """The provider answered with an error status (unauthorised, rate limited, server error)."""

    def __init__(self, reason: str, status: int = 0) -> None:
        super().__init__(reason)
        self.status = status


class StructuredMode:
    """How an adapter asks for a verdict-shaped answer, strongest first."""

    JSON_SCHEMA: Final = "json_schema"  # strict schema-constrained decoding
    TOOL: Final = "tool"  # an offered tool with a strict input schema, asked for in the prompt
    FORCED_TOOL: Final = "forced_tool"  # a forced tool call; current Claude models refuse it
    JSON_OBJECT: Final = "json_object"  # any JSON object; the schema is stated in the prompt
    PROMPT: Final = "prompt"  # the schema is stated in the prompt only

    ORDER: Final = (JSON_SCHEMA, TOOL, FORCED_TOOL, JSON_OBJECT, PROMPT)


@dataclass(frozen=True, slots=True)
class Adjustment:
    """What the provider's answer said was wrong with a request, so one other can be built.

    ``rejected`` is a 400 or 422: ``named`` holds the request fields its body mentions, out of
    ``ADJUSTABLE_FIELDS``, ``most_output`` the largest output limit it says the model takes,
    ``window`` the context window it states and ``room`` what the prompt leaves of it.
    ``truncated`` is an answer cut off at the output limit.
    """

    reason: Literal["rejected", "truncated"]
    named: frozenset[str] = frozenset()
    most_output: int | None = None
    window: int | None = None
    room: int | None = None

    @property
    def states_a_limit(self) -> bool:
        """Whether the answer says how large the request may be."""
        return any(each is not None for each in (self.most_output, self.window, self.room))

    def for_other_prompts(self) -> "Adjustment":
        """The same change without what holds for one prompt only."""
        if self.room is None:
            return self
        return Adjustment(self.reason, window=self.window)


ADJUSTABLE_FIELDS: Final = ("temperature", "effort", "max_tokens", "max_completion_tokens")
_MAX_ERROR_BYTES: Final = 65_536
_MAX_ERROR_STRING: Final = 1000
_MAX_ERROR_STRINGS: Final = 200
# Where a server repeats the request it refused (the validation errors of FastAPI and vLLM). That is
# the client's code, which may itself talk about models, filters and token limits.
_ECHOES: Final = frozenset({"input", "ctx", "body", "request"})
# An identifier that differs between two answers with the same message.
_REQUEST_ID: Final = re.compile(r"(?<![\w-])(?=[\w-]*\d)[\w-]{12,}+")
# The words in which a refusal states the largest output the model gives: Anthropic ("max_tokens:
# 8192 > 4096, which is ..."), OpenAI ("supports at most 4096 completion tokens"), Bedrock ("exceeds
# the model limit of 4096").
_MOST_OUTPUT: Final = re.compile(
    r"max_tokens: \d{1,9} > (\d{3,7})\b"
    r"|at most (\d{3,7}) (?:completion|output) tokens"
    r"|maximum tokens you requested exceeds the model limit of (\d{3,7})\b"
)
# The words in which a refusal states the context window and the size of the prompt, so that the
# room for an answer is their difference: vLLM, OpenAI and servers that copied it, Anthropic.
_ROOM: Final = tuple(
    re.compile(words)
    for words in (
        r"maximum context length is (?P<window>\d{1,9}) tokens and your request has "
        r"(?P<prompt>\d{1,9}) input tokens",
        r"maximum context length is (?P<window>\d{1,9}) tokens[^()]{0,120}"
        r"\((?P<prompt>\d{1,9}) in (?:the |your )?(?:messages|prompt|input)",
        r"exceed context limit: (?P<prompt>\d{1,9}) \+ \d{1,9} > (?P<window>\d{1,9})",
    )
)
_LEAST_ROOM: Final = 256  # below this no answer to any task fits


def _error_text(body: bytes) -> str:
    """What an error answer says: its strings in order, each cut, without an echoed request."""
    raw = body[:_MAX_ERROR_BYTES].decode("utf-8", errors="replace")
    try:
        document = json.loads(raw)
    except (ValueError, RecursionError):
        return raw[:_MAX_ERROR_STRING]
    said: list[str] = []
    waiting = [document]
    while waiting and len(said) < _MAX_ERROR_STRINGS:
        node = waiting.pop()
        if isinstance(node, str):
            said.append(node[:_MAX_ERROR_STRING])
        elif isinstance(node, dict):
            waiting.extend(reversed([v for key, v in node.items() if key not in _ECHOES]))
        elif isinstance(node, list):
            waiting.extend(reversed(node))
    return "\n".join(said)


def rejection_of(body: bytes) -> Adjustment:
    """The adjustment a 400 or 422 answer asks for; only fixed names and one number are read."""
    text = _error_text(body).lower()
    named = {name for name in ADJUSTABLE_FIELDS if name in text}
    if "thinking" in text:  # what Ollama and Gemini call the reasoning effort
        named.add("effort")
    limit = _MOST_OUTPUT.search(text)
    most = next((int(group) for group in limit.groups() if group), None) if limit else None
    window, room = _room_left(text)
    return Adjustment("rejected", frozenset(named), most, window, room)


def _room_left(text: str) -> tuple[int | None, int | None]:
    """The context window a refusal states and what the prompt leaves of it for the answer."""
    for words in _ROOM:
        found = words.search(text)
        if found is not None:
            window = int(found["window"])
            return window, window - int(found["prompt"])
    return None, None


# What an error answer can say besides "this request is malformed". None of these is mended by
# building the request differently, and each has a name of its own for the reader of the scan.
Complaint = Literal["filtered", "prompt_too_long", "schema_not_enforced"]
_COMPLAINT_STATUSES: Final = frozenset({400, 403, 413, 422})
_COMPLAINTS: Final[tuple[tuple[Complaint, re.Pattern[str]], ...]] = (
    # Azure answers 400 with the code content_filter when its filter stops the prompt; OpenAI and
    # gateways have codes of their own, OpenRouter and xAI a sentence.
    (
        "filtered",
        re.compile(
            r"\bcontent_filter\b|responsibleaipolicyviolation|\bcontent_policy_violation\b"
            r"|\b(?:prompt|input) was flagged\b|\bcontent violates usage guidelines\b",
            re.IGNORECASE,
        ),
    ),
    # Bedrock's form of the stop reason schema_enforcement_failed: the request is valid.
    (
        "schema_not_enforced",
        re.compile(r"response could not be completed to match the schema", re.IGNORECASE),
    ),
    # OpenAI and compatible servers, Anthropic, Bedrock and Gemini, in this order.
    (
        "prompt_too_long",
        re.compile(
            r"\bcontext_length_exceeded\b|maximum context length is \d"
            r"|\bprompt is too long\b|\binput is too long for requested model\b"
            r"|exceed context limit"
            r"|input token count[^{}]{0,40}exceeds the maximum",
            re.IGNORECASE,
        ),
    ),
)


def complaint_of(status: int, body: bytes) -> Complaint | None:
    """What an error answer says about the material itself, if it does; the text is not kept."""
    if status not in _COMPLAINT_STATUSES:
        return None
    text = _error_text(body)
    name = next((name for name, words in _COMPLAINTS if words.search(text)), None)
    if status == 413:
        return name or "prompt_too_long"
    if name == "prompt_too_long" and (_room_left(text.lower())[1] or 0) >= _LEAST_ROOM:
        return None  # it is the output limit that does not fit beside this prompt
    return name


# Error codes of a spent account. They come with the status of a rate limit, but no waiting inside
# a scan ends them.
_ACCOUNT_SPENT: Final = re.compile(r"\binsufficient_quota\b|\benforced_spend_limit_reached\b")


def account_spent(body: bytes) -> bool:
    """Whether an error answer says that the account's quota or spend limit is used up."""
    return _ACCOUNT_SPENT.search(_error_text(body)) is not None


def same_complaint(first: bytes, second: bytes) -> bool:
    """Whether two error answers carry the same message, request identifiers aside."""
    one, other = (_REQUEST_ID.sub("", _error_text(body)) for body in (first, second))
    return one == other


# How providers and gateways say that a model is unknown or not offered to the caller's key. The
# answers have no common form: error codes (OpenAI, Azure, Anthropic) or a sentence only (New API
# gateways such as AgentRouter, Ollama, Gemini, xAI, Bedrock).
_MODEL_UNKNOWN: Final = re.compile(
    r"model_not_found|model_not_available|unknown_model|invalid_model|deploymentnotfound"
    r"|no available channel for model|无可用渠道"
    r"|model identifier is invalid"
    r"|\b(?:no|not have) access to (?:the )?model\b|无权访问模型"
    r"|not_found_error.{0,80}\bmodel: "
    r"|\bmodels?\b[^{}]{0,200}?\b(?:does not exist|(?:is |was )?not found)\b"
    r"|\bmodel\W{1,4}[\w./:-]{1,120}\W{1,4}is not (?:supported|available)\b",
    re.IGNORECASE | re.DOTALL,
)
# These statuses are about the key or the rate, whatever the text says.
_NOT_ABOUT_THE_MODEL: Final = frozenset({401, 408, 429})


def model_unknown(status: int, body: bytes) -> bool:
    """Whether an answer says that the requested model is unknown or not offered to this key.

    Gateways use any error status for it, 503 included, so the status alone does not tell it from
    an outage or from a wrong path. The text is only searched, never kept.
    """
    if 200 <= status < 400 or status in _NOT_ABOUT_THE_MODEL:
        return False
    return _MODEL_UNKNOWN.search(_error_text(body)) is not None


# How a gateway says that it serves only the clients on its own list. AgentRouter answers 401 with
# this error type; nothing is wrong with the key.
_CLIENT_REFUSED: Final = re.compile(
    r"\bunauthorized_client_error\b|\bunauthorized client detected\b", re.IGNORECASE
)


def client_refused(status: int, body: bytes) -> bool:
    """Whether an answer says that the provider does not accept this program as a client."""
    return status in {401, 403} and _CLIENT_REFUSED.search(_error_text(body)) is not None


def stored_by_provider(body: bytes) -> bool:
    """Whether a Responses API answer reports ``store: true``."""
    try:
        document = _document(body)
    except ProviderParseError:
        return False
    return (
        isinstance(document, dict)
        and document.get("object") == "response"
        and document.get("store") is True
    )


@dataclass(frozen=True, slots=True)
class ProviderCapabilities:
    """What a provider can do, read by the stage and by the policy."""

    structured_output: bool
    context_window: int
    tool_calling: bool = False
    batch: bool = False
    local: bool = False
    structured_modes: tuple[str, ...] = (StructuredMode.PROMPT,)
    streaming: bool = False

    @property
    def best_structured_mode(self) -> str:
        """The strongest structured-output mode this adapter supports."""
        for mode in StructuredMode.ORDER:
            if mode in self.structured_modes:
                return mode
        return StructuredMode.PROMPT


@dataclass(frozen=True, slots=True, repr=False)
class PreparedRequest:
    """The request a provider built: structurally an ``OutboundRequest`` for the transport."""

    provider: str
    model: str
    method: str
    url: str
    headers: Mapping[str, str]
    body: bytes
    payload_hash: str
    task: str
    prompt_version: str
    prompt_hash: str
    candidate_id: str = field(default="")
    # SHA-256 over the render options that change the prompt but not the payload (the review
    # perspective, the earlier answer, the context notice); part of the response cache key.
    variant_hash: str = field(default="")
    # A question of its own about the same payload, never answered by the recording of the first:
    # ``second_look`` (``llm.verify``) or ``suggestion_<cwe>_<line>`` (``llm.discovery_verify``).
    look: str = ""
    # The adapter's own fixed text in the body (never the client's), for the egress guard.
    static_text: tuple[str, ...] = ()
    # The worst case this request can use: the estimated input and the output limit it carries.
    input_tokens: int = 0
    output_limit: int = 0
    # The settings that shape the answer, in one line, for the response cache and the log.
    settings_key: str = ""
    # The digest of the answer schema, and one of the credential: both for the response cache only.
    schema_hash: str = ""
    account: str = ""
    # The headers of one attempt, for a service whose signature carries the time it was made.
    renew: "Callable[[], Mapping[str, str]] | None" = field(default=None, compare=False)
    # Builds the request an ``Adjustment`` allows, or ``None`` when there is none.
    adjust: "Callable[[Adjustment], PreparedRequest | None] | None" = field(
        default=None, compare=False
    )

    # Turns what came back into the envelope ``parse`` reads, for an answer that is not one yet: the
    # output of a command (see ``cli_bridge``). It adds nothing and never raises.
    decode: "Callable[[RawResponse], RawResponse] | None" = field(default=None, compare=False)

    def __repr__(self) -> str:
        return (
            f"PreparedRequest(provider={self.provider!r}, task={self.task!r}, "
            f"payload={self.payload_hash[:12]}, bytes={len(self.body)})"
        )

    __str__ = __repr__


@dataclass(frozen=True, slots=True, repr=False)
class RawResponse:
    """What came back, before parsing."""

    status: int
    body: bytes
    headers: Mapping[str, str] = field(default_factory=dict)

    def __repr__(self) -> str:
        return f"RawResponse(status={self.status}, bytes={len(self.body)})"

    __str__ = __repr__


@runtime_checkable
class LLMProvider(Protocol):
    """An adapter for one provider kind."""

    id: str
    capabilities: ProviderCapabilities

    def prepare(self, task: ReviewTask, payload: SanitisedPayload) -> PreparedRequest:
        """Build the request for ``payload``; does not send."""
        ...

    def parse(self, raw: RawResponse) -> LLMVerdict:
        """The verdict in ``raw``.

        Raises:
            ProviderParseError: the response is malformed or violates the schema.
        """
        ...


@runtime_checkable
class OfflineProvider(LLMProvider, Protocol):
    """A provider that answers without a network: ``mock`` and ``replay``."""

    def respond(self, request: PreparedRequest) -> RawResponse:
        """The answer to ``request``, computed or read locally."""
        ...


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _from_parts(parts: list[Any]) -> object:
    """The text (or tool input) of a list of content parts; a refusal part raises."""
    texts: list[str] = []
    for part in parts:
        item = _dict(part)
        kind = item.get("type")
        if kind == "refusal" or ("refusal" in item and item.get("refusal")):
            raise ProviderRefused("model_refused")
        if kind in {"tool_use", "function_call"} and isinstance(item.get("input"), dict):
            return item["input"]
        tool = _dict(item.get("toolUse"))  # Bedrock Converse
        if isinstance(tool.get("input"), dict):
            return tool["input"]
        call = _dict(item.get("functionCall"))  # Gemini
        if isinstance(call.get("args"), dict):
            return call["args"]
        if isinstance(item.get("text"), str) and not item.get("thought"):
            texts.append(item["text"])
    return "".join(texts) if texts else None


# How each wire format says why the model stopped. The names differ enough between vendors that one
# table per meaning is unambiguous.
_REFUSED: Final = frozenset(
    {
        "refusal",  # Anthropic
        "content_filter",  # OpenAI Chat, and the incomplete reason of the Responses API
        "content_filtered",  # Bedrock
        "guardrail_intervened",
        "SAFETY",  # Gemini
        "RECITATION",
        "PROHIBITED_CONTENT",
        "BLOCKLIST",
        "SPII",
        "ESCALATION",
        "MODEL_ARMOR",  # Vertex AI
    }
)
_CUT_OFF: Final = frozenset(
    {
        "length",  # OpenAI Chat and Ollama
        "max_tokens",  # Anthropic and Bedrock
        "max_output_tokens",  # the incomplete reason of the Responses API
        "MAX_TOKENS",  # Gemini
        "CONTINUATION",
    }
)
_WINDOW_FULL: Final = frozenset({"model_context_window_exceeded"})  # Anthropic and Bedrock
# The vendor could not make the answer fit the schema: discard it; asking again can succeed.
_NOT_ENFORCED: Final = frozenset(
    {
        "schema_enforcement_failed",  # Anthropic
        "malformed_model_output",  # Bedrock
        "malformed_tool_use",
        "MALFORMED_FUNCTION_CALL",  # Gemini
        "MALFORMED_RESPONSE",
        "UNEXPECTED_TOOL_CALL",
        "TOO_MANY_TOOL_CALLS",
    }
)
SCHEMA_NOT_ENFORCED: Final = "schema_not_enforced"
OUTPUT_TRUNCATED: Final = "output_truncated"
CONTEXT_WINDOW_FULL: Final = "context_window_full"


def _finish_reason(document: dict[str, Any]) -> object:
    """Why the model stopped, in the vendor's own word; ``None`` when the envelope says nothing."""
    for name in ("stop_reason", "stopReason", "done_reason"):  # Anthropic, Bedrock, Ollama
        if isinstance(document.get(name), str):
            return document[name]
    if document.get("status") == "incomplete":  # OpenAI Responses
        return _dict(document.get("incomplete_details")).get("reason") or "max_output_tokens"
    choices = _list(document.get("choices"))
    if choices:
        return _dict(choices[0]).get("finish_reason")
    candidates = _list(document.get("candidates"))
    return _dict(candidates[0]).get("finishReason") if candidates else None


def _check_finish(document: dict[str, Any]) -> None:
    reason = _finish_reason(document)
    if not isinstance(reason, str):
        return
    if reason in _REFUSED:
        raise ProviderRefused("model_refused")
    if reason in _CUT_OFF:
        raise ProviderTruncated(OUTPUT_TRUNCATED)
    if reason in _WINDOW_FULL:
        raise ProviderTruncated(CONTEXT_WINDOW_FULL)
    if reason in _NOT_ENFORCED:
        raise ProviderParseError(SCHEMA_NOT_ENFORCED)


def _content_of(document: dict[str, Any]) -> object:  # noqa: PLR0911, PLR0912
    _check_finish(document)
    message = document.get("message")
    choices = document.get("choices")
    if "content" in document:
        content = document["content"]
        return _from_parts(content) if isinstance(content, list) else content
    if isinstance(message, dict):
        if message.get("refusal"):
            raise ProviderRefused("model_refused")
        content = message.get("content")
        return _from_parts(content) if isinstance(content, list) else content
    if isinstance(choices, list) and choices and isinstance(choices[0], dict):
        inner = _dict(choices[0].get("message"))
        if inner.get("refusal"):
            raise ProviderRefused("model_refused")
        for call in _list(inner.get("tool_calls")):
            arguments = _dict(_dict(call).get("function")).get("arguments")
            if isinstance(arguments, str):
                return arguments
        return inner.get("content")
    if isinstance(document.get("output"), list):  # OpenAI Responses API
        for item in document["output"]:
            entry = _dict(item)
            if entry.get("type") == "message":
                found = _from_parts(_list(entry.get("content")))
                if found is not None:
                    return found
            if entry.get("type") == "function_call" and isinstance(entry.get("arguments"), str):
                return entry["arguments"]
        return document.get("output_text")
    if isinstance(document.get("output"), dict):  # Bedrock Converse
        content = _dict(_dict(document["output"]).get("message")).get("content")
        return _from_parts(_list(content))
    if "candidates" in document or "promptFeedback" in document:  # Gemini
        if _dict(document.get("promptFeedback")).get("blockReason"):
            raise ProviderRefused("model_refused")
        candidates = _list(document.get("candidates"))
        if not candidates:
            raise ProviderRefused("model_refused")
        return _from_parts(_list(_dict(_dict(candidates[0]).get("content")).get("parts")))
    if "output_text" in document:
        return document["output_text"]
    return None


def _document(body: bytes) -> object:
    if len(body) > MAX_RESPONSE_BYTES:
        raise ProviderParseError("response_too_large")
    try:
        return json.loads(body)
    except (ValueError, RecursionError):  # brackets nested past the interpreter's limit
        raise ProviderParseError("response_not_json") from None


def extract_content(body: bytes) -> str:
    """The model's text from the usual response envelopes.

    Understands ``{"content": ...}``, ``{"message": {"content": ...}}`` (Ollama),
    ``{"choices": [{"message": {"content": ...}}]}`` (OpenAI Chat Completions and compatible
    servers, including tool calls), ``{"output": [{"type": "message", ...}]}`` (OpenAI Responses),
    a list of content parts (Anthropic Messages, including a forced ``tool_use``),
    ``{"candidates": [...]}`` (Gemini) and ``{"output": {"message": ...}}`` (Bedrock Converse).
    The content may itself be the JSON object (already decoded) or a string holding it.

    Raises:
        ProviderRefused: the envelope says the model refused or a safety filter blocked it.
        ProviderTruncated: the envelope says the answer was cut off; it is never parsed.
        ProviderParseError: not JSON, not an envelope, or the content is missing.
    """
    document = _document(body)
    content: object = None
    if isinstance(document, dict):
        content = _content_of(document)
    if isinstance(content, dict):
        return json.dumps(content)
    if not isinstance(content, str) or not content.strip():
        raise ProviderParseError("response_without_content")
    return content


def cut_off_at_output_limit(body: bytes) -> bool:
    """Whether the answer in ``body`` ended at the output limit, so more room could finish it."""
    try:
        extract_content(body)
    except ProviderTruncated as error:
        return error.reason == OUTPUT_TRUNCATED
    except ProviderParseError:
        return False
    return False


@dataclass(frozen=True, slots=True)
class Usage:
    """Token counts reported by the provider (zero when it reports none)."""

    input_tokens: int = 0
    output_tokens: int = 0


def _int(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def usage_of(body: bytes) -> Usage:
    """The token usage in a response envelope, from whichever field the vendor uses."""
    try:
        document = json.loads(body)
    except (ValueError, RecursionError):
        return Usage()
    if not isinstance(document, dict):
        return Usage()
    usage = _dict(document.get("usage")) or _dict(document.get("usageMetadata"))
    input_tokens = (
        _int(usage.get("input_tokens"))
        or _int(usage.get("prompt_tokens"))
        or _int(usage.get("inputTokens"))
        or _int(usage.get("promptTokenCount"))
        or _int(document.get("prompt_eval_count"))
    )
    output_tokens = (
        _int(usage.get("output_tokens"))
        or _int(usage.get("completion_tokens"))
        or _int(usage.get("outputTokens"))
        # Gemini counts the hidden reasoning apart from the answer; both are billed as output
        or _int(usage.get("candidatesTokenCount")) + _int(usage.get("thoughtsTokenCount"))
        or _int(document.get("eval_count"))
    )
    return Usage(input_tokens, output_tokens)


_FENCE: Final = "```"
_FENCE_LANGUAGE = re.compile(r"[a-zA-Z0-9_-]*")


def unwrap_json(text: str) -> str:
    """``text`` without one surrounding Markdown code fence; anything else is left alone.

    Prose before or after the object is not stripped: an answer that mixes the two is rejected by
    validation, because which object to trust would be a guess.
    """
    stripped = text.strip()
    if not (stripped.startswith(_FENCE) and stripped.endswith(_FENCE)):
        return stripped
    language = _FENCE_LANGUAGE.match(stripped, len(_FENCE))
    after = language.end() if language else len(_FENCE)
    rest = stripped[after:]
    gap = rest[: len(rest) - len(rest.lstrip())]  # the opening line must end in a newline
    if "\n" not in gap:
        return stripped
    start = after + gap.rindex("\n") + 1
    end = len(stripped) - len(_FENCE)
    # Scanned once from each end, so no input makes this slower than linear (#289).
    return stripped[start:end].strip() if start <= end else stripped


def verdict_from_text(text: str) -> LLMVerdict:
    """Validate ``text`` as an ``LLMVerdict``; the error names the failure, never the text.

    A single surrounding Markdown code fence is accepted and removed.

    Raises:
        ProviderParseError: not JSON, or it breaks the verdict schema.
    """
    try:
        # The triage wire schema is ``TriageAnswer`` (E23-02): every verdict field plus the exploit
        # preconditions; the projection is the verdict a body without them would have produced.
        verdict = TriageAnswer.model_validate_json(unwrap_json(text)).to_answer().verdict
    except ValidationError as error:
        raise ProviderParseError("verdict_violates_schema", problems_of(error)) from None
    except ValueError:
        raise ProviderParseError("verdict_not_json") from None
    if verdict is None:  # pragma: no cover - to_answer always sets the verdict
        raise ProviderParseError("verdict_violates_schema")
    return verdict


def text_of(raw: RawResponse) -> str:
    """The model's text in ``raw``; an error status raises what the answer says is wrong.

    Raises:
        ProviderRefused: a content filter stopped the prompt or the answer, or the model refused.
        PromptTooLarge: the provider says that the prompt does not fit the model.
        ProviderTruncated: the answer was cut off.
        ProviderUnavailable: any other status that is not 2xx (the reason names the status only).
        ProviderParseError: the envelope has no usable content.
    """
    if 200 <= raw.status < 300:
        return extract_content(raw.body)
    complaint = complaint_of(raw.status, raw.body)
    if complaint == "filtered":
        raise ProviderRefused("prompt_filtered")
    if complaint == "prompt_too_long":
        raise PromptTooLarge("prompt_refused_as_too_long")
    if complaint == "schema_not_enforced":
        raise ProviderParseError(SCHEMA_NOT_ENFORCED)
    raise ProviderUnavailable(f"http_status_{raw.status}", raw.status)


def parse_response(raw: RawResponse) -> LLMVerdict:
    """The verdict in a successful response (shared by the adapters).

    Raises:
        ProviderError: as ``text_of``, or the answer is not a schema-valid verdict.
    """
    return verdict_from_text(text_of(raw))


class ProviderRegistry:
    """Providers by id; iteration is in id order so nothing depends on registration order."""

    def __init__(self, providers: Mapping[str, LLMProvider] | None = None) -> None:
        self._providers: dict[str, LLMProvider] = dict(providers or {})

    def register(self, provider: LLMProvider) -> None:
        """Add ``provider``; a second provider with the same id is an error."""
        if provider.id in self._providers:
            raise ValueError(f"provider {provider.id!r} is already registered")
        self._providers[provider.id] = provider

    def get(self, provider_id: str) -> LLMProvider:
        """The provider with ``provider_id``.

        Raises:
            KeyError: there is none.
        """
        return self._providers[provider_id]

    @property
    def ids(self) -> tuple[str, ...]:
        """The registered ids, sorted."""
        return tuple(sorted(self._providers))

    def __iter__(self) -> Iterator[LLMProvider]:
        return (self._providers[provider_id] for provider_id in self.ids)

    def __len__(self) -> int:
        return len(self._providers)


@dataclass(frozen=True, slots=True)
class ProbeResult:
    """The outcome of checking a provider without sending client data."""

    provider_id: str
    kind: str
    ok: bool
    reason: str
    network: bool


def probe_provider(provider_id: str, settings: Settings) -> ProbeResult:
    """Whether ``provider_id`` is configured and has an adapter in this build; opens no connection.

    A reachability check against a hosted endpoint needs the egress transport and a ledger entry
    (``Transport.probe``); this function is the offline half: it reports a missing or disabled
    provider, a kind with no adapter and a command that is not allowed, and says whether a real
    probe would use the network.
    """
    provider = settings.llm.providers.get(provider_id)
    if provider is None:
        return ProbeResult(provider_id, "unknown", False, "provider_not_configured", False)
    network = provider.kind not in OFFLINE_KINDS
    if not provider.enabled:
        return ProbeResult(provider_id, provider.kind.value, False, "provider_disabled", network)
    if provider.kind not in SUPPORTED_KINDS:
        return ProbeResult(provider_id, provider.kind.value, False, "adapter_unavailable", network)
    if not settings.llm.permits_command(provider):
        return ProbeResult(provider_id, provider.kind.value, False, COMMANDS_NOT_ALLOWED, network)
    return ProbeResult(provider_id, provider.kind.value, True, "ready", network)


def chat_body(
    *,
    model: str,
    prompt: str,
    schema: dict[str, object],
    temperature: float | None,
    max_tokens: int,
    reasoning_effort: str | None = None,
    extra: Mapping[str, object] | None = None,
) -> bytes:
    """The JSON body of a one-turn request: the instruction text, the schema and the settings."""
    document: dict[str, object] = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "response_format": {"type": "json_schema", "json_schema": schema},
        "max_tokens": max_tokens,
    }
    if temperature is not None:
        document["temperature"] = temperature
    if reasoning_effort is not None:
        document["reasoning_effort"] = reasoning_effort
    if extra:
        document.update(extra)
    return canonical_text(document).encode("utf-8")
