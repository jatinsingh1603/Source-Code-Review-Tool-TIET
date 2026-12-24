"""``cli-bridge``: a review by a program on this machine, over the egress session (ADR-0019).

Owning epic: E22.

The adapter builds the prompt and reads the answer. It starts nothing: like every adapter it
returns a ``PreparedRequest``, whose address is ``cli://<program>`` and whose body is the prompt as
plain UTF-8 text, and the egress session hands it to ``codekavach.privacy.egress.command`` after
the guard and the ledger (I1). The command line is made there from the operator's settings; the
request has no field that could add to it.

**Two kinds of program.** With ``options.client`` it is a vendor client whose switches and output
CodeKavach knows (``codekavach.config.command_clients``): the answer, the reason it ended, the
token counts and the HTTP status of a failure are read from its structured output. Any other
command prints its answer, one JSON object, on standard output and ends with exit code 0.

An answer is translated once (``PreparedRequest.decode``) into the form ``{"content": <text>}``, so
the retries, the budget and the parsing of a scan treat it like the answer of a hosted provider.
"""

import hashlib
import json
import re
from typing import Any, ClassVar, Final

from pydantic import SecretStr

from codekavach.config.command_clients import CLAUDE_CODE, CLIENT_INSTRUCTIONS, CODEX
from codekavach.config.models.llm import ProviderKind, ProviderSettings
from codekavach.core.models.payload import SanitisedPayload, require_sanitised
from codekavach.core.models.verdict import LLMVerdict
from codekavach.llm.providers.base import (
    PreparedRequest,
    PromptTooLarge,
    ProviderCapabilities,
    ProviderError,
    ProviderUnavailable,
    RawResponse,
    StructuredMode,
    text_of,
    verdict_from_text,
)
from codekavach.llm.providers.http import (
    DEFAULT_ANSWER_TOKENS,
    SCHEMA_INSTRUCTION,
    SYSTEM_PROMPT,
    account_of,
    render,
    schema_hash,
    schema_text,
)
from codekavach.llm.providers.request import RequestSettings, estimate_tokens
from codekavach.llm.tasks.base import ReviewTask
from codekavach.privacy.egress.command import COMMAND_FAILED_STATUS, provider_url

COMMAND_FAILED: Final = "command_failed"
_CONTEXT_WINDOW: Final = 128_000
_MAX_ERROR_TEXT: Final = 1000
_HTTP_STATUS: Final = re.compile(r"\bstatus:? (?:code )?([45]\d\d)\b")
_INCOMPLETE: Final = re.compile(r"Incomplete response returned, reason: (\w+)")


def _envelope(status: int, document: dict[str, Any]) -> RawResponse:
    return RawResponse(status, json.dumps(document).encode("utf-8"))


def _failed(message: object = "", kind: object = None, status: int | None = None) -> RawResponse:
    """A failure in the form of an HTTP error answer, with the status the client reported."""
    error = {"message": str(message or "")[:_MAX_ERROR_TEXT]}
    if isinstance(kind, str):
        error["type"] = kind[:100]
    known = isinstance(status, int) and 400 <= status < 600
    return _envelope(int(status or 0) if known else COMMAND_FAILED_STATUS, {"error": error})


def _decode_plain(raw: RawResponse) -> RawResponse:
    """The output of a command of the operator's own: the model's text, or a failure."""
    if raw.status != 200:
        return _failed(status=raw.status)
    return _envelope(200, {"content": raw.body.decode("utf-8", errors="replace")})


def _document(text: str) -> dict[str, Any]:
    try:
        found = json.loads(text)
    except (ValueError, RecursionError):
        return {}
    return found if isinstance(found, dict) else {}


def _claude_usage(usage: object) -> dict[str, int]:
    """The token counts; input that was written to or read from a prompt cache is input too."""
    counts = usage if isinstance(usage, dict) else {}

    def total(*names: str) -> int:
        found = (counts.get(name) for name in names)
        return sum(n for n in found if isinstance(n, int) and not isinstance(n, bool))

    return {
        "input_tokens": total(
            "input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"
        ),
        "output_tokens": total("output_tokens"),
    }


def _decode_claude(raw: RawResponse) -> RawResponse:
    """``claude -p --output-format json``: one ``result`` object, also after a failure."""
    said = _document(raw.body.decode("utf-8", errors="replace"))
    if said.get("type") != "result":
        return _failed()
    usage = _claude_usage(said.get("usage"))
    if not said.get("is_error") and raw.status == 200:
        document = {"content": said.get("result"), "usage": usage}
        if isinstance(said.get("stop_reason"), str):
            document["stop_reason"] = said["stop_reason"]
        return _envelope(200, document)
    # It ends with an error of its own when the model stopped early; that is an answer.
    if said.get("api_error") == "max_output_tokens":
        return _envelope(200, {"stop_reason": "max_tokens", "usage": usage})
    if said.get("stop_reason") == "refusal":
        return _envelope(200, {"stop_reason": "refusal", "usage": usage})
    return _failed(said.get("result"), said.get("api_error_type"), said.get("api_error_status"))


def _decode_codex(raw: RawResponse) -> RawResponse:
    """``codex exec --json``: one event per line; the last agent message is the answer."""
    text: str | None = None
    usage: dict[str, Any] = {}
    failure: str | None = None
    for line in raw.body.decode("utf-8", errors="replace").splitlines():
        event = _document(line)
        kind = event.get("type")
        item = event.get("item") if isinstance(event.get("item"), dict) else {}
        if kind == "item.completed" and item and item.get("type") == "agent_message":
            text = str(item.get("text") or "")
        elif kind == "turn.completed" and isinstance(event.get("usage"), dict):
            usage = event["usage"]
        elif kind == "turn.failed":
            error = event.get("error")
            failure = str(error.get("message") or "") if isinstance(error, dict) else ""
    if failure is None and raw.status == 200:
        return _envelope(200, {"content": text, "usage": usage})
    if early := _INCOMPLETE.search(failure or ""):
        return _envelope(200, {"stop_reason": early.group(1)})
    status = _HTTP_STATUS.search(failure or "")
    return _failed(failure, status=int(status.group(1)) if status else None)


_DECODERS: Final = {CLAUDE_CODE: _decode_claude, CODEX: _decode_codex}


class CliBridgeProvider:
    """Prepares the prompt for a command and reads what the command printed."""

    kind: ClassVar[ProviderKind] = ProviderKind.CLI_BRIDGE
    capabilities = ProviderCapabilities(
        structured_output=False,
        context_window=_CONTEXT_WINDOW,
        local=False,
        structured_modes=(StructuredMode.PROMPT,),
    )
    # Those of a command of the operator's own; a vendor client has its own (``efforts_of``).
    efforts: ClassVar[frozenset[str]] = frozenset()

    def __init__(
        self,
        provider_id: str,
        settings: ProviderSettings,
        *,
        api_key: SecretStr | None = None,
        request: RequestSettings | None = None,
    ) -> None:
        if settings.model is None:
            raise ProviderError("model_not_configured")
        if not settings.command:
            raise ProviderError("command_not_configured")
        self.id = provider_id
        self._client = settings.command_client
        if self._client is not None and api_key is None:
            raise ProviderError("api_key_not_available")
        self._settings = settings
        self._model = settings.model
        self._key = api_key
        self._request = request or RequestSettings.resolve(settings)

    @property
    def model(self) -> str:
        """The model this adapter asks."""
        return self._model

    def prepare(self, task: ReviewTask, payload: SanitisedPayload) -> PreparedRequest:
        """The prompt for ``payload``; does not send."""
        payload = require_sanitised(payload, entry=f"{self.id}.prepare")
        system, prompt = render(task, payload)
        text = f"{system}\n\n{SCHEMA_INSTRUCTION}\n{schema_text(task)}\n\n{prompt}"
        body = text.encode("utf-8")
        wanted = self._request
        tokens = estimate_tokens(len(body))
        room = (wanted.context_window or _CONTEXT_WINDOW) - tokens
        if room < getattr(task, "max_output_tokens_hint", DEFAULT_ANSWER_TOKENS):
            raise PromptTooLarge("prompt_exceeds_context_window")
        headers = {}
        if self._client is not None and self._key is not None:
            headers["authorization"] = f"Bearer {self._key.get_secret_value()}"
        return PreparedRequest(
            provider=self.id,
            model=self._model,
            method="POST",
            url=provider_url(self._settings),
            headers=headers,
            body=body,
            payload_hash=payload.payload_hash,
            task=task.name,
            prompt_version=task.prompt_version,
            prompt_hash=task.prompt_hash,
            candidate_id=str(payload.candidate_id),
            static_text=(SYSTEM_PROMPT, SCHEMA_INSTRUCTION),
            input_tokens=tokens,
            output_limit=wanted.max_output_tokens,
            settings_key=f"{wanted.key};command={self._command_key()}",
            schema_hash=schema_hash(schema_text(task)),
            account=account_of(self._key.get_secret_value() if self._key else None),
            decode=_decode_plain if self._client is None else _DECODERS[self._client.name],
        )

    def _command_key(self) -> str:
        """What tells two commands apart in the response cache, without naming either."""
        settings = self._settings
        parts = [*(settings.command or []), str(settings.base_url or "")]
        if self._client is not None:
            parts += [self._client.name, CLIENT_INSTRUCTIONS]
        return hashlib.sha256("\x00".join(parts).encode("utf-8")).hexdigest()[:16]

    def extract_text(self, raw: RawResponse) -> str:
        """The model's text; a command that failed is ``ProviderUnavailable``."""
        if raw.status == COMMAND_FAILED_STATUS:
            raise ProviderUnavailable(COMMAND_FAILED, raw.status)
        return text_of(raw)

    def parse(self, raw: RawResponse) -> LLMVerdict:
        """The verdict in ``raw``."""
        return verdict_from_text(self.extract_text(raw))
