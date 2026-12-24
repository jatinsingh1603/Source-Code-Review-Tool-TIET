"""OpenAI wire formats: the Responses API, Chat Completions and their compatible servers (E22-02).

Owning epic: E22.

* ``OpenAIResponsesProvider``: ``POST <base>/responses`` with ``instructions``, one user ``input``
  message and ``text.format`` set to a strict JSON schema. It is the default for kind ``openai``
  and the wire format of the ``agentrouter`` preset (``options.wire_api = "responses"``).
* ``OpenAIChatProvider``: ``POST <base>/chat/completions`` with a system and a user message and
  ``response_format`` set to a strict JSON schema. It serves kind ``openai`` with
  ``options.wire_api = "chat"``, ``openai-compatible`` (vLLM, LM Studio, Ollama's ``/v1``,
  OpenRouter), ``litellm`` and ``xai``.
* ``AzureOpenAIProvider`` and ``AzureResponsesProvider``: the same two APIs on an Azure resource,
  keyed with ``api-key``.

``options.structured_mode`` pins ``json_object`` (any JSON object, with the schema stated in the
prompt) or ``prompt`` (no output format at all) for a server without schema support, or ``tool``
and ``forced_tool``, which ask for the verdict as a call of the function ``record_verdict``;
unpinned, the lifecycle steps down by itself when a server refuses the schema.

``options.guided_decoding`` is for a self-hosted server that compiles the schema into a grammar
(vLLM, SGLang): the schema then carries the bounds of the answer too, in ``response_format`` or in
the field vLLM has for it (``structured_outputs``, ``guided_json`` in older versions).
``options.cache_salt`` sends such a server a salt per scan or project, so that two projects, or
another user of the server, never share a cached prefix and cannot tell from the time of an answer
what the other one asked.

**Output limit.** Reasoning models take ``max_completion_tokens`` and refuse ``max_tokens``; many
compatible servers know only ``max_tokens``. OpenAI, Azure and xAI therefore get the first name and
the generic kinds the second, and a refusal that names either field is answered with the other.
``temperature`` is sent only when the operator set it, because reasoning models refuse it.

The answer text lives in ``output[].content[].text`` of a ``message`` item (Responses) or in
``choices[0].message.content`` (Chat); ``extract_content`` reads both, and a ``refusal`` part or
field raises ``ProviderRefused``.
"""

import secrets
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, ClassVar, Final

from codekavach.config.models.llm import (
    CACHE_SALT,
    GUIDED_DECODING,
    OPENROUTER_HOST,
    ProviderKind,
)
from codekavach.llm.providers.base import ProviderCapabilities, StructuredMode
from codekavach.llm.providers.http import (
    TOOL_DESCRIPTION,
    TOOL_NAME,
    HttpProvider,
    schema_name,
)
from codekavach.llm.providers.request import RequestSettings
from codekavach.llm.schema.dialect import SchemaDialect
from codekavach.llm.tasks.base import ReviewTask

AZURE_DEFAULT_API_VERSION: Final = "2024-10-21"
MAX_TOKENS: Final = "max_tokens"
MAX_COMPLETION_TOKENS: Final = "max_completion_tokens"
# A refused schema is followed by the JSON type alone, which more servers know than tools; the tool
# modes are the operator's choice.
_WEAKER_MODES: Final = MappingProxyType(
    {
        StructuredMode.JSON_SCHEMA: StructuredMode.JSON_OBJECT,
        StructuredMode.JSON_OBJECT: StructuredMode.PROMPT,
    }
)
RESPONSE_FORMAT: Final = "response_format"
_TOOL_MODES: Final = frozenset({StructuredMode.TOOL, StructuredMode.FORCED_TOOL})


class OpenAIStyleProvider(HttpProvider):
    """What the two OpenAI wire formats share."""

    weaker_modes: ClassVar[Mapping[str, str]] = _WEAKER_MODES

    def function(self, task: ReviewTask) -> dict[str, Any]:
        """The one function a tool mode offers: the verdict as its strict parameters."""
        return {
            "name": TOOL_NAME,
            "description": TOOL_DESCRIPTION,
            "parameters": self.schema(task),
            "strict": True,
        }

    def no_retention(self) -> dict[str, Any]:
        """The fields that ask a gateway for no retention and no training, where it has them.

        OpenRouter chooses among companies that serve a model: ``data_collection: deny`` leaves
        out those that keep or train on requests, and ``zdr`` those without zero retention.
        """
        if self._settings.host != OPENROUTER_HOST:
            return {}
        wanted: dict[str, Any] = {
            "data_collection": str(self._options.get("data_collection", "deny"))
        }
        if self._settings.zero_retention:
            wanted["zdr"] = True
        return {"provider": wanted}


class OpenAIResponsesProvider(OpenAIStyleProvider):
    """The OpenAI Responses API (``/responses``)."""

    kind: ClassVar[ProviderKind] = ProviderKind.OPENAI
    capabilities = ProviderCapabilities(
        structured_output=True,
        context_window=400_000,
        tool_calling=True,
        structured_modes=StructuredMode.ORDER,
    )

    def url(self) -> str:
        """``<base>/responses``."""
        return f"{self._base}/responses"

    def body(
        self, task: ReviewTask, system: str, prompt: str, request: RequestSettings
    ) -> dict[str, Any]:
        """Instructions, one user message and a strict schema; not streamed, not stored."""
        document: dict[str, Any] = {
            "model": self._model,
            "instructions": self.system_text(task, system, request),
            "input": [{"role": "user", "content": prompt}],
            "max_output_tokens": request.max_output_tokens,
            "stream": False,
            "store": False,
            **self.no_retention(),
        }
        if request.structured_mode == StructuredMode.JSON_SCHEMA:
            document["text"] = {
                "format": {
                    "type": "json_schema",
                    "name": schema_name(task),
                    "strict": True,
                    "schema": self.schema(task),
                }
            }
        elif request.structured_mode == StructuredMode.JSON_OBJECT:
            document["text"] = {"format": {"type": "json_object"}}
        elif request.structured_mode in _TOOL_MODES:
            document["tools"] = [{"type": "function", **self.function(task)}]
            forced = request.structured_mode == StructuredMode.FORCED_TOOL
            document["tool_choice"] = {"type": "function", "name": TOOL_NAME} if forced else "auto"
        if request.temperature is not None:
            document["temperature"] = request.temperature
        if request.reasoning_effort is not None:
            document["reasoning"] = {"effort": request.reasoning_effort}
        return document


class CompatibleResponsesProvider(OpenAIResponsesProvider):
    """The Responses API of a compatible server or a LiteLLM proxy; the key is optional."""

    kind: ClassVar[ProviderKind] = ProviderKind.OPENAI_COMPATIBLE
    needs_key: ClassVar[bool] = False


class OpenAIChatProvider(OpenAIStyleProvider):
    """Chat Completions (``/chat/completions``), for OpenAI and every compatible server."""

    kind: ClassVar[ProviderKind] = ProviderKind.OPENAI_COMPATIBLE
    capabilities = ProviderCapabilities(
        structured_output=True,
        context_window=128_000,
        tool_calling=True,
        structured_modes=StructuredMode.ORDER,
    )
    needs_key: ClassVar[bool] = False
    has_two_limit_fields: ClassVar[bool] = True
    # The output-limit field this service expects, and the one to try when it refuses that.
    limit_field: ClassVar[str] = MAX_TOKENS

    # What separates this scan in the prefix cache of the server (``options.cache_salt``). It is
    # random until the scan sets the one of its pseudonyms, so no request goes without one.
    _cache_salt: str = ""

    def separate_cache(self, salt: str | None) -> None:
        """Use ``salt`` for the prefix cache of the server, when the entry asks for one."""
        if self._options.get(CACHE_SALT):
            self._cache_salt = salt or secrets.token_hex(16)

    def cache_fields(self) -> dict[str, Any]:
        """The ``cache_salt`` of vLLM: requests with different ones share no cached prefix."""
        if not self._options.get(CACHE_SALT):
            return {}
        if not self._cache_salt:
            self.separate_cache(None)
        return {"cache_salt": self._cache_salt}

    def static_text(self) -> tuple[str, ...]:
        """The salt is derived from no client text."""
        return (*super().static_text(), *map(str, self.cache_fields().values()))

    def schema_dialect(self) -> SchemaDialect:
        """A server with guided decoding also enforces the bounds."""
        return SchemaDialect.GRAMMAR if self._options.get(GUIDED_DECODING) else self.dialect

    def schema_fields(self, task: ReviewTask) -> dict[str, Any]:
        """The schema as ``response_format``, or in the field of vLLM the operator chose."""
        schema = self.schema(task)
        field = self._options.get(GUIDED_DECODING, RESPONSE_FORMAT)
        if field == "structured_outputs":  # vLLM from 0.12
            return {"structured_outputs": {"json": schema}}
        if field == "guided_json":  # vLLM before that
            return {"guided_json": schema}
        named = {"name": schema_name(task), "strict": True, "schema": schema}
        return {RESPONSE_FORMAT: {"type": "json_schema", "json_schema": named}}

    def url(self) -> str:
        """``<base>/chat/completions``."""
        return f"{self._base}/chat/completions"

    def body(
        self, task: ReviewTask, system: str, prompt: str, request: RequestSettings
    ) -> dict[str, Any]:
        """A system and a user message with a strict ``response_format``; not streamed."""
        limit = self.limit_field
        if request.other_limit_field:
            limit = MAX_TOKENS if limit == MAX_COMPLETION_TOKENS else MAX_COMPLETION_TOKENS
        document: dict[str, Any] = {
            "model": self._model,
            "messages": [
                {"role": "system", "content": self.system_text(task, system, request)},
                {"role": "user", "content": prompt},
            ],
            limit: request.max_output_tokens,
            "stream": False,
            **self.no_retention(),
            **self.cache_fields(),
        }
        if request.structured_mode == StructuredMode.JSON_SCHEMA:
            document |= self.schema_fields(task)
        elif request.structured_mode == StructuredMode.JSON_OBJECT:
            document["response_format"] = {"type": "json_object"}
        elif request.structured_mode in _TOOL_MODES:
            document["tools"] = [{"type": "function", "function": self.function(task)}]
            forced = request.structured_mode == StructuredMode.FORCED_TOOL
            named = {"type": "function", "function": {"name": TOOL_NAME}}
            document["tool_choice"] = named if forced else "auto"
        if request.temperature is not None:
            document["temperature"] = request.temperature
        if request.reasoning_effort is not None:
            document["reasoning_effort"] = request.reasoning_effort
        return document


class OpenAIHostedChatProvider(OpenAIChatProvider):
    """Chat Completions on api.openai.com (``options.wire_api = "chat"``)."""

    kind: ClassVar[ProviderKind] = ProviderKind.OPENAI
    needs_key: ClassVar[bool] = True
    limit_field: ClassVar[str] = MAX_COMPLETION_TOKENS


class XaiProvider(OpenAIChatProvider):
    """xAI's OpenAI-compatible Chat Completions endpoint."""

    kind: ClassVar[ProviderKind] = ProviderKind.XAI
    needs_key: ClassVar[bool] = True
    limit_field: ClassVar[str] = MAX_COMPLETION_TOKENS


class XaiResponsesProvider(OpenAIResponsesProvider):
    """xAI's Responses endpoint (``options.wire_api = "responses"``)."""

    kind: ClassVar[ProviderKind] = ProviderKind.XAI


class LiteLlmProvider(OpenAIChatProvider):
    """A LiteLLM proxy, which speaks Chat Completions."""

    kind: ClassVar[ProviderKind] = ProviderKind.LITELLM


class AzureOpenAIProvider(OpenAIChatProvider):
    """Chat Completions on an Azure OpenAI deployment."""

    kind: ClassVar[ProviderKind] = ProviderKind.AZURE_OPENAI
    needs_key: ClassVar[bool] = True
    limit_field: ClassVar[str] = MAX_COMPLETION_TOKENS

    def url(self) -> str:
        """``<base>/openai/deployments/<deployment>/chat/completions?api-version=<v>``."""
        deployment = self._settings.azure_deployment or self._model
        version = self._settings.api_version or AZURE_DEFAULT_API_VERSION
        return (
            f"{self._base}/openai/deployments/{deployment}/chat/completions?api-version={version}"
        )

    def auth_headers(self, method: str, url: str, body: bytes) -> dict[str, str]:
        """Azure keys go in ``api-key``."""
        if self._key is None:
            return {}
        return {"api-key": self._key.get_secret_value()}


class AzureResponsesProvider(OpenAIResponsesProvider):
    """The Responses API of an Azure OpenAI resource (``options.wire_api = "responses"``).

    Azure serves it below ``/openai/v1``, where the ``model`` of the body is the deployment name
    and no API version is needed; ``api_version`` is added to the URL only when it is configured.
    """

    kind: ClassVar[ProviderKind] = ProviderKind.AZURE_OPENAI

    def url(self) -> str:
        """``<base>/openai/v1/responses``."""
        version = self._settings.api_version
        query = f"?api-version={version}" if version else ""
        return f"{self._base}/openai/v1/responses{query}"

    def body(
        self, task: ReviewTask, system: str, prompt: str, request: RequestSettings
    ) -> dict[str, Any]:
        """The Responses body, addressed to the deployment."""
        document = super().body(task, system, prompt, request)
        document["model"] = self._settings.azure_deployment or self._model
        return document

    def auth_headers(self, method: str, url: str, body: bytes) -> dict[str, str]:
        """Azure keys go in ``api-key``."""
        return AzureOpenAIProvider.auth_headers(self, method, url, body)  # type: ignore[arg-type]
