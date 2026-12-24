"""The local-model provider (Ollama-style servers): a request for a server on this machine.

Owning epic: E13. MVP; extended by E22.

**Self-hosted is not local.** Ollama can route a model tag to a vendor's cloud: a tag that ends in
``-cloud`` (or ``:cloud``) is served by Ollama's hosted service, not by the local runner, so
sending a payload to it sends the payload to a third party while the settings still say "local".
This provider refuses such tags and any base URL on Ollama's own domain, so ``local = True`` is a
statement about where the bytes go and not about the product name
(``docs/research/INSIGHTS.md`` insight 6 and section 7). The trust tier of the provider is derived
from the kind and the host in the settings (E03), and the egress guard applies the tier's floor.

The request goes to ``<base_url>/api/chat`` with the rubric as the system message, the client
material as the user message and the schema as ``format``, which Ollama uses for structured output.
Sending is the transport's job. The schema keeps its array lengths and numeric bounds, which Ollama
enforces while the model writes; without them a small model often gives an answer that is rejected.

**The context is always sized.** Ollama loads a model with a context as small as 4096 tokens unless
the request says otherwise, and cuts a longer prompt without an error: the model would then judge
code it was not shown. Every request states ``num_ctx``, large enough for the prompt and the
answer, up to ``options.context_window`` (32768 unless set; set it to what the model and the
machine can hold). A prompt that does not fit is refused before anything is sent. The size is
rounded up to a multiple of 4096 because Ollama reloads the model whenever it changes.

``temperature`` is 0 unless it is set: every local model accepts it, and Ollama's own default
would make two scans of the same code differ more than they need to.
"""

import re
from typing import Any, ClassVar, Final

from pydantic import SecretStr

from codekavach.config.models.llm import ProviderKind, ProviderSettings
from codekavach.llm.providers.base import ProviderCapabilities, ProviderError, StructuredMode
from codekavach.llm.providers.http import HttpProvider, canonical_json, schema_text
from codekavach.llm.providers.request import RequestSettings, estimate_tokens
from codekavach.llm.schema.dialect import SchemaDialect
from codekavach.llm.tasks.base import ReviewTask

CHAT_PATH: Final = "/api/chat"
CONTEXT_STEP: Final = 4096
_CLOUD_TAG: Final = re.compile(r"(?:^|[:/_-])cloud$", re.IGNORECASE)
_CLOUD_HOSTS: Final = ("ollama.com", "ollama.ai")


class CloudModelRefused(ProviderError):  # noqa: N818 - the name is the issue's wording
    """The model tag or the endpoint would be served by a vendor's cloud."""


def check_local(model: str, host: str | None) -> None:
    """Refuse a model tag or a host that routes to a vendor's cloud.

    Raises:
        CloudModelRefused: the tag ends in ``cloud`` or the host is on Ollama's domain.
    """
    if _CLOUD_TAG.search(model.strip()):
        raise CloudModelRefused("cloud_model_tag_refused")
    lowered = (host or "").lower().strip(".")
    if any(lowered == domain or lowered.endswith("." + domain) for domain in _CLOUD_HOSTS):
        raise CloudModelRefused("cloud_endpoint_refused")


class OllamaProvider(HttpProvider):
    """Builds requests for a local inference server."""

    kind: ClassVar[ProviderKind] = ProviderKind.OLLAMA
    capabilities = ProviderCapabilities(
        structured_output=True,
        context_window=32_768,
        tool_calling=False,
        local=True,
        structured_modes=(
            StructuredMode.JSON_SCHEMA,
            StructuredMode.JSON_OBJECT,
            StructuredMode.PROMPT,
        ),
    )
    needs_key: ClassVar[bool] = False
    dialect: ClassVar[SchemaDialect] = SchemaDialect.GRAMMAR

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
        if chosen is None or settings.base_url is None:
            raise ProviderError("ollama_needs_model_and_base_url")
        check_local(chosen, settings.host)
        super().__init__(provider_id, settings, api_key=api_key, model=chosen, request=request)

    def url(self) -> str:
        """``<base>/api/chat``."""
        return self._base + CHAT_PATH

    def body(
        self, task: ReviewTask, system: str, prompt: str, request: RequestSettings
    ) -> dict[str, Any]:
        """A system and a user message, the schema as ``format`` and a sized context."""
        rubric = self.system_text(task, system, request)
        window = request.context_window or self.capabilities.context_window
        document: dict[str, Any] = {
            "model": self._model,
            "messages": [
                {"role": "system", "content": rubric},
                {"role": "user", "content": prompt},
            ],
            "stream": False,
            "options": {
                "num_ctx": window,
                "num_predict": request.max_output_tokens,
                "temperature": 0 if request.temperature is None else request.temperature,
            },
        }
        if request.structured_mode == StructuredMode.JSON_SCHEMA:
            document["format"] = self.schema(task)
        elif request.structured_mode == StructuredMode.JSON_OBJECT:
            document["format"] = "json"
        if request.reasoning_effort is not None:
            effort = request.reasoning_effort
            document["think"] = False if effort == "none" else effort
        # Sized from the whole body, as the reported input is, so the two cannot disagree.
        in_body = request.structured_mode == StructuredMode.JSON_SCHEMA
        size = len(canonical_json(document)) + (0 if in_body else len(schema_text(task)))
        wanted = estimate_tokens(size) + request.max_output_tokens
        rounded = -(-wanted // CONTEXT_STEP) * CONTEXT_STEP
        document["options"]["num_ctx"] = min(rounded, window)
        return document
