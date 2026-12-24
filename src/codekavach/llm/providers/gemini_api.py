"""Google Gemini adapters: the Gemini API and Vertex AI (E22-02).

Owning epic: E22.

Both use ``generateContent`` with ``generationConfig.responseMimeType = "application/json"`` and
the verdict schema as ``responseJsonSchema``. The answer is the text of the first candidate's
parts; a ``promptFeedback.blockReason`` or a safety ``finishReason`` raises ``ProviderRefused``.

* ``GeminiProvider``: ``POST <base>/models/<model>:generateContent`` with ``x-goog-api-key``.
* ``VertexProvider``: ``POST https://<location>-aiplatform.googleapis.com/v1/projects/<project>/
  locations/<location>/publishers/google/models/<model>:generateContent`` with a bearer access
  token (``api_key`` names where the token is; minting one from a service account is outside this
  adapter). ``options.project`` and ``options.location`` are required; location ``global`` uses
  ``aiplatform.googleapis.com``.

``options.structured_mode = "json_object"`` keeps the JSON MIME type without the schema, which is
then stated in the prompt; ``prompt`` asks for JSON in words only; ``tool`` offers the function
``record_verdict`` and ``forced_tool`` allows no other answer. ``temperature`` is sent only
when it is set: Google has deprecated it, and its newer models ignore it. The reasoning effort is
``thinkingConfig.thinkingLevel``.

Generation is not streamed: ``generateContent``, not ``streamGenerateContent``.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, ClassVar

from codekavach.config.models.llm import ProviderKind
from codekavach.llm.providers.base import ProviderCapabilities, ProviderError, StructuredMode
from codekavach.llm.providers.http import TOOL_DESCRIPTION, TOOL_NAME, HttpProvider
from codekavach.llm.providers.request import RequestSettings
from codekavach.llm.schema.dialect import SchemaDialect
from codekavach.llm.tasks.base import ReviewTask


class GeminiProvider(HttpProvider):
    """The Gemini API (``generativelanguage.googleapis.com``)."""

    kind: ClassVar[ProviderKind] = ProviderKind.GEMINI
    capabilities = ProviderCapabilities(
        structured_output=True,
        context_window=1_000_000,
        tool_calling=True,
        structured_modes=StructuredMode.ORDER,
    )
    # A refused schema is followed by the JSON type alone; the tool modes are the operator's choice.
    weaker_modes: ClassVar[Mapping[str, str]] = MappingProxyType(
        {
            StructuredMode.JSON_SCHEMA: StructuredMode.JSON_OBJECT,
            StructuredMode.JSON_OBJECT: StructuredMode.PROMPT,
        }
    )
    dialect: ClassVar[SchemaDialect] = SchemaDialect.GEMINI
    efforts: ClassVar[frozenset[str]] = frozenset({"minimal", "low", "medium", "high", "xhigh"})

    def url(self) -> str:
        """``<base>/models/<model>:generateContent``."""
        return f"{self._base}/models/{self._model}:generateContent"

    def body(
        self, task: ReviewTask, system: str, prompt: str, request: RequestSettings
    ) -> dict[str, Any]:
        """System instruction, one user turn and a JSON-schema generation config."""
        config: dict[str, Any] = {"maxOutputTokens": request.max_output_tokens}
        mode = request.structured_mode
        if mode in {StructuredMode.JSON_SCHEMA, StructuredMode.JSON_OBJECT}:
            config["responseMimeType"] = "application/json"
        if mode == StructuredMode.JSON_SCHEMA:
            config["responseJsonSchema"] = self.schema(task)
        if request.temperature is not None:
            config["temperature"] = request.temperature
        if request.reasoning_effort is not None:
            config["thinkingConfig"] = {"thinkingLevel": request.reasoning_effort.upper()}
        document: dict[str, Any] = {
            "systemInstruction": {"parts": [{"text": self.system_text(task, system, request)}]},
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
            "generationConfig": config,
        }
        if mode in {StructuredMode.TOOL, StructuredMode.FORCED_TOOL}:
            function = {
                "name": TOOL_NAME,
                "description": TOOL_DESCRIPTION,
                "parametersJsonSchema": self.schema(task),
            }
            calling = "ANY" if mode == StructuredMode.FORCED_TOOL else "AUTO"
            document["tools"] = [{"functionDeclarations": [function]}]
            document["toolConfig"] = {"functionCallingConfig": {"mode": calling}}
        return document

    def auth_headers(self, method: str, url: str, body: bytes) -> dict[str, str]:
        """The key goes in ``x-goog-api-key``, never in the URL."""
        if self._key is None:
            return {}
        return {"x-goog-api-key": self._key.get_secret_value()}


class VertexProvider(GeminiProvider):
    """Gemini on Vertex AI, addressed by project and location."""

    kind: ClassVar[ProviderKind] = ProviderKind.VERTEX

    def url(self) -> str:
        """The regional ``generateContent`` URL of the publisher model."""
        project = self._options.get("project")
        location = self._options.get("location")
        if not isinstance(project, str) or not isinstance(location, str):
            raise ProviderError("vertex_needs_project_and_location")
        return (
            f"{self._base}/v1/projects/{project}/locations/{location}"
            f"/publishers/google/models/{self._model}:generateContent"
        )

    def auth_headers(self, method: str, url: str, body: bytes) -> dict[str, str]:
        """A bearer access token."""
        return HttpProvider.auth_headers(self, method, url, body)
