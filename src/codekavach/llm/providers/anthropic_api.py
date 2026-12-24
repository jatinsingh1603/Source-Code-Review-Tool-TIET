"""The Anthropic Messages API adapter (E22-02).

Owning epic: E22.

``POST <base>/v1/messages`` with ``x-api-key`` and ``anthropic-version``. The verdict schema goes
into ``output_config.format``, which every model on sale accepts, and the answer is the text of the
reply. Two tool routes can be pinned with ``options.structured_mode``:

* ``tool`` offers one tool, ``record_verdict``, with a strict input schema and
  ``tool_choice: auto``, and the prompt asks for the call;
* ``forced_tool`` names the tool in ``tool_choice``, for models older than structured outputs.
  Current Claude models answer 400 to a forced tool.

When a model refuses the schema the lifecycle tries the forced tool, which is what models from
before structured outputs understand; when that is refused too, the schema is stated in the
prompt. An organisation with its own encryption keys needs the last step: structured outputs are
not offered to it for every model, and current models refuse the forced tool. ``temperature`` is
sent only when the operator set it: current models refuse a request that carries one. A
``refusal`` stop reason raises ``ProviderRefused`` and ``max_tokens`` raises
``ProviderTruncated``.

**Prompt cache.** The rubric is the same for every request of a scan, so it is a block of its own
with a ``cache_control`` breakpoint. What stands before the breakpoint is what the vendor keeps in
memory for a few minutes: the tool and the public rubric. The client's material is in the user
message, behind it. ``options.prompt_cache`` turns it on or off; by default it is on for the
vendor's own address, because not every gateway that speaks this format knows the field.
"""

from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, ClassVar, Final

from codekavach.config.models.llm import ANTHROPIC_HOST, PROMPT_CACHE, ProviderKind
from codekavach.llm.providers.base import ProviderCapabilities, StructuredMode
from codekavach.llm.providers.http import (
    TOOL_DESCRIPTION,
    TOOL_NAME,
    HttpProvider,
)
from codekavach.llm.providers.request import RequestSettings
from codekavach.llm.schema.dialect import SchemaDialect
from codekavach.llm.tasks.base import ReviewTask

ANTHROPIC_VERSION: Final = "2023-06-01"
CLAUDE_MODES: Final = (
    StructuredMode.JSON_SCHEMA,
    StructuredMode.TOOL,
    StructuredMode.FORCED_TOOL,
    StructuredMode.PROMPT,
)
# The steps down from the schema; a mode the operator pinned is not changed.
CLAUDE_WEAKER_MODES: Final = MappingProxyType(
    {
        StructuredMode.JSON_SCHEMA: StructuredMode.FORCED_TOOL,
        StructuredMode.FORCED_TOOL: StructuredMode.PROMPT,
    }
)
CLAUDE_EFFORTS: Final = frozenset({"low", "medium", "high", "xhigh", "max"})


class AnthropicProvider(HttpProvider):
    """Anthropic Messages with the verdict schema as the output format."""

    kind: ClassVar[ProviderKind] = ProviderKind.ANTHROPIC
    capabilities = ProviderCapabilities(
        structured_output=True,
        context_window=200_000,
        tool_calling=True,
        structured_modes=CLAUDE_MODES,
    )
    efforts: ClassVar[frozenset[str]] = CLAUDE_EFFORTS
    weaker_modes: ClassVar[Mapping[str, str]] = CLAUDE_WEAKER_MODES
    dialect: ClassVar[SchemaDialect] = SchemaDialect.ANTHROPIC

    def url(self) -> str:
        """``<base>/v1/messages`` (a base that already ends in ``/v1`` is accepted)."""
        base = self._base[: -len("/v1")] if self._base.endswith("/v1") else self._base
        return f"{base}/v1/messages"

    def _system(self, text: str, task: ReviewTask) -> str | list[dict[str, Any]]:
        """The instructions, with a cache breakpoint behind the part all requests share."""
        if not self._options.get(PROMPT_CACHE, self._settings.host == ANTHROPIC_HOST):
            return text
        head = self.shared_head(task, text)
        rest = text[len(head) :]
        if not rest.strip():  # the API refuses a block without text
            head, rest = text, ""
        blocks: list[dict[str, Any]] = [
            {"type": "text", "text": head, "cache_control": {"type": "ephemeral"}}
        ]
        return [*blocks, {"type": "text", "text": rest}] if rest else blocks

    def body(
        self, task: ReviewTask, system: str, prompt: str, request: RequestSettings
    ) -> dict[str, Any]:
        """System text, one user message and the verdict schema; not streamed."""
        mode = request.structured_mode
        document: dict[str, Any] = {
            "model": self._model,
            "max_tokens": request.max_output_tokens,
            "system": self._system(self.system_text(task, system, request), task),
            "messages": [{"role": "user", "content": prompt}],
            "stream": False,
        }
        output: dict[str, Any] = {}
        if mode == StructuredMode.JSON_SCHEMA:
            output["format"] = {"type": "json_schema", "schema": self.schema(task)}
        elif mode in {StructuredMode.TOOL, StructuredMode.FORCED_TOOL}:
            tool: dict[str, Any] = {
                "name": TOOL_NAME,
                "description": TOOL_DESCRIPTION,
                "input_schema": self.schema(task),
            }
            forced = mode == StructuredMode.FORCED_TOOL
            if not forced:
                tool["strict"] = True
            document["tools"] = [tool]
            document["tool_choice"] = (
                {"type": "tool", "name": TOOL_NAME} if forced else {"type": "auto"}
            )
        if request.reasoning_effort is not None:
            output["effort"] = request.reasoning_effort
        if output:
            document["output_config"] = output
        if request.temperature is not None:
            document["temperature"] = request.temperature
        return document

    def auth_headers(self, method: str, url: str, body: bytes) -> dict[str, str]:
        """``x-api-key`` and the API version header."""
        headers = {"anthropic-version": ANTHROPIC_VERSION}
        if self._key is not None:
            headers["x-api-key"] = self._key.get_secret_value()
        return headers
