"""An adapter of another distribution, held to the contract of the built-in ones (ADR-0037).

Owning epic: E22.

A provider of kind ``custom`` names its ``adapter``: an entry point of the group
``codekavach.providers`` in a distribution that ``plugins.allow_distributions`` lists by name. The
adapter prepares requests and reads answers; sending stays with the egress session (I1).

``PluginAdapter`` stands between it and the review flow, because a mistake in a plugin must not
become a hole in the guard:

* the request says who it is for, which payload it carries and under which prompt; these fields are
  filled in here from the settings, the payload and the task, whatever the plugin wrote;
* a built-in adapter tells the guard which text of the body is its own and need not be searched for
  names of the client. That is not taken from a plugin: everything it adds is searched;
* whose key asked, the options of the entry and the schema of the answer are part of what a cached
  answer is found by. A plugin need not know that, so they are filled in here as well;
* an adapter with a ``respond`` method is not taken for an offline one, so nothing it answers skips
  the ledger;
* an error of the plugin is a ``ProviderError`` that names the class of the error only.
"""

from dataclasses import replace
from typing import Any

from codekavach.core.models.payload import SanitisedPayload, require_sanitised
from codekavach.core.models.verdict import LLMVerdict
from codekavach.llm.defence.spotlight import BoundaryForgery
from codekavach.llm.providers.base import (
    Adjustment,
    LLMProvider,
    PreparedRequest,
    ProviderCapabilities,
    ProviderError,
    ProviderParseError,
    RawResponse,
    text_of,
)
from codekavach.llm.providers.http import schema_hash, schema_text
from codekavach.llm.tasks.base import ReviewTask
from codekavach.llm.tasks.templated import PromptBoundaryError


class PluginAdapter:
    """A provider that is prepared and read by ``inner``, under the id of its settings entry."""

    def __init__(
        self,
        inner: LLMProvider,
        provider_id: str,
        capabilities: ProviderCapabilities,
        model: str,
        *,
        account: str = "",
        settings_key: str = "",
    ) -> None:
        self.id = provider_id
        self.capabilities = capabilities
        self._inner = inner
        self._model = model
        self._account = account
        self._settings_key = settings_key

    def prepare(self, task: ReviewTask, payload: SanitisedPayload) -> PreparedRequest:
        """The plugin's request for ``payload``, with the fields the ledger and the guard read."""
        payload = require_sanitised(payload, entry=f"{self.id}.prepare")
        try:
            request = self._inner.prepare(task, payload)
        except (ProviderError, PromptBoundaryError, BoundaryForgery):
            raise
        except Exception as error:  # noqa: BLE001 - its text may repeat the prompt
            raise ProviderError(f"adapter_failed {type(error).__name__}") from None
        return self._checked(request, task, payload)

    def _checked(
        self, request: object, task: ReviewTask, payload: SanitisedPayload
    ) -> PreparedRequest:
        if not isinstance(request, PreparedRequest) or not isinstance(request.body, bytes):
            raise ProviderError("adapter_request_invalid")
        inner = request.adjust

        def adjust(change: Adjustment) -> PreparedRequest | None:
            other = inner(change) if inner is not None else None
            return None if other is None else self._checked(other, task, payload)

        return replace(
            request,
            provider=self.id,
            model=self._model,
            payload_hash=payload.payload_hash,
            candidate_id=str(payload.candidate_id),
            task=task.name,
            prompt_version=task.prompt_version,
            prompt_hash=task.prompt_hash,
            static_text=(),
            settings_key=f"{self._settings_key};{request.settings_key}",
            schema_hash=schema_hash(schema_text(task)),
            account=self._account,
            sign=None,  # an entry of kind custom has no identity to sign in with
            decode=None,
            adjust=adjust if inner is not None else None,
        )

    def parse(self, raw: RawResponse) -> LLMVerdict:
        """The plugin's reading of ``raw``, which has to be a verdict."""
        verdict: Any = self._read("parse", raw)
        if not isinstance(verdict, LLMVerdict):
            raise ProviderParseError("adapter_verdict_invalid")
        return verdict

    def extract_text(self, raw: RawResponse) -> str:
        """The text of the answer, by the plugin when it knows the envelope."""
        if not callable(getattr(self._inner, "extract_text", None)):
            return text_of(raw)
        text = self._read("extract_text", raw)
        if not isinstance(text, str):
            raise ProviderParseError("adapter_text_invalid")
        return text

    def _read(self, method: str, raw: RawResponse) -> Any:
        try:
            return getattr(self._inner, method)(raw)
        except ProviderError:
            raise
        except Exception as error:  # noqa: BLE001 - its text may repeat the answer
            raise ProviderParseError(f"adapter_failed {type(error).__name__}") from None
