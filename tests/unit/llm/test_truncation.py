"""An answer that was cut off, a refusal and an oversize prompt are each told apart (E22-02)."""

import json
from typing import Any

import pytest

from codekavach.config.models.llm import BudgetSettings, LLMSettings, ProviderSettings
from codekavach.llm.budget import Prices, ScanBudget
from codekavach.llm.lifecycle import ManagedSession
from codekavach.llm.providers.base import (
    CONTEXT_WINDOW_FULL,
    OUTPUT_TRUNCATED,
    PromptTooLarge,
    ProviderParseError,
    ProviderRefused,
    ProviderTruncated,
    RawResponse,
    parse_response,
    usage_of,
)
from codekavach.llm.providers.ollama import CONTEXT_STEP, OllamaProvider
from codekavach.llm.providers.openai_api import OpenAIChatProvider
from codekavach.llm.providers.request import MAX_OUTPUT_TOKENS, RequestSettings
from codekavach.llm.tasks.triage import TriageTask
from codekavach.privacy.egress.session import Dispatch
from tests.support.factories import make_payload, make_verdict

TASK = TriageTask()
VERDICT = make_verdict()
WHOLE = json.dumps(VERDICT.model_dump(mode="json", exclude={"schema_version"}))
HALF = WHOLE[: len(WHOLE) // 2]


def _gemini(reason: str, text: str = HALF) -> dict[str, Any]:
    return {"candidates": [{"finishReason": reason, "content": {"parts": [{"text": text}]}}]}


CUT_OFF: dict[str, dict[str, Any]] = {
    "anthropic": {"stop_reason": "max_tokens", "content": [{"type": "text", "text": HALF}]},
    "anthropic_tool": {"stop_reason": "max_tokens", "content": [{"type": "tool_use", "input": {}}]},
    "bedrock": {
        "stopReason": "max_tokens",
        "output": {"message": {"content": [{"text": HALF}]}},
    },
    "chat": {"choices": [{"finish_reason": "length", "message": {"content": HALF}}]},
    "chat_nothing": {"choices": [{"finish_reason": "length", "message": {"content": None}}]},
    "responses": {
        "status": "incomplete",
        "incomplete_details": {"reason": "max_output_tokens"},
        "output": [{"type": "reasoning"}],
    },
    "gemini": _gemini("MAX_TOKENS"),
    "ollama": {"done_reason": "length", "message": {"content": HALF}},
}
WINDOW_FULL: dict[str, dict[str, Any]] = {
    "anthropic": {"stop_reason": "model_context_window_exceeded", "content": []},
    "bedrock": {"stopReason": "model_context_window_exceeded", "output": {}},
}
FILTERED: dict[str, dict[str, Any]] = {
    "anthropic": {"stop_reason": "refusal", "content": []},
    "bedrock_filter": {"stopReason": "content_filtered", "output": {}},
    "bedrock_guardrail": {"stopReason": "guardrail_intervened", "output": {}},
    "chat": {"choices": [{"finish_reason": "content_filter", "message": {"content": HALF}}]},
    "responses": {
        "status": "incomplete",
        "incomplete_details": {"reason": "content_filter"},
        "output": [],
    },
    "gemini_prompt": {"promptFeedback": {"blockReason": "SAFETY"}},
    "gemini_safety": _gemini("SAFETY"),
    "gemini_recitation": _gemini("RECITATION"),
    "gemini_prohibited": _gemini("PROHIBITED_CONTENT"),
}
NOT_ENFORCED: dict[str, dict[str, Any]] = {
    # the text is a whole verdict: the vendor's word that it is not to be used still counts
    "anthropic": {
        "stop_reason": "schema_enforcement_failed",
        "content": [{"type": "text", "text": WHOLE}],
    },
    "bedrock": {
        "stopReason": "malformed_model_output",
        "output": {"message": {"content": [{"text": WHOLE}]}},
    },
}


def parse(envelope: dict[str, Any]) -> object:
    return parse_response(RawResponse(200, json.dumps(envelope).encode()))


@pytest.mark.parametrize("name", sorted(CUT_OFF))
def test_an_answer_cut_off_at_the_limit_says_so(name: str) -> None:
    with pytest.raises(ProviderTruncated) as caught:
        parse(CUT_OFF[name])
    assert caught.value.reason == OUTPUT_TRUNCATED


@pytest.mark.parametrize("name", sorted(WINDOW_FULL))
def test_a_full_context_window_is_a_reason_of_its_own(name: str) -> None:
    with pytest.raises(ProviderTruncated) as caught:
        parse(WINDOW_FULL[name])
    assert caught.value.reason == CONTEXT_WINDOW_FULL


@pytest.mark.parametrize("name", sorted(FILTERED))
def test_every_content_filter_is_a_refusal(name: str) -> None:
    with pytest.raises(ProviderRefused):
        parse(FILTERED[name])


@pytest.mark.parametrize("name", sorted(NOT_ENFORCED))
def test_an_answer_the_vendor_could_not_hold_to_the_schema_is_discarded(name: str) -> None:
    with pytest.raises(ProviderParseError, match="schema_not_enforced") as caught:
        parse(NOT_ENFORCED[name])
    assert not isinstance(caught.value, ProviderRefused | ProviderTruncated)


def test_hidden_reasoning_counts_as_output() -> None:
    body = {
        "usageMetadata": {
            "promptTokenCount": 7,
            "candidatesTokenCount": 10,
            "thoughtsTokenCount": 90,
        }
    }
    assert usage_of(json.dumps(body).encode()).output_tokens == 100


# --- one more try with twice the room -----------------------------------------------------------


class Vendor:
    """Cuts an answer off below ``enough`` output tokens."""

    def __init__(self, enough: int) -> None:
        self.enough = enough
        self.limits: list[int] = []

    def dispatch(self, request: Any, **_: Any) -> Dispatch:
        limit = json.loads(request.body)["max_tokens"]
        self.limits.append(limit)
        done = limit >= self.enough
        envelope = {
            "choices": [
                {
                    "finish_reason": "stop" if done else "length",
                    "message": {"content": WHOLE if done else HALF},
                }
            ],
            "usage": {"prompt_tokens": 10, "completion_tokens": min(limit, self.enough)},
        }
        return Dispatch("answered", status=200, body=json.dumps(envelope).encode())


CHAT = {"kind": "openai-compatible", "model": "m", "base_url": "https://llm.example.org/v1"}


def ask(vendor: Vendor, limit: int, **limits: Any) -> tuple[Dispatch, ManagedSession]:
    settings = ProviderSettings.model_validate({**CHAT, "options": {"max_output_tokens": limit}})
    session = ManagedSession(
        vendor,  # type: ignore[arg-type]
        provider_settings=settings,
        budget=ScanBudget(BudgetSettings(**limits), Prices()),
        cache=None,
        max_retries=2,
        sleep=lambda _: None,
    )
    payload = make_payload()
    request = OpenAIChatProvider("p", settings).prepare(TASK, payload)
    result = session.dispatch(request, provider="p", model="m", task="triage", payload=payload)
    return result, session


def test_a_cut_off_answer_is_asked_once_more_with_twice_the_room() -> None:
    vendor = Vendor(enough=1500)
    result, session = ask(vendor, 1000)
    assert vendor.limits == [1000, 2000]
    assert parse_response(RawResponse(result.status or 0, result.body)) == VERDICT
    assert session.adjusted == 1


def test_it_is_asked_only_once_more() -> None:
    vendor = Vendor(enough=10**9)
    result, _ = ask(vendor, 1000)
    assert vendor.limits == [1000, 2000]
    with pytest.raises(ProviderTruncated):
        parse_response(RawResponse(result.status or 0, result.body))


def test_at_the_largest_limit_it_is_not_asked_again() -> None:
    vendor = Vendor(enough=10**9)
    ask(vendor, MAX_OUTPUT_TOKENS)
    assert vendor.limits == [MAX_OUTPUT_TOKENS]


def test_the_second_try_stays_inside_the_budget_and_does_not_end_the_scan() -> None:
    vendor = Vendor(enough=1500)
    result, session = ask(vendor, 1000, max_total_output_tokens=2500)
    assert vendor.limits == [1000]  # 1000 used and 2000 more would pass 2500
    with pytest.raises(ProviderTruncated):
        parse_response(RawResponse(result.status or 0, result.body))
    assert session.budget.stopped_by is None  # another candidate may still fit


# --- the context window -------------------------------------------------------------------------


def ollama(**options: Any) -> OllamaProvider:
    settings = ProviderSettings.model_validate({"kind": "ollama", "model": "m", "options": options})
    return OllamaProvider("local", settings, request=RequestSettings.resolve(settings))


def test_ollama_is_told_how_much_context_the_request_needs() -> None:
    request = ollama(max_output_tokens=2000).prepare(TASK, make_payload())
    body = json.loads(request.body)
    size = body["options"]["num_ctx"]
    assert size % CONTEXT_STEP == 0 and size >= request.input_tokens + 2000
    assert body["options"]["num_predict"] == 2000
    # the rubric is a system message, so the client's text cannot be read as the instructions
    assert [message["role"] for message in body["messages"]] == ["system", "user"]


def test_ollama_context_stops_at_the_configured_window() -> None:
    request = ollama(context_window=10_000).prepare(TASK, make_payload())
    body = json.loads(request.body)
    assert body["options"]["num_ctx"] == 10_000
    assert body["options"]["num_predict"] + request.input_tokens <= 10_000


@pytest.mark.parametrize("kind", ["ollama", "chat"])
def test_a_prompt_that_does_not_fit_is_refused_before_it_is_sent(kind: str) -> None:
    provider: Any = ollama(context_window=2048)
    if kind == "chat":
        settings = ProviderSettings.model_validate({**CHAT, "options": {"context_window": 2048}})
        provider = OpenAIChatProvider("p", settings, request=RequestSettings.resolve(settings))
    with pytest.raises(PromptTooLarge, match="prompt_exceeds_context_window"):
        provider.prepare(TASK, make_payload())


def test_the_output_limit_is_lowered_to_what_the_window_leaves() -> None:
    settings = ProviderSettings.model_validate({**CHAT, "options": {"context_window": 9000}})
    provider = OpenAIChatProvider(
        "p", settings, request=RequestSettings.resolve(settings, LLMSettings())
    )
    request = provider.prepare(TASK, make_payload())
    assert request.output_limit == 9000 - request.input_tokens < 8192
    assert json.loads(request.body)["max_tokens"] == request.output_limit
