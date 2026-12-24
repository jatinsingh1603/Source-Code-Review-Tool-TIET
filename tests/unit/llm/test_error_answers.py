"""What an error answer says decides what is sent next, and under which name it is reported (E22).

The messages are those of the vendors' own documentation and servers.
"""

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pydantic import SecretStr

from codekavach.config.models.llm import BudgetSettings, ProviderSettings
from codekavach.llm.budget import Prices, ScanBudget
from codekavach.llm.lifecycle import MAX_ADJUSTMENTS, ManagedSession, retry_after
from codekavach.llm.providers.base import (
    PromptTooLarge,
    ProviderParseError,
    ProviderRefused,
    ProviderUnavailable,
    RawResponse,
    parse_response,
)
from codekavach.llm.providers.bedrock import BedrockProvider
from codekavach.llm.providers.registry import REGISTRY
from codekavach.llm.tasks.triage import TriageTask
from codekavach.privacy.egress.session import Dispatch
from tests.support.factories import make_payload, make_verdict

KEY = SecretStr("sk-test-SYNTHETICKEY0000")  # pragma: allowlist secret
TASK = TriageTask()
VERDICT = json.dumps(make_verdict().model_dump(mode="json", exclude={"schema_version"}))
CLAUDE = {"stop_reason": "end_turn", "content": [{"type": "text", "text": VERDICT}]}
CHAT = {"choices": [{"finish_reason": "stop", "message": {"content": VERDICT}}]}
SERVER = {"kind": "openai-compatible", "model": "m", "base_url": "https://llm.example.org/v1"}


@dataclass
class Vendor:
    """Answers with what ``answer`` gives for a request: a status, a body and headers."""

    answer: Callable[[dict[str, Any], int], tuple[int, dict[str, Any], dict[str, str]]]
    sent: list[dict[str, Any]] = field(default_factory=list)
    headers: list[dict[str, str]] = field(default_factory=list)

    def dispatch(self, request: Any, **_: Any) -> Dispatch:
        document = json.loads(request.body)
        self.sent.append(document)
        self.headers.append(dict(request.headers))
        status, body, headers = self.answer(document, len(self.sent))
        return Dispatch("answered", status=status, body=json.dumps(body).encode(), headers=headers)


def adapter(fields: dict[str, Any], **options: Any) -> Any:
    settings = ProviderSettings.model_validate({**fields, "options": options})
    return REGISTRY[str(fields["kind"])].build("p", settings, KEY)


CLAUDE_FIELDS = {"kind": "anthropic", "model": "claude-test"}


def session_for(vendor: Vendor, retries: int = 0) -> ManagedSession:
    return ManagedSession(
        vendor,  # type: ignore[arg-type]
        provider_settings=ProviderSettings.model_validate(SERVER),
        budget=ScanBudget(BudgetSettings(), Prices()),
        cache=None,
        max_retries=retries,
        sleep=lambda _: None,
    )


def ask(session: ManagedSession, chosen: Any, text: str | None = None) -> Dispatch:
    payload = make_payload() if text is None else make_payload(text=_sanitised(text), line_map=())
    request = chosen.prepare(TASK, payload)
    return session.dispatch(request, provider="p", model="m", task="triage", payload=payload)


def _sanitised(text: str) -> Any:
    from codekavach.core.models.text import SanitisedText  # noqa: PLC0415

    return SanitisedText(text)


def error(message: str, **more: Any) -> dict[str, Any]:
    return {"error": {"message": message, **more}}


# --- an answer about the material is not one about the request ----------------------------------

FILTERED = {
    "azure": (
        400,
        error(
            "The response was filtered due to the prompt triggering Azure OpenAI's content "
            "management policy.",
            code="content_filter",
            status=400,
            innererror={"code": "ResponsibleAIPolicyViolation"},
        ),
    ),
    "openai": (400, error("Rejected by the safety system.", code="content_policy_violation")),
    "openai_reasoning": (
        400,
        error("Invalid prompt: your prompt was flagged as potentially violating our policy."),
    ),
    "openrouter": (403, error("model requires moderation. Your input was flagged", code=403)),
}
TOO_LONG = {
    "openai": (400, error("Input tokens exceed the limit.", code="context_length_exceeded")),
    "anthropic": (400, error("prompt is too long: 213462 tokens > 200000 maximum")),
    "anthropic_size": (413, error("Request exceeds the maximum size", type="request_too_large")),
    "bedrock": (400, {"message": "Input is too long for requested model."}),
    "gemini": (
        400,
        error("The input token count (1200000) exceeds the maximum number of tokens allowed."),
    ),
    "vllm": (
        400,
        error(
            "This model's maximum context length is 4096 tokens. However, you requested 12000 "
            "tokens (4000 in the messages, 8000 in the completion)."
        ),
    ),
}
SCHEMA = (
    400,
    {"message": "The response could not be completed to match the schema. Try again."},
)


@pytest.mark.parametrize("name", sorted(FILTERED))
def test_a_prompt_the_vendor_filtered_is_a_refusal_and_sent_once(name: str) -> None:
    status, body = FILTERED[name]
    vendor = Vendor(lambda *_: (status, body, {}))
    session = session_for(vendor, retries=2)
    result = ask(session, adapter(SERVER, temperature=0.0))
    assert len(vendor.sent) == 1 and session.adjusted == 0
    with pytest.raises(ProviderRefused):
        parse_response(RawResponse(result.status or 0, result.body))


@pytest.mark.parametrize("name", sorted(TOO_LONG))
def test_a_prompt_the_vendor_finds_too_long_is_named_and_sent_once(name: str) -> None:
    status, body = TOO_LONG[name]
    vendor = Vendor(lambda *_: (status, body, {}))
    result = ask(session_for(vendor, retries=2), adapter(CLAUDE_FIELDS))
    assert len(vendor.sent) == 1
    with pytest.raises(PromptTooLarge):
        parse_response(RawResponse(result.status or 0, result.body))


def test_bedrock_reports_an_unenforced_schema_as_a_400_and_the_request_stays_as_it_is() -> None:
    """The request is valid, so changing it would be wrong; the reviewer asks again."""
    status, body = SCHEMA
    vendor = Vendor(lambda *_: (status, body, {}))
    result = ask(session_for(vendor), adapter(CLAUDE_FIELDS))
    assert len(vendor.sent) == 1
    with pytest.raises(ProviderParseError, match="schema_not_enforced"):
        parse_response(RawResponse(result.status or 0, result.body))


def test_filtered_prompts_do_not_use_up_the_changes_other_candidates_need() -> None:
    def answer(body: dict[str, Any], number: int) -> tuple[int, dict[str, Any], dict[str, str]]:
        if number <= 5:
            return (*FILTERED["azure"], {})
        if "temperature" in body:
            return 400, error("Unsupported value: 'temperature'"), {}
        return 200, CHAT, {}

    vendor = Vendor(answer)
    session = session_for(vendor)
    chosen = adapter(SERVER, temperature=0.0)
    assert [ask(session, chosen).status for _ in range(6)] == [400] * 5 + [200]


@pytest.mark.parametrize(
    "echoed",
    ["code = 'content_filter'", "raise Error('context_length_exceeded')", "model 'x' not found"],
)
def test_client_code_repeated_in_an_error_is_not_read_as_the_error(echoed: str) -> None:
    """FastAPI servers (vLLM) repeat the refused request; the code under review is in it."""

    def answer(body: dict[str, Any], _: int) -> tuple[int, dict[str, Any], dict[str, str]]:
        if "temperature" not in body:
            return 200, CHAT, {}
        detail = {
            "loc": ["body", "temperature"],
            "msg": "Extra inputs are not permitted",
            "input": body,
        }
        return 422, {"detail": [detail]}, {}

    vendor = Vendor(answer)
    chosen = adapter(SERVER, temperature=0.0)
    assert ask(session_for(vendor), chosen, f"{echoed}\n").status == 200
    first, second = vendor.sent
    assert echoed in json.dumps(first).replace('\\"', '"')
    assert first.pop("temperature") == 0.0
    assert second == first  # nothing else was changed either


@pytest.mark.parametrize(
    "body",
    [b"", b"\xff\xfe\x00", b"[" * 100_000, b"null", b"7", b'"x"', b"<html>502</html>", b"{" * 9],
)
@pytest.mark.parametrize("status", [400, 403, 413, 422, 500, 529])
def test_an_error_body_of_any_shape_is_an_error_and_nothing_worse(status: int, body: bytes) -> None:
    with pytest.raises((ProviderUnavailable, PromptTooLarge)):
        parse_response(RawResponse(status, body))
    vendor = Vendor(lambda *_: (status, {}, {}))
    vendor_body = Dispatch("answered", status=status, body=body)
    vendor.dispatch = lambda *_, **__: vendor_body  # type: ignore[method-assign]
    assert ask(session_for(vendor), adapter(SERVER)).status == status


# --- limits an answer states --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("fields", "message", "limit_field", "wanted"),
    [
        (
            CLAUDE_FIELDS,
            "max_tokens: 8192 > 4096, which is the maximum allowed number of output tokens",
            "max_tokens",
            4096,
        ),
        (
            SERVER,
            "max_tokens is too large: 8192. This model supports at most 4096 completion tokens",
            "max_tokens",
            4096,
        ),
        (
            SERVER,
            "'max_tokens' or 'max_completion_tokens' is too large: 8192. This model's maximum "
            "context length is 8192 tokens and your request has 1308 input tokens "
            "(8192 > 8192 - 1308).",
            "max_tokens",
            8192 - 1308,
        ),
        (
            SERVER,
            "This model's maximum context length is 8192 tokens. However, you requested 9500 "
            "tokens (1308 in the messages, 8192 in the completion). Please reduce the length of "
            "the messages or completion.",
            "max_tokens",
            8192 - 1308,
        ),
        (
            CLAUDE_FIELDS,
            "input length and `max_tokens` exceed context limit: 196000 + 8192 > 200000, decrease "
            "input length or `max_tokens` and try again",
            "max_tokens",
            4000,
        ),
    ],
)
def test_the_output_limit_becomes_what_the_answer_says_is_left(
    fields: dict[str, Any], message: str, limit_field: str, wanted: int
) -> None:
    good = CLAUDE if fields is CLAUDE_FIELDS else CHAT

    def answer(body: dict[str, Any], _: int) -> tuple[int, dict[str, Any], dict[str, str]]:
        too_much = body[limit_field] > wanted
        return (400, error(message), {}) if too_much else (200, good, {})

    vendor = Vendor(answer)
    assert ask(session_for(vendor), adapter(fields)).status == 200
    first, second = vendor.sent
    assert (first.pop(limit_field), second.pop(limit_field)) == (8192, wanted)
    assert second == first


def test_a_learned_output_limit_holds_for_the_scan_and_is_not_doubled() -> None:
    def answer(body: dict[str, Any], _: int) -> tuple[int, dict[str, Any], dict[str, str]]:
        limit = body["max_tokens"]
        if limit > 4096:
            return 400, error(f"max_tokens: {limit} > 4096, which is the maximum"), {}
        return 200, {"stop_reason": "max_tokens", "content": []}, {}

    vendor = Vendor(answer)
    session = session_for(vendor)
    chosen = adapter(CLAUDE_FIELDS)
    for _ in range(3):
        ask(session, chosen)
    assert [body["max_tokens"] for body in vendor.sent] == [8192, 4096, 4096, 4096]


def test_a_stated_window_is_kept_and_the_room_one_long_prompt_left_is_not() -> None:
    window = 16_000

    def answer(body: dict[str, Any], _: int) -> tuple[int, dict[str, Any], dict[str, str]]:
        prompt = 14_000 if "long_marker" in json.dumps(body) else 2_000
        if prompt + body["max_tokens"] > window:
            text = (
                f"This model's maximum context length is {window} tokens and your request has "
                f"{prompt} input tokens"
            )
            return 400, error(text), {}
        return 200, CHAT, {}

    vendor = Vendor(answer)
    session = session_for(vendor)
    chosen = adapter(SERVER)
    assert ask(session, chosen, "long_marker = 1\n").status == 200
    assert [body["max_tokens"] for body in vendor.sent] == [8192, 2000]
    assert ask(session, chosen).status == 200
    assert vendor.sent[-1]["max_tokens"] > 2000  # a short prompt gets its room back


# --- more than one refused setting --------------------------------------------------------------


def test_two_refused_settings_are_both_removed_and_both_remembered() -> None:
    def answer(body: dict[str, Any], _: int) -> tuple[int, dict[str, Any], dict[str, str]]:
        if "max_tokens" in body:
            return 400, error("Unsupported parameter: 'max_tokens'"), {}
        if "temperature" in body:
            return 400, error("Unsupported value: 'temperature'"), {}
        return 200, CHAT, {}

    vendor = Vendor(answer)
    session = session_for(vendor)
    chosen = adapter(SERVER, temperature=0.0)
    assert [ask(session, chosen).status for _ in range(3)] == [200, 200, 200]
    assert len(vendor.sent) == 5  # three for the first candidate, one for each other
    assert vendor.sent[-1].keys() == vendor.sent[2].keys()


def test_claude_without_schema_and_without_forced_tools_is_asked_in_words() -> None:
    """An organisation with its own encryption keys has no structured outputs."""

    def answer(body: dict[str, Any], _: int) -> tuple[int, dict[str, Any], dict[str, str]]:
        if "output_config" in body:
            return 400, error("output_config.format: not available to your organization"), {}
        if body.get("tool_choice", {}).get("type") == "tool":
            return 400, error("tool_choice: forcing a tool is not supported"), {}
        return 200, CLAUDE, {}

    vendor = Vendor(answer)
    assert ask(session_for(vendor), adapter(CLAUDE_FIELDS)).status == 200
    assert "tools" not in vendor.sent[2] and "cited_lines" in str(vendor.sent[2]["system"])


def test_a_vendor_with_a_new_complaint_every_time_is_not_asked_for_ever() -> None:
    words = ["first", "second", "third", "fourth", "fifth", "sixth", "seventh"]
    vendor = Vendor(lambda _, number: (400, error(f"{words[number - 1]} problem"), {}))
    ask(session_for(vendor), adapter(CLAUDE_FIELDS))
    assert len(vendor.sent) == 1 + MAX_ADJUSTMENTS


def test_the_same_complaint_with_another_request_id_is_the_same_complaint() -> None:
    vendor = Vendor(
        lambda _, number: (400, error(f"bad request (request id: 20261224000{number}abcdef)"), {})
    )
    ask(session_for(vendor), adapter(CLAUDE_FIELDS))
    assert len(vendor.sent) == 2


def test_a_model_that_does_not_think_loses_the_effort_and_nothing_else() -> None:
    def answer(body: dict[str, Any], _: int) -> tuple[int, dict[str, Any], dict[str, str]]:
        if "think" in body:
            return 400, {"error": '"m" does not support thinking'}, {}
        return 200, {"done_reason": "stop", "message": {"content": VERDICT}}, {}

    vendor = Vendor(answer)
    chosen = adapter({"kind": "ollama", "model": "m"}, reasoning_effort="high")
    assert ask(session_for(vendor), chosen).status == 200
    first, second = vendor.sent
    assert first.pop("think") == "high"
    assert second == first


# --- retries ------------------------------------------------------------------------------------


def test_an_overloaded_vendor_is_asked_again() -> None:
    busy = error("Overloaded", type="overloaded_error")
    vendor = Vendor(lambda _, n: (529, busy, {}) if n < 3 else (200, CLAUDE, {}))
    assert ask(session_for(vendor, retries=2), adapter(CLAUDE_FIELDS)).status == 200
    assert len(vendor.sent) == 3


@pytest.mark.parametrize(
    ("body", "headers"),
    [
        (error("You exceeded your current quota.", code="insufficient_quota"), {}),
        (error("limit reached", details={"code": "enforced_spend_limit_reached"}), {}),
        (error("rate limited"), {"X-Should-Retry": "false"}),
    ],
)
def test_waiting_does_not_help_a_spent_account(
    body: dict[str, Any], headers: dict[str, str]
) -> None:
    vendor = Vendor(lambda *_: (429, body, headers))
    assert ask(session_for(vendor, retries=2), adapter(SERVER)).status == 429
    assert len(vendor.sent) == 1


@pytest.mark.parametrize("value", ["nan", "-nan", "soon", "", "Wed, 21 Oct 2026 07:28:00 GMT"])
def test_a_delay_that_is_no_number_is_ignored(value: str) -> None:
    assert retry_after({"Retry-After": value}) is None


@pytest.mark.parametrize(("value", "seconds"), [("inf", 60.0), ("1e999", 60.0), ("-5", 0.0)])
def test_a_delay_is_kept_in_bounds(value: str, seconds: float) -> None:
    assert retry_after({"retry-after": value}) == seconds


def test_every_attempt_at_bedrock_is_signed_when_it_goes(monkeypatch: pytest.MonkeyPatch) -> None:
    """A signature is valid for five minutes; a wait for budget or a retry may take longer."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")  # pragma: allowlist secret
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "synthetic-secret-access-key")
    clock = [datetime(2026, 12, 24, 10, 0, tzinfo=UTC)]

    def answer(_: dict[str, Any], number: int) -> tuple[int, dict[str, Any], dict[str, str]]:
        clock[0] += timedelta(minutes=10)
        good = {"stopReason": "end_turn", "output": {"message": {"content": [{"text": VERDICT}]}}}
        return (503, {"message": "busy"}, {}) if number == 1 else (200, good, {})

    vendor = Vendor(answer)
    settings = ProviderSettings.model_validate(
        {"kind": "bedrock", "model": "m", "region": "eu-west-1"}
    )
    chosen = BedrockProvider("p", settings, clock=lambda: clock[0])
    assert ask(session_for(vendor, retries=1), chosen).status == 200
    first, second = vendor.headers
    assert (first["x-amz-date"], second["x-amz-date"]) == ("20261224T100000Z", "20261224T101000Z")
    assert first["authorization"] != second["authorization"]
