"""What each vendor is asked for, and the one other request a refusal is answered with (E22-02)."""

import json
from collections.abc import Callable
from typing import Any

import pytest
from pydantic import SecretStr

from codekavach.config.models.llm import BudgetSettings, ProviderSettings
from codekavach.llm.budget import Prices, ScanBudget
from codekavach.llm.lifecycle import MAX_FAILED_ADJUSTMENTS, ManagedSession
from codekavach.llm.providers.base import RawResponse, extract_content, parse_response
from codekavach.llm.providers.registry import REGISTRY
from codekavach.llm.schema.dialect import SchemaDialect, to_dialect
from codekavach.llm.schema.portable import UNSUPPORTED
from codekavach.llm.tasks.registry import TASKS, build_task
from codekavach.llm.tasks.triage import TriageTask
from codekavach.privacy.egress.guard import mask_static
from codekavach.privacy.egress.session import Dispatch
from tests.support.factories import make_payload, make_verdict

KEY = SecretStr("sk-test-SYNTHETICKEY0000")  # pragma: allowlist secret
TASK = TriageTask()
VERDICT = make_verdict()
VERDICT_JSON = json.dumps(VERDICT.model_dump(mode="json", exclude={"schema_version"}))
AWS = {
    "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE",  # pragma: allowlist secret
    "AWS_SECRET_ACCESS_KEY": "synthetic-secret-access-key",  # pragma: allowlist secret
}
FIELDS: dict[str, dict[str, Any]] = {
    "anthropic": {},
    "bedrock": {"region": "eu-west-1"},
    "openai": {},
    "azure-openai": {"base_url": "https://x.openai.azure.com"},
    "xai": {},
    "gemini": {},
    "vertex": {"options": {"project": "p", "location": "europe-west4"}},
    "openai-compatible": {"base_url": "https://llm.example.org/v1"},
    "litellm": {"base_url": "https://proxy.example.org"},
    "ollama": {},
}


@pytest.fixture(autouse=True)
def _aws(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in AWS.items():
        monkeypatch.setenv(name, value)


def adapter(kind: str, **options: Any) -> Any:
    fields = {"kind": kind, "model": "m-1", **FIELDS[kind]}
    fields["options"] = {**fields.get("options", {}), **options}
    return REGISTRY[kind].build("p", ProviderSettings.model_validate(fields), KEY)


def body(kind: str, **options: Any) -> dict[str, Any]:
    found: dict[str, Any] = json.loads(adapter(kind, **options).prepare(TASK, make_payload()).body)
    return found


def keys_of(node: object) -> set[str]:
    if isinstance(node, dict):
        return set(node) | {key for value in node.values() for key in keys_of(value)}
    if isinstance(node, list):
        return {key for value in node for key in keys_of(value)}
    return set()


# --- the default request of every wire format --------------------------------------------------

HOSTED = sorted(set(FIELDS) - {"ollama"})


@pytest.mark.parametrize("kind", HOSTED)
def test_no_temperature_is_sent_unless_the_operator_set_one(kind: str) -> None:
    """Reasoning models answer 400 to a request that carries a temperature."""
    assert "temperature" not in keys_of(body(kind))
    assert "temperature" in keys_of(body(kind, temperature=0.3))


@pytest.mark.parametrize(
    ("kind", "options", "limit"),
    [
        ("openai", {"wire_api": "chat"}, "max_completion_tokens"),
        ("azure-openai", {}, "max_completion_tokens"),
        ("xai", {}, "max_completion_tokens"),
        ("openai-compatible", {}, "max_tokens"),
        ("litellm", {}, "max_tokens"),
        ("openai", {}, "max_output_tokens"),
        ("azure-openai", {"wire_api": "responses"}, "max_output_tokens"),
        ("anthropic", {}, "max_tokens"),
    ],
)
def test_the_output_limit_has_the_name_the_service_expects(
    kind: str, options: dict[str, Any], limit: str
) -> None:
    document = body(kind, max_output_tokens=1234, **options)
    names = {"max_tokens", "max_completion_tokens", "max_output_tokens"} & document.keys()
    assert names == {limit}
    assert document[limit] == 1234


def test_the_anthropic_default_is_a_schema_and_no_tool() -> None:
    document = body("anthropic")
    assert document["output_config"] == {
        "format": {
            "type": "json_schema",
            "schema": to_dialect(TASK.output_schema(), SchemaDialect.ANTHROPIC),
        }
    }
    assert "tools" not in document and "tool_choice" not in document


def test_the_anthropic_tool_routes() -> None:
    offered = body("anthropic", structured_mode="tool")
    assert offered["tool_choice"] == {"type": "auto"}
    assert offered["tools"][0]["strict"] is True
    assert "record_verdict tool" in json.dumps(offered["system"])
    forced = body("anthropic", structured_mode="forced_tool")
    assert forced["tool_choice"] == {"type": "tool", "name": "record_verdict"}
    assert "strict" not in forced["tools"][0] and "output_config" not in forced


def test_the_bedrock_default_is_a_schema_and_no_tool() -> None:
    document = body("bedrock")
    wanted = document["outputConfig"]["textFormat"]
    assert wanted["type"] == "json_schema"
    sent = json.loads(wanted["structure"]["jsonSchema"]["schema"])
    assert sent == to_dialect(TASK.output_schema(), SchemaDialect.BEDROCK)
    assert "toolConfig" not in document
    offered = body("bedrock", structured_mode="tool")["toolConfig"]
    assert offered["toolChoice"] == {"auto": {}} and offered["tools"][0]["toolSpec"]["strict"]
    forced = body("bedrock", structured_mode="forced_tool")["toolConfig"]
    assert forced["toolChoice"] == {"tool": {"name": "record_verdict"}}


def test_the_openai_tool_routes() -> None:
    schema = to_dialect(TASK.output_schema(), SchemaDialect.OPENAI)
    offered = body("openai-compatible", structured_mode="tool")
    function = offered["tools"][0]["function"]
    assert function["parameters"] == schema and function["strict"] is True
    assert offered["tool_choice"] == "auto" and "response_format" not in offered
    assert "record_verdict tool" in offered["messages"][0]["content"]
    forced = body("openai", structured_mode="forced_tool")
    assert forced["tools"][0]["name"] == "record_verdict"
    assert forced["tools"][0]["parameters"] == schema
    assert forced["tool_choice"] == {"type": "function", "name": "record_verdict"}
    assert "text" not in forced


def test_the_gemini_tool_routes() -> None:
    offered = body("gemini", structured_mode="tool")
    assert offered["tools"][0]["functionDeclarations"][0]["name"] == "record_verdict"
    assert offered["toolConfig"] == {"functionCallingConfig": {"mode": "AUTO"}}
    assert "responseMimeType" not in offered["generationConfig"]
    forced = body("vertex", structured_mode="forced_tool")["toolConfig"]["functionCallingConfig"]
    assert forced == {"mode": "ANY"}


@pytest.mark.parametrize(
    ("mode", "answer"),
    [
        (
            "chat",
            {"choices": [{"finish_reason": "tool_calls", "message": {"tool_calls": [
                {"type": "function", "function": {"name": "record_verdict"}}]}}]},
        ),
        ("responses", {"output": [{"type": "reasoning"}, {"type": "function_call"}]}),
        ("gemini", {"candidates": [{"finishReason": "STOP", "content": {"parts": [
            {"functionCall": {"name": "record_verdict"}}]}}]}),
    ],
)  # fmt: skip
def test_the_answer_of_a_tool_call_is_read(mode: str, answer: dict[str, Any]) -> None:
    if mode == "chat":
        call = answer["choices"][0]["message"]["tool_calls"][0]["function"]
        call["arguments"] = VERDICT_JSON
    elif mode == "responses":
        answer["output"][1]["arguments"] = VERDICT_JSON
    else:
        parts = answer["candidates"][0]["content"]["parts"]
        parts[0]["functionCall"]["args"] = json.loads(VERDICT_JSON)
    assert parse_response(RawResponse(200, json.dumps(answer).encode())) == VERDICT


def test_a_tool_call_that_the_model_announces_first_is_read() -> None:
    said = {"type": "message", "content": [{"type": "output_text", "text": "I record it now."}]}
    call = {"type": "function_call", "name": "record_verdict", "arguments": VERDICT_JSON}
    both = json.dumps({"object": "response", "output": [said, call]}).encode()
    assert parse_response(RawResponse(200, both)) == VERDICT
    alone = json.dumps({"object": "response", "output": [said]}).encode()
    assert extract_content(alone) == "I record it now."


@pytest.mark.parametrize("field", ["response_format", "structured_outputs", "guided_json"])
def test_a_server_with_guided_decoding_gets_the_bounds_in_its_own_field(field: str) -> None:
    document = body("openai-compatible", guided_decoding=field)
    sent = document[field]
    schema = {
        "response_format": lambda: sent["json_schema"]["schema"],
        "structured_outputs": lambda: sent["json"],
        "guided_json": lambda: sent,
    }[field]()
    assert schema == to_dialect(TASK.output_schema(limits=True), SchemaDialect.GRAMMAR)
    assert schema["properties"]["cwe"]["maxItems"] == 5
    assert {"response_format", "structured_outputs", "guided_json"} & document.keys() == {field}


def test_a_refused_guided_decoding_field_is_followed_by_json_mode() -> None:
    vendor = Vendor(lambda d: "unknown field" if "guided_json" in d else None, ANSWERS["chat"])
    chosen = adapter("openai-compatible", guided_decoding="guided_json")
    assert ask(managed(vendor), chosen).status == 200
    assert vendor.sent[1]["response_format"] == {"type": "json_object"}


def test_azure_can_speak_the_responses_api() -> None:
    settings = ProviderSettings.model_validate(
        {
            "kind": "azure-openai",
            "model": "m-1",
            "azure_deployment": "reviewer",
            "base_url": "https://x.openai.azure.com",
            "options": {"wire_api": "responses"},
        }
    )
    request = REGISTRY["azure-openai"].build("p", settings, KEY).prepare(TASK, make_payload())
    assert request.url == "https://x.openai.azure.com/openai/v1/responses"
    assert request.headers["api-key"] == KEY.get_secret_value()
    assert "authorization" not in request.headers
    document = json.loads(request.body)
    assert document["model"] == "reviewer" and document["store"] is False
    assert document["text"]["format"]["strict"] is True


@pytest.mark.parametrize("kind", ["xai", "litellm", "openai-compatible"])
def test_wire_api_is_read_by_every_service_that_has_both(kind: str) -> None:
    request = adapter(kind, wire_api="responses").prepare(TASK, make_payload())
    assert request.url.endswith("/responses") and "input" in json.loads(request.body)


def test_wire_api_is_refused_where_it_means_nothing() -> None:
    with pytest.raises(Exception, match="wire_api_not_supported"):
        adapter("anthropic", wire_api="responses")


# --- schemas every strict mode accepts ----------------------------------------------------------


def _check_strict(node: object) -> None:
    if isinstance(node, dict):
        assert not UNSUPPORTED & {key for key in node if key != "properties"}
        if "properties" in node:
            assert node["additionalProperties"] is False
            assert sorted(node["required"]) == sorted(node["properties"])
            for value in node["properties"].values():
                _check_strict(value)
        for key, value in node.items():
            if key != "properties":
                _check_strict(value)
    elif isinstance(node, list):
        for value in node:
            _check_strict(value)


@pytest.mark.parametrize("name", sorted(TASKS))
def test_every_answer_schema_is_strict_and_portable(name: str) -> None:
    """No numeric or length bound (400 at Anthropic and Bedrock), no optional property (OpenAI)."""
    _check_strict(build_task(name).output_schema())


def test_a_removed_array_limit_is_stated_in_words() -> None:
    lines = TASK.output_schema()["properties"]["cited_lines"]  # type: ignore[index]
    assert lines["description"].endswith("At most 20 items.")


# --- modes without a schema state it in the prompt, as text the guard knows is ours -------------


@pytest.mark.parametrize("mode", ["json_schema", "tool", "forced_tool", "json_object", "prompt"])
@pytest.mark.parametrize("kind", sorted(FIELDS))
def test_the_adapter_reports_all_the_fixed_text_it_adds(kind: str, mode: str) -> None:
    if mode not in REGISTRY[kind].capabilities.structured_modes:
        pytest.skip("not a mode of this adapter")
    payload = make_payload()
    request = adapter(kind, structured_mode=mode).prepare(TASK, payload)
    text = request.body.decode()
    assert "cited_lines" in text  # the shape is stated in every mode
    masked = mask_static(request.body, (*TASK.static_text(payload), *request.static_text))
    assert masked is not None
    left = masked.decode()
    assert "SELECT * FROM tbl_7" in left  # the client's part is still there to be scanned
    for ours in ("cited_lines", "JSON Schema", "Record the security verdict", "exactly once"):
        assert ours not in left


@pytest.mark.parametrize("kind", sorted(FIELDS))
def test_the_reported_text_does_not_depend_on_the_payload(kind: str) -> None:
    """Text reported as fixed is not scanned for client names, so none may come from a payload."""
    from codekavach.core.models.text import SanitisedText  # noqa: PLC0415

    other = make_payload(text=SanitisedText("y = other(param_9)\n"), line_map=())
    chosen = adapter(kind)
    assert (
        chosen.prepare(TASK, make_payload()).static_text == chosen.prepare(TASK, other).static_text
    )


# --- a refused request is answered with one other -----------------------------------------------


class Vendor:
    """A session whose provider refuses what ``refuses`` says and answers anything else."""

    def __init__(self, refuses: Callable[[dict[str, Any]], str | None], answer: dict[str, Any]):
        self.refuses = refuses
        self.answer = answer
        self.sent: list[dict[str, Any]] = []
        self.static: list[tuple[str, ...]] = []

    def dispatch(self, request: Any, *, static_text: Any = (), **_: Any) -> Dispatch:
        document = json.loads(request.body)
        self.sent.append(document)
        self.static.append(tuple(static_text))
        reason = self.refuses(document)
        if reason is not None:
            error = {"error": {"type": "invalid_request_error", "message": reason}}
            return Dispatch("answered", status=400, body=json.dumps(error).encode())
        return Dispatch("answered", status=200, body=json.dumps(self.answer).encode())


ANSWERS: dict[str, dict[str, Any]] = {
    "anthropic": {"stop_reason": "end_turn", "content": [{"type": "text", "text": VERDICT_JSON}]},
    "anthropic_tool": {
        "stop_reason": "tool_use",
        "content": [{"type": "tool_use", "input": json.loads(VERDICT_JSON)}],
    },
    "chat": {"choices": [{"finish_reason": "stop", "message": {"content": VERDICT_JSON}}]},
}


def managed(vendor: Vendor, **limits: Any) -> ManagedSession:
    return ManagedSession(
        vendor,  # type: ignore[arg-type]
        provider_settings=ProviderSettings.model_validate(
            {"kind": "openai-compatible", "model": "m", "base_url": "https://llm.example.org/v1"}
        ),
        budget=ScanBudget(BudgetSettings(**limits), Prices()),
        cache=None,
        max_retries=0,
        sleep=lambda _: None,
    )


def ask(session: ManagedSession, chosen: Any) -> Dispatch:
    payload = make_payload()
    return session.dispatch(
        chosen.prepare(TASK, payload), provider="p", model="m", task="triage", payload=payload
    )


def _refuses_forced_tool(document: dict[str, Any]) -> str | None:
    if document.get("tool_choice", {}).get("type") in {"tool", "any"}:
        return "tool_choice: forcing a tool is not supported on this model"
    return None


def _refuses_schema(document: dict[str, Any]) -> str | None:
    has_schema = "output_config" in document or "response_format" in document
    return "output_config: Extra inputs are not permitted" if has_schema else None


def _refuses_temperature(document: dict[str, Any]) -> str | None:
    return "`temperature` is deprecated for this model." if "temperature" in document else None


def _refuses_max_tokens(document: dict[str, Any]) -> str | None:
    if "max_tokens" in document:
        return "Unsupported parameter: 'max_tokens'. Use 'max_completion_tokens' instead."
    return None


def test_a_model_older_than_structured_outputs_gets_the_forced_tool() -> None:
    vendor = Vendor(_refuses_schema, ANSWERS["anthropic_tool"])
    result = ask(managed(vendor), adapter("anthropic"))
    assert parse_response(RawResponse(result.status or 0, result.body)) == VERDICT
    assert len(vendor.sent) == 2
    assert vendor.sent[1]["tool_choice"]["type"] == "tool"


def test_a_refused_temperature_is_dropped_and_nothing_else() -> None:
    vendor = Vendor(_refuses_temperature, ANSWERS["anthropic"])
    result = ask(managed(vendor), adapter("anthropic", temperature=0.0))
    assert result.status == 200
    first, second = vendor.sent
    assert first.pop("temperature") == 0.0
    assert second == first


def test_a_refused_output_limit_field_is_replaced_by_the_other() -> None:
    vendor = Vendor(_refuses_max_tokens, ANSWERS["chat"])
    assert ask(managed(vendor), adapter("openai-compatible")).status == 200
    first, second = vendor.sent
    assert second["max_completion_tokens"] == first["max_tokens"] and "max_tokens" not in second
    assert second["response_format"] == first["response_format"]


def test_a_server_without_schema_support_gets_json_mode_with_the_schema_in_words() -> None:
    vendor = Vendor(
        lambda d: "unknown" if d.get("response_format", {}).get("type") == "json_schema" else None,
        ANSWERS["chat"],
    )
    assert ask(managed(vendor), adapter("openai-compatible")).status == 200
    assert vendor.sent[1]["response_format"] == {"type": "json_object"}
    assert '"cited_lines"' in vendor.sent[1]["messages"][0]["content"]
    # the rebuilt request reports its own fixed text, so the guard can judge it on its own
    assert any("JSON Schema" in piece for piece in vendor.static[1])


def test_what_worked_is_used_for_the_rest_of_the_scan() -> None:
    vendor = Vendor(_refuses_temperature, ANSWERS["anthropic"])
    session = managed(vendor)
    chosen = adapter("anthropic", temperature=0.0)
    for _ in range(3):
        assert ask(session, chosen).status == 200
    assert ["temperature" in each for each in vendor.sent] == [True, False, False, False]
    assert session.adjusted == 1


def test_a_provider_that_refuses_everything_is_not_asked_for_ever() -> None:
    vendor = Vendor(lambda _: "your account is suspended", {})
    session = managed(vendor)
    chosen = adapter("anthropic")
    for _ in range(6):
        assert ask(session, chosen).status == 400
    assert len(vendor.sent) == 6 + MAX_FAILED_ADJUSTMENTS


def test_the_other_request_needs_budget_too() -> None:
    vendor = Vendor(_refuses_schema, ANSWERS["anthropic_tool"])
    session = managed(vendor, max_requests=1)
    assert ask(session, adapter("anthropic")).error_kind == "budget_exhausted"
    assert len(vendor.sent) == 1


def test_a_pinned_mode_is_not_changed() -> None:
    vendor = Vendor(_refuses_forced_tool, ANSWERS["anthropic"])
    result = ask(managed(vendor), adapter("anthropic", structured_mode="forced_tool"))
    assert result.status == 400 and len(vendor.sent) == 1


def test_only_ollama_is_sent_the_limits_its_grammar_enforces() -> None:
    """Without them a small model writes, for example, six CWE numbers and the answer is lost."""

    def keywords(node: Any) -> set[str]:
        if isinstance(node, list):
            return set().union(*map(keywords, node))
        if not isinstance(node, dict):
            return set()
        return set(node).union(*map(keywords, node.values()))

    schema = body("ollama")["format"]
    fields = schema["properties"]
    assert fields["cwe"]["maxItems"] == 5
    assert (fields["cwe"]["items"]["minimum"], fields["cwe"]["items"]["maximum"]) == (1, 99999)
    assert fields["cited_lines"]["maxItems"] == 20
    assert fields["needs_context"]["items"]["properties"]["symbol"]["maxLength"] == 128
    # a llama.cpp grammar refuses more than 2000 repetitions; validation still holds the length
    assert "maxLength" not in fields["explanation"]
    # the same fields otherwise, and every other vendor would answer 400 to a limit
    assert set(fields) == set(TASK.output_schema()["properties"])  # type: ignore[call-overload]
    for kind in sorted(FIELDS.keys() - {"ollama"}):
        assert not keywords(body(kind)) & {"maxItems", "maxLength", "minimum", "maximum"}, kind
