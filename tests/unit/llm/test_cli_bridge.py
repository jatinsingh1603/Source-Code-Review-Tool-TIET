"""The ``cli-bridge`` adapter: the prompt it prepares and the output it understands (ADR-0019).

The outputs of the two vendor clients were captured from Claude Code 2.1.357 and Codex 0.180.0
talking to a server on the same machine, shortened to the fields that are read and one that is not.
"""

import dataclasses
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr

from codekavach.config import Settings
from codekavach.config.command_clients import CLIENTS
from codekavach.config.models.llm import LLMSettings, ProviderSettings
from codekavach.config.validate import semantic_checks
from codekavach.core.notices import CLIENT_NOT_ACCEPTED
from codekavach.llm.providers.base import (
    PreparedRequest,
    PromptTooLarge,
    ProviderError,
    ProviderParseError,
    ProviderRefused,
    ProviderTruncated,
    ProviderUnavailable,
    RawResponse,
    client_refused,
    model_unknown,
    usage_of,
)
from codekavach.llm.providers.cli_bridge import CliBridgeProvider
from codekavach.llm.providers.registry import build_adapter
from codekavach.llm.tasks.triage import TriageTask
from codekavach.privacy.egress.command import COMMAND_FAILED_STATUS
from codekavach.privacy.egress.session import Dispatch
from tests.support.factories import make_payload, make_verdict
from tests.unit.llm.test_adapters import FakeSession, managed

TASK = TriageTask()
VERDICT = json.dumps(make_verdict().model_dump(mode="json", exclude={"schema_version"}))
KEY = SecretStr("synthetic")
GATEWAY_TEXT = "当前分组 default 下对于模型 x 无可用渠道"


def provider(**entry: Any) -> CliBridgeProvider:
    fields = {"kind": "cli-bridge", "model": "m-1", "command": ["tool"], **entry}
    settings = ProviderSettings.model_validate(fields)
    settings.check("tool")
    client = settings.command_client
    return CliBridgeProvider("tool", settings, api_key=None if client is None else KEY)


def vendor(name: str, **options: Any) -> CliBridgeProvider:
    return provider(
        command=[CLIENTS[name].executable],
        base_url="https://gateway.example.test",
        api_key="env:SYNTHETIC_KEY",
        options={"client": name, **options},
    )


def decoded(adapter: CliBridgeProvider, output: object, status: int = 200) -> RawResponse:
    request = adapter.prepare(TASK, make_payload())
    assert request.decode is not None
    text = output if isinstance(output, str) else json.dumps(output)
    return request.decode(RawResponse(status, text.encode()))


def claude(**fields: Any) -> dict[str, Any]:
    return {
        "type": "result", "subtype": "success", "is_error": False, "stop_reason": "end_turn",
        "api_error_status": None, "result": VERDICT, "num_turns": 1,
        "usage": {"input_tokens": 11, "cache_read_input_tokens": 4, "output_tokens": 7}, **fields,
    }  # fmt: skip


def codex(*events: dict[str, Any]) -> str:
    warning = {"type": "error", "message": "Model metadata not found.", "severity": "warning"}
    first = [
        {"type": "thread.started", "thread_id": "t"},
        {"type": "item.completed", "item": {"id": "item_0", **warning}},
        {"type": "turn.started"},
    ]
    return "\n".join(json.dumps(event) for event in (*first, *events))


CODEX_DONE = codex(
    {"type": "item.completed", "item": {"id": "item_1", "type": "agent_message", "text": VERDICT}},
    {"type": "turn.completed", "usage": {"input_tokens": 11, "output_tokens": 7}},
)


def codex_failed(message: str) -> str:
    return codex({"type": "turn.failed", "error": {"message": message}})


def test_the_request_is_the_prompt_as_text() -> None:
    adapter = provider(command=["/opt/tools/tool", "--secret-looking-argument"])
    request = adapter.prepare(TASK, make_payload())
    text = request.body.decode()
    assert make_payload().text.expose() in text and "JSON Schema" in text
    assert request.url == "cli://tool" and dict(request.headers) == {}
    assert "--secret-looking-argument" not in request.settings_key + repr(request)


def test_two_commands_never_share_a_cached_answer() -> None:
    keys = {
        adapter.prepare(TASK, make_payload()).settings_key
        for adapter in (
            provider(),
            provider(command=["tool", "--other"]),
            provider(command=["/opt/tool"]),
            vendor("claude-code"),
            vendor("claude-code", reasoning_effort="low"),
            vendor("codex"),
        )
    }
    assert len(keys) == 6


def test_a_prompt_that_does_not_fit_is_not_prepared() -> None:
    small = provider(options={"context_window": 1024})
    with pytest.raises(PromptTooLarge):
        small.prepare(TASK, make_payload())


def test_a_command_prints_the_verdict() -> None:
    adapter = provider()
    assert adapter.parse(decoded(adapter, VERDICT)) == make_verdict()
    assert adapter.parse(decoded(adapter, f"```json\n{VERDICT}\n```\n")) == make_verdict()
    with pytest.raises(ProviderParseError, match="response_without_content"):
        adapter.parse(decoded(adapter, ""))


@pytest.mark.parametrize("client", [None, "claude-code", "codex"])
def test_a_failed_command_is_unavailable_and_never_retried(client: str | None) -> None:
    adapter = provider() if client is None else vendor(client)
    raw = decoded(adapter, "a message about src/secret.py", COMMAND_FAILED_STATUS)
    with pytest.raises(ProviderUnavailable, match=r"^command_failed$"):
        adapter.parse(raw)
    assert b"secret.py" not in raw.body
    failed = Dispatch("answered", status=COMMAND_FAILED_STATUS, body=b"")
    fake = FakeSession(failed)
    sleeps: list[float] = []
    result = send(managed(fake, sleeps), adapter.prepare(TASK, make_payload()))
    assert (result.status, fake.calls, sleeps) == (COMMAND_FAILED_STATUS, 1, [])


def send(session: Any, request: PreparedRequest) -> Dispatch:
    result: Dispatch = session.dispatch(
        request, provider="tool", model="m-1", task="triage", payload=make_payload()
    )
    return result


def test_the_answer_of_claude_code() -> None:
    adapter = vendor("claude-code")
    raw = decoded(adapter, claude())
    assert adapter.parse(raw) == make_verdict()
    usage = usage_of(raw.body)
    assert (usage.input_tokens, usage.output_tokens) == (15, 7)


def test_the_answer_of_codex() -> None:
    adapter = vendor("codex")
    raw = decoded(adapter, CODEX_DONE)
    assert adapter.parse(raw) == make_verdict()
    assert usage_of(raw.body).input_tokens == 11


@pytest.mark.parametrize(
    ("client", "output", "error"),
    [
        (
            "claude-code",
            claude(is_error=True, stop_reason="stop_sequence", api_error="max_output_tokens"),
            ProviderTruncated,
        ),
        ("claude-code", claude(is_error=True, stop_reason="refusal"), ProviderRefused),
        ("claude-code", claude(stop_reason="max_tokens"), ProviderTruncated),
        (
            "codex",
            codex_failed("Incomplete response returned, reason: max_output_tokens"),
            ProviderTruncated,
        ),
        (
            "codex",
            codex_failed("Incomplete response returned, reason: content_filter"),
            ProviderRefused,
        ),
    ],
)
def test_an_answer_that_ended_early_keeps_its_reason(
    client: str, output: object, error: type[ProviderError]
) -> None:
    adapter = vendor(client)
    finished = isinstance(output, dict) and not output["is_error"]
    with pytest.raises(error):
        adapter.parse(decoded(adapter, output, 200 if finished else COMMAND_FAILED_STATUS))


def refused(client: str, status: int, text: str, kind: str = "new_api_error") -> RawResponse:
    if client == "codex":
        said: object = codex_failed(f"unexpected status {status} Unauthorized: {text}, url: x")
    else:
        said = claude(
            is_error=True, result=f"API Error: {status} {text}", api_error_status=status,
            api_error_type=kind,
        )  # fmt: skip
    return decoded(vendor(client), said, COMMAND_FAILED_STATUS)


@pytest.mark.parametrize("client", ["claude-code", "codex"])
def test_the_gateway_status_survives_the_client(client: str) -> None:
    unknown = refused(client, 503, GATEWAY_TEXT)
    assert unknown.status == 503 and model_unknown(unknown.status, unknown.body)
    stranger = refused(client, 401, "unauthorized client detected", "unauthorized_client_error")
    assert client_refused(stranger.status, stranger.body)
    key = refused(client, 401, "invalid token")
    assert key.status == 401 and not client_refused(key.status, key.body)
    assert refused(client, 429, "rate limited").status == 429


def test_the_last_status_codex_names_is_read() -> None:
    said = codex_failed(
        "exceeded retry limit, last status: 429 Too Many Requests. Try again later."
    )
    assert decoded(vendor("codex"), said, COMMAND_FAILED_STATUS).status == 429


def test_a_busy_gateway_behind_a_client_is_asked_again() -> None:
    busy = claude(is_error=True, result="busy", api_error_status=429, api_error_type="rate_limit")
    fake = FakeSession(
        Dispatch("answered", status=COMMAND_FAILED_STATUS, body=json.dumps(busy).encode()),
        Dispatch("answered", status=200, body=json.dumps(claude()).encode()),
    )
    adapter = vendor("claude-code")
    result = send(managed(fake, []), adapter.prepare(TASK, make_payload()))
    assert (fake.calls, result.status) == (2, 200)
    assert adapter.parse(RawResponse(200, result.body)) == make_verdict()


def test_a_client_the_gateway_does_not_accept_ends_the_review_with_advice() -> None:
    body = {
        "error": {"message": "unauthorized client detected", "type": "unauthorized_client_error"}
    }
    fake = FakeSession(Dispatch("answered", status=401, body=json.dumps(body).encode()))
    session = managed(fake, [])
    request = provider().prepare(TASK, make_payload())
    plain = dataclasses.replace(request, decode=None)
    assert send(session, plain).status == 401
    assert send(session, plain).error_kind == CLIENT_NOT_ACCEPTED
    assert fake.calls == 1
    (notice,) = session.notices
    assert notice.code == CLIENT_NOT_ACCEPTED
    assert "support" in notice.message and "command provider" in notice.message


def test_a_client_without_its_key_is_not_built(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SYNTHETIC_KEY", raising=False)
    entry = vendor("codex")._settings
    with pytest.raises(ProviderError, match="api_key_not_available"):
        build_adapter("tool", entry)


# --- the settings -------------------------------------------------------------------------------

BRIDGE = {"kind": "cli-bridge", "model": "m-1", "command": ["tool"]}
CLIENT = {
    **BRIDGE,
    "base_url": "https://gateway.example.test",
    "api_key": "env:SYNTHETIC_KEY",
    "options": {"client": "claude-code"},
}


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        ({**BRIDGE, "command": ["./tool"]}, "absolute path or the bare name"),
        ({**BRIDGE, "command": ["-tool"]}, "absolute path or the bare name"),
        ({**BRIDGE, "model": "m 1; rm"}, "becomes an argument of the command"),
        ({**BRIDGE, "command_allow_env": ["CODEKAVACH_VAULT_PASSPHRASE"]}, "never passed"),
        ({**BRIDGE, "command_allow_env": ["GITHUB_TOKEN"]}, "never passed"),
        ({**BRIDGE, "command_allow_env": ["LD_PRELOAD"]}, "never passed"),
        ({**BRIDGE, "command_allow_env": ["HOME"]}, "is set by CodeKavach"),
        ({**BRIDGE, "command_allow_env": ["A=B"]}, "is not a variable name"),
        ({**CLIENT, "command_allow_env": ["CLAUDE_CONFIG_DIR"]}, "is set by CodeKavach"),
        ({**BRIDGE, "base_url": "https://x.example.test"}, "base_url does nothing"),
        ({**BRIDGE, "api_key": "env:SYNTHETIC_KEY"}, "api_key does nothing"),
        ({**BRIDGE, "options": {"client": "other"}}, "must be one of claude-code, codex"),
        ({**BRIDGE, "options": {"temperature": 0.1}}, "temperature does nothing"),
        ({**BRIDGE, "options": {"max_output_tokens": 900}}, "max_output_tokens does nothing"),
        ({**BRIDGE, "options": {"reasoning_effort": "low"}}, "reasoning_effort does nothing"),
        (
            {**CLIENT, "options": {"client": "codex", "max_output_tokens": 900}},
            "max_output_tokens does nothing for Codex CLI",
        ),
        ({**CLIENT, "base_url": None}, "CK-CFG-033.*base_url is required"),
        ({**CLIENT, "api_key": None}, "CK-CFG-033.*api_key is required"),
        ({**CLIENT, "trust_tier": "local"}, "trust_tier cannot be local"),
        ({"kind": "openai", "model": "m", "command": ["x"]}, "read for kind cli-bridge only"),
        (
            {"kind": "openai", "model": "m", "options": {"client": "codex"}},
            "read for kind cli-bridge only",
        ),
    ],
)
def test_an_entry_that_could_not_work_or_would_do_nothing_is_refused(
    entry: dict[str, Any], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        LLMSettings.model_validate({"providers": {"p": entry}})


def test_auto_passes_a_command_over_until_it_is_allowed() -> None:
    off = LLMSettings.model_validate({"providers": {"p": BRIDGE}})
    assert off.allow_command_providers is False
    assert off.select_provider()[0::2] == ("mock", "command_providers_not_allowed")
    on = LLMSettings.model_validate({"allow_command_providers": True, "providers": {"p": BRIDGE}})
    assert on.select_provider()[0::2] == ("p", None)


def test_a_variable_that_holds_a_secret_of_codekavach_is_refused_whatever_its_name() -> None:
    document = {
        "llm": {"providers": {"p": {**BRIDGE, "command_allow_env": ["BANK_PASS", "TOOL_KEY"]}}},
        "privacy": {"vault": {"key_source": "passphrase", "passphrase": "env:BANK_PASS"}},
    }
    settings = Settings.model_validate(document)
    found = semantic_checks(settings, {}, project_root=Path("/x"))
    (issue,) = [i for i in found if i.key == "llm.providers.p.command_allow_env"]
    assert "BANK_PASS holds a secret" in issue.message and "TOOL_KEY" not in issue.message


def test_the_effort_a_client_does_not_have_is_an_error() -> None:
    def problems(entry: dict[str, Any], **llm: Any) -> list[str]:
        document = {
            "default_provider": "p", "allow_command_providers": True, "providers": {"p": entry},
        }  # fmt: skip
        settings = Settings.model_validate({"llm": {**document, **llm}})
        return [issue.message for issue in semantic_checks(settings, {}, project_root=Path("/x"))]

    assert any(
        "reasoning_effort does nothing" in m for m in problems(BRIDGE, reasoning_effort="low")
    )
    assert any("temperature does nothing" in m for m in problems(BRIDGE, temperature=0.2))
    wrong = {**CLIENT, "options": {"client": "claude-code", "reasoning_effort": "minimal"}}
    assert any("use one of low, medium" in message for message in problems(wrong))
