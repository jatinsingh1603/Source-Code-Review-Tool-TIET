"""What a vendor's or a server's prompt cache may hold, and for whom (ADR-0039)."""

import json
from typing import Any

import pytest
from pydantic import SecretStr, ValidationError

from codekavach.config.models.llm import ProviderSettings
from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.models.text import SanitisedText
from codekavach.llm.providers.anthropic_api import AnthropicProvider
from codekavach.llm.providers.base import usage_of
from codekavach.llm.providers.openai_api import OpenAIChatProvider
from codekavach.llm.review import _Bound
from codekavach.llm.tasks import build_task
from codekavach.llm.tasks.templated import CHALLENGES, PERSPECTIVES
from codekavach.privacy.egress.answers import answer_scope, prefix_cache_salt
from codekavach.privacy.egress.guard import ENVELOPE_WORDS
from tests.support.factories import make_payload

CANARY = "ck-canary-0123456789abcdef"
CODE = ("def fn_1(var_1):\n    return db_1(var_1)", "class cls_9:\n    attr_4 = call_7()")


def payload_of(code: str) -> SanitisedPayload:
    return make_payload(text=SanitisedText(code), line_map=())


def claude(**settings: Any) -> AnthropicProvider:
    entry = ProviderSettings.model_validate({"kind": "anthropic", "model": "m", **settings})
    return AnthropicProvider("claude", entry, api_key=SecretStr("k"))


def server(**options: Any) -> OpenAIChatProvider:
    entry = {"kind": "openai-compatible", "model": "m", "base_url": "http://127.0.0.1:8000/v1"}
    settings = ProviderSettings.model_validate({**entry, "options": options})
    return OpenAIChatProvider("lab", settings)


def sent(provider: Any, code: str = CODE[0], **bound: Any) -> dict[str, Any]:
    task = _Bound(build_task("review"), canary=CANARY, **bound)
    body: dict[str, Any] = json.loads(provider.prepare(task, payload_of(code)).body)
    return body


def before_the_breakpoint(body: dict[str, Any]) -> str:
    """The cached prefix: the API reads the tools, then the system blocks, then the messages."""
    marked = [i for i, block in enumerate(body["system"]) if "cache_control" in block]
    assert marked == [0]  # one breakpoint, and the shared part is one block
    assert "cache_control" not in json.dumps([body["messages"], body.get("tools", [])])
    return json.dumps([body.get("tools", []), body["system"][0]["text"]])


@pytest.mark.parametrize("mode", ["json_schema", "tool", "forced_tool", "prompt"])
def test_no_client_text_stands_before_the_breakpoint(mode: str) -> None:
    provider = claude(options={"structured_mode": mode})
    bodies = [sent(provider, code) for code in CODE]
    prefixes = {before_the_breakpoint(body) for body in bodies}
    assert len(prefixes) == 1  # nothing in it depends on the payload
    (prefix,) = prefixes
    for body, code in zip(bodies, CODE, strict=True):
        material = body["messages"][0]["content"]
        assert code in material and CANARY in material
        assert CANARY not in prefix
        delimiter = material.split()[0]
        assert delimiter not in prefix
        assert not any(line in prefix for line in code.splitlines())


def test_what_a_single_request_adds_comes_after_the_breakpoint() -> None:
    plain = sent(claude())
    other = sent(claude(), challenge=next(iter(CHALLENGES)))
    assert before_the_breakpoint(plain) == before_the_breakpoint(other)
    assert len(other["system"]) > 1
    whole = "".join(block["text"] for block in other["system"])
    unmarked = sent(claude(options={"prompt_cache": False}), challenge=next(iter(CHALLENGES)))
    assert unmarked["system"] == whole  # the model reads the same instructions either way


def test_another_perspective_is_cached_as_a_whole() -> None:
    body = sent(claude(), perspective=PERSPECTIVES[1])
    assert PERSPECTIVES[1] in before_the_breakpoint(body)


def test_the_cache_is_used_at_the_vendor_and_elsewhere_only_when_asked_for() -> None:
    gateway = "https://gateway.example.org"
    assert isinstance(sent(claude(base_url=gateway))["system"], str)
    assert before_the_breakpoint(sent(claude(base_url=gateway, options={"prompt_cache": True})))
    assert "ephemeral" in ENVELOPE_WORDS  # a client's name for something does not block it


def test_input_from_the_prompt_cache_counts_as_input() -> None:
    def used(**usage: Any) -> int:
        return usage_of(json.dumps({"usage": usage}).encode()).input_tokens

    cached = {"cache_creation_input_tokens": 200, "cache_read_input_tokens": 1800}
    assert used(input_tokens=50, **cached) == 2050
    assert used(inputTokens=50, cacheReadInputTokens=700, cacheWriteInputTokens=10) == 760
    assert used(prompt_tokens=2050, **cached) == 2050  # a gateway that repeats both names
    assert used(input_tokens=2050, input_tokens_details={"cached_tokens": 1800}) == 2050


def test_a_server_gets_the_salt_of_the_project_and_only_when_asked() -> None:
    assert "cache_salt" not in sent(server())
    one, two = answer_scope(b"1" * 32), answer_scope(b"2" * 32)
    provider = server(cache_salt=True)
    provider.separate_cache(prefix_cache_salt(one))
    first = sent(provider)["cache_salt"]
    assert first == sent(provider, CODE[1])["cache_salt"] == prefix_cache_salt(one)
    assert first not in one and prefix_cache_salt(two) != first
    request = provider.prepare(build_task("review"), payload_of(CODE[0]))
    assert first in request.static_text  # the guard need not take it for a secret


def test_without_a_known_project_the_salt_is_random_and_never_absent() -> None:
    found = set()
    for given in (False, True):
        provider = server(cache_salt=True)
        if given:
            provider.separate_cache(None)
        found |= {sent(provider)["cache_salt"], sent(provider)["cache_salt"]}
    assert len(found) == 2 and all(len(each) == 32 for each in found)


@pytest.mark.parametrize(
    ("entry", "name"),
    [
        ({"kind": "openai", "options": {"prompt_cache": True}}, "prompt_cache"),
        ({"kind": "anthropic", "options": {"prompt_cache": "yes"}}, "prompt_cache"),
        ({"kind": "openai", "options": {"cache_salt": True}}, "cache_salt"),
        (
            {
                "kind": "openai-compatible",
                "base_url": "https://llm.example.org/v1",
                "options": {"cache_salt": True},
            },
            "trust_tier",
        ),
        (
            {
                "kind": "openai-compatible",
                "base_url": "http://127.0.0.1:8000/v1",
                "options": {"cache_salt": True, "wire_api": "responses"},
            },
            "cache_salt",
        ),
    ],
)
def test_an_option_that_would_do_nothing_is_refused(entry: dict[str, Any], name: str) -> None:
    with pytest.raises((ValidationError, ValueError), match=name):
        ProviderSettings.model_validate({"model": "m", **entry}).check("p")
