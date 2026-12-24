"""A model the provider does not offer, and an answer the provider says it stored."""

import json
from typing import Any

import pytest

from codekavach.core.notices import (
    KEY_NOT_ACCEPTED,
    MODEL_NOT_AVAILABLE,
    NO_ANSWER,
    RESPONSE_STORED,
)
from codekavach.llm.providers.base import model_unknown, stored_by_provider
from codekavach.privacy.egress.session import Dispatch
from tests.unit.llm.test_adapters import OK_BODY, FakeSession, managed, send

# The forms in which vendors and gateways say it, with invented model names.
UNKNOWN = {
    "new-api gateway": (
        503,
        {"error": {"message": "No available channel for model m-1 under group default"}},
    ),
    "new-api gateway, Chinese": (503, {"error": {"message": "分组 default 下模型 m-1 无可用渠道"}}),
    "openai": (404, {"error": {"code": "model_not_found", "message": "no access"}}),
    "azure": (404, {"error": {"code": "DeploymentNotFound", "message": "no deployment"}}),
    "anthropic": (404, {"error": {"type": "not_found_error", "message": "model: m-1"}}),
    "ollama": (404, {"error": "model 'm-1' not found"}),
    "gemini": (404, {"error": {"message": "models/m-1 is not found for API version v1"}}),
    "bedrock": (400, {"message": "The provided model identifier is invalid."}),
    "new-api token": (
        403,
        {"error": {"message": "This token has no access to model m-1"}},
    ),
    "new-api token, Chinese": (403, {"error": {"message": "该令牌无权访问模型 m-1"}}),
    "openai-compatible": (404, {"message": "The model `m-1` does not exist."}),
}
OTHER = {
    "outage": (503, {"error": {"message": "The server is overloaded"}}),
    "wrong path": (404, {"error": {"message": "Not Found"}}),
    "setting": (400, {"error": {"message": "temperature is not supported with this model"}}),
    "key": (401, {"error": {"message": "model_not_found"}}),
    "permission": (403, {"error": {"message": "You have no access to this resource"}}),
    "rate": (429, {"error": {"message": "No available channel for model m-1"}}),
    "answered": (200, {"error": "model 'm-1' not found"}),
}


@pytest.mark.parametrize("vendor", UNKNOWN)
def test_an_unknown_model_is_told_from_the_answer(vendor: str) -> None:
    status, body = UNKNOWN[vendor]
    assert model_unknown(status, json.dumps(body, ensure_ascii=False).encode())


@pytest.mark.parametrize("case", OTHER)
def test_other_answers_are_not_about_the_model(case: str) -> None:
    status, body = OTHER[case]
    assert not model_unknown(status, json.dumps(body).encode())


def refused(vendor: str) -> Dispatch:
    status, body = UNKNOWN[vendor]
    return Dispatch("answered", status=status, body=json.dumps(body).encode())


def test_an_unknown_model_is_not_retried_and_ends_the_review() -> None:
    fake = FakeSession(refused("new-api gateway"))
    sleeps: list[float] = []
    session = managed(fake, sleeps)
    assert send(session).status == 503
    assert send(session).error_kind == MODEL_NOT_AVAILABLE
    assert (fake.calls, sleeps) == (1, [])
    (notice,) = session.notices
    assert notice.code == MODEL_NOT_AVAILABLE
    assert "llm.providers.p.model" in notice.message and "m-1" in notice.message
    assert "channel" not in notice.message  # the provider's own text is never repeated


def test_one_refusal_after_an_answer_does_not_end_the_review() -> None:
    answer = Dispatch("answered", status=200, body=OK_BODY)
    fake = FakeSession(answer, refused("openai"), answer)
    session = managed(fake, [])
    assert [send(session).status for _ in range(3)] == [200, 404, 200]
    assert [notice.code for notice in session.notices] == [MODEL_NOT_AVAILABLE]


def test_a_refused_key_is_said_and_ends_the_review() -> None:
    fake = FakeSession(Dispatch("answered", status=401, body=b'{"error": {"message": "secret"}}'))
    session = managed(fake, [])
    assert send(session).status == 401
    assert send(session).error_kind == KEY_NOT_ACCEPTED
    assert fake.calls == 1
    (notice,) = session.notices
    assert notice.code == KEY_NOT_ACCEPTED
    assert "llm.providers.p.api_key" in notice.message and "secret that" in notice.message


@pytest.mark.parametrize(
    "failure",
    [
        Dispatch("failed", error_kind="connect"),
        Dispatch("failed", error_kind="command_not_found"),
        Dispatch("answered", status=500, body=b"{}"),
        Dispatch("answered", status=403, body=b"{}"),
    ],
)
def test_a_scan_that_got_no_answer_says_so(failure: Dispatch) -> None:
    answer = Dispatch("answered", status=200, body=OK_BODY)
    assert managed(FakeSession(failure), []).notices == ()  # nothing was asked yet
    silent = managed(FakeSession(failure), [])
    send(silent)
    (notice,) = silent.notices
    assert notice.code == NO_ANSWER
    assert "codekavach providers test p" in notice.message
    # one answer is enough: what else failed stands beside its candidate
    mixed = managed(FakeSession(*[failure] * silent.budget.requests, answer), [])
    send(mixed)
    send(mixed)
    assert mixed.notices == ()


@pytest.mark.parametrize(
    ("store", "expected"), [(True, [RESPONSE_STORED]), (False, []), (None, [])]
)
def test_a_stored_response_is_noticed(store: Any, expected: list[str]) -> None:
    body = json.dumps({"object": "response", "store": store, "output": []}).encode()
    session = managed(FakeSession(Dispatch("answered", status=200, body=body)), [])
    send(session)
    send(session)
    assert [notice.code for notice in session.notices] == expected


def test_store_is_read_from_a_responses_answer_only() -> None:
    assert not stored_by_provider(b'{"object": "chat.completion", "store": true}')
    assert not stored_by_provider(b"not json")
