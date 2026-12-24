"""Invariant I2 at run time: every task and provider entry point refuses anything but a payload.

``test_i2_static_guard.py`` proves by reading the source that ``codekavach.llm`` names no raw
model. This module proves the same at the door: every registered provider's ``prepare`` and every
registered task's ``render``, ``static_text`` and ``CandidateFacts.from_payload`` refuse a code
slice, a candidate, raw file text and a payload built with ``model_construct`` (which skips the
validators) with ``UnsanitisedInputError``, whose message names the type and never the value.
"""

import json
from collections.abc import Callable
from typing import Any

import pytest
from pydantic import SecretStr

from codekavach.config.models.llm import ProviderSettings
from codekavach.core.models import SanitisedPayload, UnsanitisedInputError, require_sanitised
from codekavach.core.models.canonical import sha256_hex
from codekavach.core.models.text import SanitisedText
from codekavach.llm.providers.base import ADJUSTABLE_FIELDS, Adjustment, LLMProvider
from codekavach.llm.providers.registry import REGISTRY
from codekavach.llm.tasks.base import CandidateFacts
from codekavach.llm.tasks.registry import TASKS, build_task
from tests.support.factories import make_candidate, make_payload, make_slice

RAW = "def settle_ledger(row):\n    return row.client_secret_value\n"
EXTRA: dict[str, dict[str, Any]] = {
    "openai-compatible": {"base_url": "https://llm.example.org/v1"},
    "azure-openai": {"base_url": "https://x.openai.azure.com"},
    "litellm": {"base_url": "https://llm.example.org"},
    "vertex": {"options": {"project": "proj", "location": "europe-west4"}},
    "bedrock": {"region": "eu-west-1"},
    "cli-bridge": {"command": ["tool"]},
}


@pytest.fixture(autouse=True)
def aws_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    """The Bedrock adapter signs with these when it is built; AWS's documented example pair."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
    # pragma: allowlist nextline secret
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")


def _adapter(kind: str) -> LLMProvider:
    settings = ProviderSettings.model_validate(
        {"kind": kind, "model": "m-1", **EXTRA.get(kind, {})}
    )
    return REGISTRY[kind].build("p", settings, SecretStr("sk-test-SYNTHETIC0"))


def _unvalidated() -> SanitisedPayload:
    good = make_payload()
    fields = dict(good.__dict__)
    fields["text"] = RAW
    return SanitisedPayload.model_construct(**fields)


def _wrong_hash() -> SanitisedPayload:
    good = make_payload()
    fields = dict(good.__dict__)
    fields["text"] = SanitisedText(RAW)
    return SanitisedPayload.model_construct(**fields)


HOSTILE: dict[str, Callable[[], object]] = {
    "code_slice": make_slice,
    "candidate": make_candidate,
    "raw_text": lambda: RAW,
    "raw_bytes": lambda: RAW.encode("utf-8"),
    "unvalidated_payload": _unvalidated,
    "payload_with_wrong_hash": _wrong_hash,
}


def _refused(call: Callable[[], object]) -> str:
    with pytest.raises(UnsanitisedInputError) as caught:
        call()
    message = str(caught.value)
    assert "settle_ledger" not in message and "client_secret_value" not in message
    return message


@pytest.mark.parametrize("hostile", sorted(HOSTILE))
@pytest.mark.parametrize("kind", sorted(REGISTRY))
def test_every_provider_refuses_anything_but_a_payload(kind: str, hostile: str) -> None:
    adapter = _adapter(kind)
    message = _refused(lambda: adapter.prepare(build_task("triage"), HOSTILE[hostile]()))  # type: ignore[arg-type]
    assert "prepare" in message


@pytest.mark.parametrize("hostile", sorted(HOSTILE))
@pytest.mark.parametrize("name", sorted(TASKS))
def test_every_task_refuses_anything_but_a_payload(name: str, hostile: str) -> None:
    task = build_task(name)
    facts = CandidateFacts.from_payload(make_payload())
    _refused(lambda: task.render(HOSTILE[hostile](), facts))  # type: ignore[arg-type]
    _refused(lambda: task.static_text(HOSTILE[hostile]()))  # type: ignore[arg-type]


@pytest.mark.parametrize("hostile", sorted(HOSTILE))
def test_candidate_facts_refuse_anything_but_a_payload(hostile: str) -> None:
    _refused(lambda: CandidateFacts.from_payload(HOSTILE[hostile]()))  # type: ignore[arg-type]


@pytest.mark.parametrize("kind", sorted(REGISTRY))
def test_every_provider_still_accepts_a_validated_payload(kind: str) -> None:
    payload = make_payload()
    request = _adapter(kind).prepare(build_task("triage"), payload)
    assert request.payload_hash == payload.payload_hash


CHANGES = [
    Adjustment("truncated"),
    Adjustment("rejected"),
    *(Adjustment("rejected", frozenset({name})) for name in sorted(ADJUSTABLE_FIELDS)),
]


@pytest.mark.parametrize("kind", sorted(REGISTRY))
def test_a_request_built_again_holds_the_same_payload_and_hides_none_of_it(kind: str) -> None:
    """A provider that refuses a request gets another one: it may differ in settings only.

    The text an adapter reports as fixed is not scanned for the client's names, so a line of the
    payload among it would pass the guard unseen.
    """
    payload = make_payload()
    lines = [line.strip() for line in payload.text.expose().splitlines() if line.strip()]
    first = _adapter(kind).prepare(build_task("triage"), payload)
    built = [first]
    if first.adjust is not None:
        built += [other for change in CHANGES if (other := first.adjust(change)) is not None]
        assert len(built) > 1
    for request in built:
        assert (request.payload_hash, request.url) == (payload.payload_hash, first.url)
        assert request.candidate_id == str(payload.candidate_id)
        # JSON over HTTP, or the prompt itself for a command
        written = [line if kind == "cli-bridge" else json.dumps(line)[1:-1] for line in lines]
        assert all(line in request.body.decode("utf-8") for line in written)
        assert not any(line in text for line in lines for text in request.static_text)


def test_the_check_names_the_type_and_the_entry_point() -> None:
    message = _refused(lambda: require_sanitised(make_slice(), entry="x.prepare"))
    assert message == "x.prepare accepts a SanitisedPayload only, not CodeSlice"


def test_the_check_returns_the_payload_unchanged() -> None:
    payload = make_payload()
    assert require_sanitised(payload, entry="x") is payload
    assert payload.payload_hash == sha256_hex(payload.text.expose())


def test_the_error_is_a_type_error() -> None:
    assert issubclass(UnsanitisedInputError, TypeError)
