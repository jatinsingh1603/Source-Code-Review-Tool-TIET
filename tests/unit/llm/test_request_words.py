"""The guard's vault scan is not tripped by words the tool and the adapters write (E12-02).

An original of the client is searched for in the whole request. What CodeKavach writes around the
payload (delimiter lines, headings, the reference token) and what an adapter writes into the JSON
(roles, formats, tool names, efforts) must be masked or be a word nobody uses as a name; otherwise
one variable called ``schema`` blocks every request of a project.
"""

import json
import re

import pytest

from codekavach.core.models.payload import PayloadFacts, SanitisedPayload
from codekavach.llm.providers.base import StructuredMode
from codekavach.llm.providers.mock import MockProvider
from codekavach.llm.review import _Bound
from codekavach.llm.tasks.registry import TASKS, build_task
from codekavach.privacy.egress.guard import (
    mask_envelope_keys,
    mask_envelope_values,
    mask_static,
)
from codekavach.privacy.egress.scanners import _TOOL_WORDS
from codekavach.privacy.egress.textview import normalise, view_of
from tests.support.factories import make_payload
from tests.unit.llm.test_wire_modes import FIELDS, _aws, adapter

SUMMARY = "returns_value; argument_0_flows_to_return; calls_sql_sink; may_raise; derived_syntactic"
CANARY = "CK-CANARY-" + "0" * 32
__all__ = ["_aws"]  # the fixture that sets the synthetic AWS keys


def payload() -> SanitisedPayload:
    facts = PayloadFacts(
        rule="codekavach.sqli", cwe=(89,), strategy="taint_path", stub_summaries=(SUMMARY,)
    )
    return make_payload().model_copy(update={"facts": facts})


def words_left(provider: object, task_name: str) -> set[str]:
    """The words of four or more letters the vault scan still reads outside the payload text."""
    sent = payload()
    bound = _Bound(build_task(task_name), prior="", canary=CANARY)
    request = provider.prepare(bound, sent)  # type: ignore[attr-defined]
    static = (*bound.static_text(sent), *getattr(request, "static_text", ()))
    content = mask_static(request.body, static) or request.body
    content = mask_envelope_values(mask_envelope_keys(content) or content, task_name, "mock-1")
    escaped = json.dumps(sent.text.expose())[1:-1].encode()
    assert escaped in content  # the payload itself is never masked
    text = " ".join(view_of(content.replace(escaped, b" ")).matching_texts())
    words = set(re.findall(r"[a-z_]{4,}\w*", text.replace("\\n", " ")))
    own = {normalise(word) for word in _TOOL_WORDS}
    own |= {"true", "false"}  # keywords, never an original
    return {w for w in words if w not in own and not re.fullmatch(r"(?:null)+", w)}


@pytest.mark.parametrize("task", sorted(set(TASKS) - {"abstract_triage", "summarise"}))
def test_no_ordinary_word_is_left_around_the_payload(task: str) -> None:
    assert words_left(MockProvider(), task) <= {"mock", "none"}  # the model's name; no prior


@pytest.mark.parametrize("kind", sorted(FIELDS))
def test_no_adapter_writes_a_word_the_guard_would_search(kind: str) -> None:
    modes = adapter(kind).capabilities.structured_modes
    for mode in [m for m in StructuredMode.ORDER if m in modes]:
        for effort in (None, "high"):
            options = {"structured_mode": mode}
            if effort is not None:
                options["reasoning_effort"] = effort
            assert words_left(adapter(kind, **options), "review") == set(), (mode, effort)


def test_the_name_of_the_model_is_not_taken_for_the_clients_word() -> None:
    body = json.dumps({"model": "ledger-llm", "input": "ledger-llm of the client"}).encode()
    assert mask_envelope_values(body, "triage", "ledger-llm").count(b"ledger-llm") == 1
    assert mask_envelope_values(body, "triage").count(b"ledger-llm") == 2


def test_a_client_value_that_looks_like_the_envelope_is_still_read() -> None:
    """Inside a string the quotes are escaped, so no client text is ever masked."""
    code = '{"type":"schema_of_client","role":"user"}'
    body = json.dumps({"messages": [{"role": "user", "content": code}]}).encode()
    masked = mask_envelope_values(mask_envelope_keys(body) or body, "triage")
    assert json.dumps(code)[1:-1].encode() in masked
    assert masked.count(b'"user"') == 0 and b'\\"user\\"' in masked
