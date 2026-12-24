"""The exact request of every adapter, and what may appear in it (E22-02)."""

import json
import re
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from codekavach.core.models.text import SanitisedText
from codekavach.llm.providers.base import (
    LLMProvider,
    PreparedRequest,
    ProviderParseError,
    RawResponse,
)
from codekavach.llm.providers.registry import REGISTRY
from codekavach.llm.tasks.triage import TriageTask
from codekavach.privacy.egress.probe import probe_payload
from tests.conformance.support import (
    AWS_ENV,
    SYNTHETIC_KEY,
    envelope,
    http_kinds,
    offline_kinds,
    provider_settings,
    registered_kinds,
    verdict_json,
    wire_format,
)
from tests.support.factories import make_payload, make_verdict
from tests.support.golden import assert_matches_golden

pytestmark = pytest.mark.conformance

GOLDEN = Path(__file__).resolve().parent / "golden"
TASK = TriageTask()
NETWORK_KINDS = [kind for kind in registered_kinds() if kind not in offline_kinds()]
HTTP_KINDS = http_kinds()
BOUNDARY = re.compile(r"=====CK-[0-9a-f]+=====")


@pytest.fixture(autouse=True)
def _aws_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in AWS_ENV.items():
        monkeypatch.setenv(name, value)


def adapter(kind: str) -> LLMProvider:
    return REGISTRY[kind].build("conformance", provider_settings(kind), SYNTHETIC_KEY)


def body_of(request: PreparedRequest) -> str:
    """The request body with the per-request delimiter replaced by a fixed one."""
    return BOUNDARY.sub("=====CK-BOUNDARY=====", request.body.decode("utf-8"))


@pytest.mark.parametrize("kind", NETWORK_KINDS)
def test_the_request_body_is_unchanged(kind: str) -> None:
    request = adapter(kind).prepare(TASK, probe_payload())
    suffix = "json" if kind in HTTP_KINDS else "txt"  # a command reads the prompt as text
    assert_matches_golden(body_of(request) + "\n", GOLDEN / f"{kind}.{suffix}")


@pytest.mark.parametrize("kind", NETWORK_KINDS)
def test_the_schema_asks_for_the_explanation_before_the_verdict(kind: str) -> None:
    """A server that turns the schema into a grammar makes the model answer in this order."""
    body = body_of(adapter(kind).prepare(TASK, probe_payload())).replace("\\", "")
    fields = ["explanation", "is_vulnerable", "confidence", "cited_lines"]
    assert next(iter(TASK.output_schema()["properties"])) == fields[0]  # type: ignore[call-overload]
    places = [body.index(f'"{name}":{{') for name in fields]
    assert places == sorted(places)


def _strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for item in value.values() for s in _strings(item)]
    if isinstance(value, list):
        return [s for item in value for s in _strings(item)]
    return []


WORDS = st.text(alphabet="abcdefgh_ ()=\"'\\\n\t{}", min_size=1, max_size=60)


@pytest.mark.parametrize("kind", NETWORK_KINDS)
@given(extra=WORDS)
@settings(max_examples=15, deadline=None)
def test_the_body_is_json_and_holds_the_payload_exactly_once(kind: str, extra: str) -> None:
    text = f"def fn_1(var_1):\n    # marker-{extra}-end\n    var_2 = var_1\n    return var_2\n"
    request = adapter(kind).prepare(TASK, make_payload(text=SanitisedText(text)))
    body = request.body.decode("utf-8")
    document = json.loads(body) if kind in HTTP_KINDS else body
    assert sum(s.count(text.rstrip("\n")) for s in _strings(document)) == 1


@pytest.mark.parametrize("kind", NETWORK_KINDS)
def test_nothing_about_the_project_reaches_the_request(
    kind: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    token = "zzqprojectzzq"
    project = tmp_path / token
    project.mkdir()
    monkeypatch.chdir(project)
    monkeypatch.setenv("CODEKAVACH_PROJECT__NAME", token)
    request = adapter(kind).prepare(TASK, probe_payload())
    everything = " ".join(
        [request.url, request.body.decode("utf-8"), *request.headers, *request.headers.values()]
    )
    assert token not in everything


EMPTY: dict[str, dict[str, object]] = {
    "openai-responses": {"output": []},
    "openai-chat": {"choices": []},
    "anthropic-messages": {"content": []},
    "gemini-generate-content": {"candidates": []},
    "bedrock-converse": {"output": {"message": {"content": []}}},
    "ollama-chat": {"message": {"role": "assistant", "content": ""}},
    "subprocess": {"content": ""},
}


@pytest.mark.parametrize("kind", NETWORK_KINDS)
@pytest.mark.parametrize("case", ["empty", "truncated", "not_json"])
def test_an_unusable_answer_is_a_parse_error(kind: str, case: str) -> None:
    fmt = wire_format(kind)
    body = {
        "empty": json.dumps(EMPTY[fmt]).encode(),
        # an envelope cut off half way, as a dropped connection leaves it
        "truncated": json.dumps(envelope(fmt, verdict_json(make_verdict()))).encode()[:60],
        "not_json": b"<html>bad gateway</html>",
    }[case]
    with pytest.raises(ProviderParseError):
        adapter(kind).parse(RawResponse(200, body))


@pytest.mark.parametrize("kind", [k for k in HTTP_KINDS if k not in {"bedrock", "ollama"}])
def test_the_key_appears_in_exactly_one_header(kind: str) -> None:
    request = adapter(kind).prepare(TASK, probe_payload())
    secret = SYNTHETIC_KEY.get_secret_value()
    holding = [name for name, value in request.headers.items() if secret in value]
    assert len(holding) == 1, sorted(request.headers)
