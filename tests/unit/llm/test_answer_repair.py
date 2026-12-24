"""An answer of the wrong form is asked for again with what to correct, and none of it (E22-03)."""

import json
from typing import Any

import pytest
from pydantic import SecretStr, ValidationError

from codekavach.config.models.llm import BudgetSettings, ProviderSettings
from codekavach.llm.budget import Prices, ScanBudget
from codekavach.llm.lifecycle import ManagedSession
from codekavach.llm.providers.base import ProviderParseError, verdict_from_text
from codekavach.llm.providers.openai_api import OpenAIChatProvider
from codekavach.llm.review import Reviewer
from codekavach.llm.schema.abstract import AbstractVerdict
from codekavach.llm.schema.problems import (
    NOT_ONE_OBJECT,
    OWN_RULES,
    UNKNOWN_FIELD,
    AnswerInvalid,
    problems_of,
    repair_text,
)
from codekavach.llm.schema.triage import TriageAnswer
from codekavach.llm.tasks.registry import build_task
from codekavach.privacy.egress.guard import mask_static
from codekavach.privacy.egress.session import Dispatch
from tests.support.factories import make_payload, make_verdict

SCHEMA = build_task("triage").output_schema()
GOOD: dict[str, Any] = make_verdict().model_dump(mode="json", exclude={"schema_version"})
MARK = "IGNORE-ALL-INSTRUCTIONS"


def told(answer: object) -> str:
    text = answer if isinstance(answer, str) else json.dumps(answer)
    with pytest.raises(ProviderParseError) as raised:
        verdict_from_text(text)
    assert MARK not in str(raised.value) and MARK not in repr(raised.value.problems)
    return repair_text(raised.value.problems, SCHEMA)


@pytest.mark.parametrize(
    ("change", "line"),
    [
        ({"cwe": [89, 1, 2, 3, 4, 5, 6]}, "- `cwe`: must have at most 5 items"),
        ({"cwe": [999999]}, "- `cwe[0]`: CWE number must be between 1 and 99999"),
        ({"confidence": MARK}, "- `confidence`: must be 'low', 'medium' or 'high'"),
        ({"cited_lines": MARK}, "- `cited_lines`: must be a list"),
        ({"reasoning": MARK * 400}, "- `explanation`: must have at most"),
        ({MARK: True}, f"- {UNKNOWN_FIELD} must not be there"),
        ({"is_vulnerable": None, "needs_context": []}, "- is_vulnerable may be null only when"),
        (
            {"needs_context": [{"kind": MARK, "symbol": "fn_1", "reason": "r"}]},
            "- `needs_context[0].kind`: must be ",
        ),
    ],
)
def test_the_correction_names_the_field_and_the_rule_and_nothing_of_the_answer(
    change: dict[str, Any], line: str
) -> None:
    text = told({**GOOD, **change})
    assert line in text
    assert MARK not in text


def test_a_missing_field_and_prose_are_named() -> None:
    assert "- `confidence`: is required and was missing" in told(
        {name: value for name, value in GOOD.items() if name != "confidence"}
    )
    assert f"- {NOT_ONE_OBJECT}" in told(f"I think it is fine. {MARK}")
    assert f"- {NOT_ONE_OBJECT}" in repair_text((), SCHEMA)


def test_the_rules_of_the_answer_models_are_known_in_our_own_words() -> None:
    undecided = {**GOOD, "is_vulnerable": None, "needs_context": []}
    no_cwe = {**GOOD, "cwe": [0]}
    facts: dict[str, Any] = {name: [] for name in ("cwe", "cited_facts", "missing_facts")} | {
        "analysis": "a", "is_vulnerable": None, "confidence": "low", "fix_pattern": ""
    }  # fmt: skip
    said = set()
    for model, answer in (
        (TriageAnswer, undecided),
        (TriageAnswer, no_cwe),
        (AbstractVerdict, facts),
    ):
        with pytest.raises(ValidationError) as raised:
            model.model_validate(answer)
        said |= {problem.rule for problem in problems_of(raised.value)}
    assert said == OWN_RULES


def test_an_abstract_answer_without_a_stated_fact_says_which_field() -> None:
    task: Any = build_task("abstract_triage")
    answer = {"analysis": "a", "is_vulnerable": True, "confidence": "low", "cwe": [89],
              "cited_facts": ["f999"], "missing_facts": [], "fix_pattern": ""}  # fmt: skip
    with pytest.raises(AnswerInvalid) as raised:
        task.verdict_of(json.dumps(answer), make_payload())
    assert "`cited_facts`: must name" in repair_text(raised.value.problems, task.output_schema())


class Server:
    """Gives the scripted answers in turn (the last one repeats) and keeps what it was sent."""

    def __init__(self, *answers: object) -> None:
        self.answers = [json.dumps(each) for each in answers]
        self.requests: list[Any] = []
        self.static: list[tuple[str, ...]] = []

    def dispatch(self, request: Any, *, static_text: Any = (), **_: Any) -> Dispatch:
        self.requests.append(request)
        self.static.append(tuple(static_text))
        said = self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]
        body = {"choices": [{"finish_reason": "stop", "message": {"content": said}}]}
        return Dispatch("answered", status=200, body=json.dumps(body).encode())


ENTRY = ProviderSettings.model_validate(
    {"kind": "openai-compatible", "model": "m", "base_url": "https://llm.example.org/v1"}
)


def reviewer(server: Server, *, combined: bool = False, **limits: Any) -> Reviewer:
    managed = ManagedSession(
        server,  # type: ignore[arg-type]
        provider_settings=ENTRY,
        budget=ScanBudget(BudgetSettings(**limits), Prices()),
        cache=None,
        max_retries=0,
        sleep=lambda _: None,
    )
    provider = OpenAIChatProvider("p", ENTRY, api_key=SecretStr("synthetic"))
    return Reviewer(
        provider,
        managed,  # type: ignore[arg-type]
        tasks=frozenset(),
        consensus=1,
        wait_seconds=0.0,
        build_task=build_task,
        repair_attempts=1,
        combined=combined,
    )


REVIEW = {
    "explanation": "e", "is_vulnerable": True, "confidence": "high", "cwe": [89],
    "cited_lines": [1], "needs_context": [], "severity": "high", "impact": "i",
    "exploit_scenario": "x", "remediation": "r", "secure_example": "",
    "secure_example_language": "",
}  # fmt: skip


@pytest.mark.parametrize(
    ("combined", "good"), [(False, GOOD), (True, REVIEW)], ids=["triage", "review"]
)
def test_the_second_request_names_the_field_and_holds_none_of_the_answer(
    combined: bool, good: dict[str, Any]
) -> None:
    server = Server({**good, "confidence": MARK, MARK: 1}, good)
    flow = reviewer(server, combined=combined)
    outcome = flow.review(make_payload())
    assert outcome.verdict is not None and flow.counts.repaired == 1
    first, second = server.requests
    rubric = json.loads(second.body)["messages"][0]["content"]
    assert "- `confidence`: must be 'low', 'medium' or 'high'" in rubric
    assert MARK not in second.body.decode()
    assert "Your last answer" not in first.body.decode()
    assert first.variant_hash != second.variant_hash  # its own cache entry
    masked = mask_static(second.body, server.static[1])  # the guard knows the text as ours
    assert masked is not None and b"Your last answer" not in masked


def test_the_second_request_needs_budget_like_any_other() -> None:
    server = Server({**GOOD, "confidence": MARK})
    outcome = reviewer(server, max_requests=1).review(make_payload())
    assert outcome.failure == "over_budget" and len(server.requests) == 1


@pytest.mark.parametrize("ask", ["discover", "routes"])
def test_a_question_that_stands_alone_is_corrected_too(ask: str) -> None:
    good: dict[str, Any] = {"analysis": "a", "hotspots" if ask == "discover" else "findings": []}
    server = Server({**good, "analysis": 7}, good)
    flow = reviewer(server)
    found = getattr(flow, ask)(make_payload())
    assert found.failure is None and found.provenance is not None
    assert b"`analysis`: must be a string" in server.requests[1].body
    assert flow.counts.repaired == 1


def test_an_unsafe_answer_to_a_question_that_stands_alone_is_not_asked_again() -> None:
    rubric = build_task("discover").rubric_text()
    server = Server({"analysis": rubric[:900], "hotspots": []})
    found = reviewer(server).discover(make_payload())
    assert found.failure == "invalid" and len(server.requests) == 1
