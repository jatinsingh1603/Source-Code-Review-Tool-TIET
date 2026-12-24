"""The E23-02 review tasks: wire schemas, ``parse_answer``, CWE abstraction and summary facts."""

import json
import re
from typing import Any

import pytest

from codekavach.config.models.llm import TaskName
from codekavach.core.models.enums import Language
from codekavach.core.models.verdict import ClaimedSanitiser, LLMVerdict
from codekavach.llm.review import verdict_of
from codekavach.llm.schema.summarise import SummaryFacts
from codekavach.llm.schema.tasks import (
    AuthzAnswer,
    AuthzMapEntry,
    ClassificationRejectedError,
    schema_for,
)
from codekavach.llm.schema.triage import ParsedAnswer, TriageExtras
from codekavach.llm.tasks import TASKS, build_task
from codekavach.llm.tasks.mock_answers import mock_answer
from codekavach.llm.tasks.templated import ReviewTaskBase
from codekavach.report.narrative.summary_facts import build_summary_facts
from tests.support.factories import make_summary

VERDICT: dict[str, Any] = {
    "reasoning": "param_2 reaches cursor.execute by concatenation",
    "is_vulnerable": True,
    "confidence": "high",
    "cwe": [89],
    "impact": "rows of other accounts",
    "remediation": "bind the parameter",
    "needs_context": [],
    "cited_lines": [6],
}


def test_authz_is_appended_and_the_default_task_list_is_unchanged() -> None:
    assert list(TaskName)[-1] is TaskName.AUTHZ
    from codekavach.config import Settings  # noqa: PLC0415

    assert [t.value for t in Settings().llm.tasks] == [
        "triage",
        "explain",
        "remediate",
        "summarise",
    ]


@pytest.mark.parametrize("name", [t.value for t in TaskName])
def test_every_task_name_resolves_to_a_task_with_a_schema(name: str) -> None:
    task = build_task(name)
    assert isinstance(task, ReviewTaskBase)
    schema = task.output_schema()
    text = json.dumps(schema)
    assert "$ref" not in text and "$defs" not in text
    properties = list(schema["properties"])  # type: ignore[call-overload]
    assert properties[0] in {"analysis", "explanation"}
    assert schema["required"] == properties
    assert task.scope in {"candidate", "hotspot", "scan"}
    assert task.max_output_tokens_hint > 0


def test_the_scopes_follow_what_one_request_covers() -> None:
    assert build_task("discover").scope == "hotspot"
    assert build_task("authz").scope == "hotspot"
    assert build_task("summarise").scope == "scan"
    assert build_task("triage").scope == "candidate"


def test_a_triage_answer_projects_to_the_same_verdict_with_or_without_preconditions() -> None:
    task = build_task("triage")
    plain = task.parse_answer(json.dumps(VERDICT))
    rich = task.parse_answer(
        json.dumps({**VERDICT, "exploit_preconditions": ["fn_1 is reachable unauthenticated"]})
    )
    assert plain.verdict == rich.verdict == LLMVerdict.model_validate(VERDICT)
    assert plain.extras == TriageExtras(exploit_preconditions=())
    assert rich.extras == TriageExtras(exploit_preconditions=("fn_1 is reachable unauthenticated",))
    with pytest.raises(ValueError, match="extra"):
        LLMVerdict.model_validate({**VERDICT, "exploit_preconditions": []})


@pytest.mark.parametrize("name", ["triage", "review"])
def test_only_a_dismissal_keeps_the_sanitiser_it_names(name: str) -> None:
    said = {"sanitiser": " fn_2 ", "sanitiser_line": 4}

    def claim(vulnerable: bool | None, extra: dict[str, Any]) -> ClaimedSanitiser | None:
        ask = [{"kind": "other", "symbol": "fn_2", "reason": "unknown"}]
        answer = {**VERDICT, "is_vulnerable": vulnerable, "needs_context": ask, **extra}
        if name == "review":
            answer = {**mock_answer("review", "f" * 64, (89,)), **answer}
            answer["explanation"] = answer.pop("reasoning")
        parsed = build_task(name).parse_answer(json.dumps(answer))
        verdict = parsed.verdict or verdict_of(parsed.extras)  # type: ignore[arg-type]
        return verdict.claimed_sanitiser

    assert claim(False, said) == ClaimedSanitiser(name="fn_2", line=4)
    assert claim(False, {}) is None  # an answer recorded before the fields existed
    assert claim(True, said) is None and claim(None, said) is None


@pytest.mark.parametrize(
    "extra",
    [
        {"sanitiser": "x" * 129},
        {"sanitiser_line": -1},
        {"exploit_preconditions": ["x"] * 6},
        {"exploit_preconditions": ["x" * 201]},
        {"surprise": 1},
    ],
)
def test_a_triage_answer_out_of_bounds_is_refused(extra: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="answer_violates_schema"):
        build_task("triage").parse_answer(json.dumps({**VERDICT, **extra}))


@pytest.mark.parametrize(
    "name", ["explain", "remediate", "classify", "discover", "summarise", "authz"]
)
def test_each_enrichment_task_parses_its_mock_answer_and_refuses_an_unknown_key(name: str) -> None:
    task = build_task(name)
    body = mock_answer(name, "0" * 64, (89,))
    parsed = task.parse_answer(json.dumps(body))
    assert isinstance(parsed, ParsedAnswer)
    assert parsed.verdict is None
    assert parsed.extras is not None
    with pytest.raises(ValueError, match="answer_violates_schema"):
        task.parse_answer(json.dumps({**body, "unexpected": True}))


@pytest.mark.parametrize(
    ("cwe", "reason"),
    [(693, "cwe_pillar"), (284, "cwe_pillar"), (16, "cwe_catch_all"), (99999, "cwe_unknown")],
)
def test_a_classification_naming_a_too_abstract_cwe_is_rejected_with_a_reason(
    cwe: int, reason: str
) -> None:
    body = {**mock_answer("classify", "0" * 64, (89,)), "primary_cwe": cwe}
    with pytest.raises(ClassificationRejectedError) as raised:
        build_task("classify").parse_answer(json.dumps(body))
    assert raised.value.reason == reason
    related = {**mock_answer("classify", "0" * 64, (89,)), "related_cwes": [710]}
    with pytest.raises(ClassificationRejectedError):
        build_task("classify").parse_answer(json.dumps(related))


def test_an_authz_finding_must_cite_a_line_and_tokens_hold_no_sentence() -> None:
    finding = {
        "route_token": "route_3",
        "missing_guard": True,
        "broken_object_level": False,
        "cwe": [862],
        "confidence": "medium",
        "cited_lines": [],
    }
    with pytest.raises(ValueError, match="answer_violates_schema"):
        build_task("authz").parse_answer(json.dumps({"analysis": "a", "findings": [finding]}))
    ok = build_task("authz").parse_answer(
        json.dumps({"analysis": "a", "findings": [{**finding, "cited_lines": [4]}]})
    )
    assert isinstance(ok.extras, AuthzAnswer)
    row = {
        "route": "route_1",
        "method": "GET",
        "handler": "handler_1",
        "guards": [],
        "resource_param": None,
        "owner_check": "no_record",
        "cited_lines": [1],
    }
    assert AuthzMapEntry.model_validate(row).route == "route_1"
    with pytest.raises(ValueError, match="route"):
        AuthzMapEntry.model_validate({**row, "route": "GET /accounts where the owner is the CFO"})


def _walk(node: Any) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    if isinstance(node, dict):
        if node.get("type") == "string":
            found.append(node)
        for value in node.values():
            found.extend(_walk(value))
    elif isinstance(node, list):
        for item in node:
            found.extend(_walk(item))
    return found


@pytest.mark.parametrize("model", [SummaryFacts, AuthzMapEntry])
def test_no_string_field_could_hold_a_path_identifier_or_code(model: Any) -> None:
    raw = model.model_json_schema()
    names = json.dumps(raw).lower()
    for shaped in ("path", "location", "snippet", "code", "source", 'file"'):
        assert f'"{shaped}' not in names, shaped
    for node in _walk(raw):
        assert "enum" in node or "const" in node or "pattern" in node, node
        pattern = node.get("pattern", "")
        assert " " not in pattern and "\\s" not in pattern and pattern != "."


def test_summary_facts_are_built_from_counts_and_render_closed_lines() -> None:
    summary = make_summary(
        by_language=((Language.PYTHON, 4), (Language.UNKNOWN, 1)),
        candidates_total=4,
        candidates_reviewed_by_llm=2,
    )
    facts = build_summary_facts(summary, privacy_level="L2", tool_version="0.9.0", dismissed=1)
    assert facts.files_by_language == {"python": 4, "other": 1}
    assert facts.coverage_percent == {"candidates_reviewed": 50.0}
    assert sum(facts.findings_by_severity.values()) == summary.findings_total
    lines = facts.as_lines()
    assert "dismissed by model: 1" in lines and "privacy level: L2" in lines
    assert all(
        line.startswith(("finding", "files", "coverage", "privacy", "discovered", "dismissed"))
        for line in lines
    )
    assert schema_for(SummaryFacts)


# --- an explanation is asked for, not the model's reasoning -------------------------------------

ASKS_FOR_REASONING = re.compile(
    r"`(?:reasoning|thinking|trace)`|\b(?:think|reason)\b[^.]{0,30}\b(?:step|first|aloud)\b",
    re.IGNORECASE,
)


@pytest.mark.parametrize("name", sorted(TASKS))
def test_no_task_asks_the_model_to_write_out_its_reasoning(name: str) -> None:
    """Current Claude models may decline such a request (refusal ``reasoning_extraction``)."""
    task = build_task(name)
    schema = task.output_schema()
    assert not {"reasoning", "thinking", "trace"} & set(schema["properties"])  # type: ignore[call-overload]
    for text in (task.rubric_text(), json.dumps(schema)):
        assert ASKS_FOR_REASONING.search(text) is None, name


@pytest.mark.parametrize(("name", "pin"), [("triage", "v3"), ("review", "v2")])
def test_a_pinned_prompt_and_its_schema_use_the_same_name(name: str, pin: str) -> None:
    task = build_task(name, version=pin)
    assert "`reasoning`" in task.rubric_text()
    schema = task.output_schema()
    assert next(iter(schema["properties"])) == "reasoning"  # type: ignore[call-overload]
    assert schema["required"] == list(schema["properties"])  # type: ignore[call-overload]


@pytest.mark.parametrize("name", ["triage", "review"])
def test_both_names_of_the_explanation_are_read_but_not_together(name: str) -> None:
    task = build_task(name)
    answer = {**mock_answer("review", "0" * 64, (89,)), "explanation": "param_2 reaches the sink"}
    if name == "triage":
        fields = {"is_vulnerable", "confidence", "cwe", "explanation", "impact", "remediation"}
        answer = {key: value for key, value in answer.items() if key in fields}
    older = {("reasoning" if key == "explanation" else key): value for key, value in answer.items()}
    assert task.parse_answer(json.dumps(answer)) == task.parse_answer(json.dumps(older))
    with pytest.raises(ValueError, match="answer_violates_schema"):
        task.parse_answer(json.dumps({**older, **answer}))
