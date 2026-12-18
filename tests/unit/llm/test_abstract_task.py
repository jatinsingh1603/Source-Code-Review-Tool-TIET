"""The L4 abstract triage task, its answer schema and its projection (E27-02)."""

import json

import pytest
from pydantic import ValidationError

from codekavach.core.models.enums import ContextKind
from codekavach.core.models.payload import SanitisedPayload
from codekavach.llm.schema.abstract import ABSTAINED_REASON, AbstractVerdict, fact_lines
from codekavach.llm.tasks.abstract import AbstractTriageTask
from codekavach.llm.tasks.base import CandidateFacts
from codekavach.llm.tasks.registry import build_task
from codekavach.privacy.ir.payload import build_l4_payload
from tests.support.factories import make_candidate
from tests.unit.privacy.ir.test_payload import decision
from tests.unit.privacy.ir.test_render import BUNDLE


def payload() -> SanitisedPayload:
    return build_l4_payload(BUNDLE, make_candidate(cwe=(89,), taint_path=None), decision())


def answer(**overrides: object) -> str:
    base: dict[str, object] = {
        "analysis": "f1 reaches f2 with no sanitiser (f3).",
        "is_vulnerable": True,
        "confidence": "high",
        "cwe": [89],
        "cited_facts": ["f1", "f2", "f3"],
        "missing_facts": [],
        "fix_pattern": "Use a parameterised query.",
    }
    base.update(overrides)
    return json.dumps(base)


def test_the_registry_builds_the_task_and_the_schema_puts_analysis_first() -> None:
    task = build_task("abstract_triage")
    assert isinstance(task, AbstractTriageTask)
    properties = list(task.output_schema()["properties"])  # type: ignore[call-overload]
    assert properties[0] == "analysis"
    assert {"cited_facts", "missing_facts", "fix_pattern"} <= set(properties)


def test_the_rubric_before_the_delimiter_holds_no_fact() -> None:
    task = AbstractTriageTask()
    rubric, material = task.render_parts(payload(), CandidateFacts.from_payload(payload()))
    assert "sql_execute" not in rubric and "question:" not in rubric
    assert "f2 sink sql_execute" in material and "question: " in material


def test_cited_facts_become_the_payload_lines_that_state_them() -> None:
    lines = fact_lines(payload().text.expose())
    verdict, dropped, abstained = AbstractTriageTask().verdict_of(answer(), payload())
    assert verdict.cited_lines == (lines["f1"], lines["f2"], lines["f3"])
    assert (dropped, abstained) == (0, False)
    assert verdict.remediation == "Use a parameterised query."


def test_a_citation_of_an_unstated_fact_is_dropped_and_counted() -> None:
    verdict, dropped, _ = AbstractTriageTask().verdict_of(
        answer(cited_facts=["f2", "f99"]), payload()
    )
    assert len(verdict.cited_lines) == 1 and dropped == 1


def test_a_decision_citing_no_stated_fact_is_refused() -> None:
    with pytest.raises(ValueError, match="answer_cites_no_stated_fact"):
        AbstractTriageTask().verdict_of(answer(cited_facts=["f99"]), payload())


def test_an_abstention_names_the_missing_fact_kinds_and_sends_nothing_more() -> None:
    text = answer(is_vulnerable=None, cited_facts=[], missing_facts=["guard", "type"])
    verdict, _, abstained = AbstractTriageTask().verdict_of(text, payload())
    assert abstained and verdict.is_vulnerable is None
    assert [(r.kind, r.symbol, r.reason) for r in verdict.needs_context] == [
        (ContextKind.OTHER, "guard", ABSTAINED_REASON),
        (ContextKind.OTHER, "type", ABSTAINED_REASON),
    ]
    assert verdict.remediation == ""


def test_a_null_verdict_without_missing_facts_is_invalid() -> None:
    with pytest.raises(ValidationError):
        AbstractVerdict.model_validate_json(answer(is_vulnerable=None, cited_facts=[]))


@pytest.mark.parametrize("fact", ["f0", "F1", "x1", "f12345"])
def test_a_malformed_fact_identifier_is_invalid(fact: str) -> None:
    with pytest.raises(ValidationError):
        AbstractVerdict.model_validate_json(answer(cited_facts=[fact]))
