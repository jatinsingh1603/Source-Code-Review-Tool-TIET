"""The answer schema in the words of each vendor's structured-output mode (E22-02)."""

import copy
import json
from typing import Any

import jsonschema
import pytest

from codekavach.llm.schema.dialect import KEYWORDS, SchemaDialect, SchemaNotPortable, to_dialect
from codekavach.llm.tasks.registry import TASKS, build_task
from codekavach.llm.tasks.triage import TriageTask
from tests.support.factories import make_verdict

RICH: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "Answer",
    "type": "object",
    "properties": {
        "why": {"type": "string", "maxLength": 200, "pattern": "^[a-z ]+$", "title": "Why"},
        "kind": {"const": "verdict"},
        "lines": {"type": "array", "items": {"$ref": "#/$defs/Line"}, "maxItems": 3, "minItems": 1},
        "title": {"type": "string", "default": "", "description": "a field called title"},
    },
    "$defs": {"Line": {"type": "integer", "minimum": 1, "maximum": 9, "exclusiveMinimum": 0}},
}


def keywords(node: Any) -> set[str]:
    if isinstance(node, list):
        return set().union(*map(keywords, node))
    if not isinstance(node, dict):
        return set()
    found = set(node)
    for key, value in node.items():
        inner = value.values() if key == "properties" else [value]
        found |= set().union(*map(keywords, inner))
    return found


@pytest.mark.parametrize("name", sorted(TASKS))
@pytest.mark.parametrize("dialect", list(SchemaDialect))
def test_every_answer_schema_has_only_the_words_of_the_dialect(
    name: str, dialect: SchemaDialect
) -> None:
    task = build_task(name)
    schema = task.output_schema(limits=dialect is SchemaDialect.GRAMMAR)
    written: Any = to_dialect(schema, dialect)
    assert keywords(written) <= KEYWORDS[dialect]
    assert list(written["properties"]) == list(schema["properties"])  # type: ignore[call-overload]
    assert written["required"] == list(written["properties"])


@pytest.mark.parametrize("dialect", list(SchemaDialect))
def test_the_schema_still_accepts_the_verdict_and_refuses_another_shape(
    dialect: SchemaDialect,
) -> None:
    task = TriageTask()
    written = to_dialect(task.output_schema(limits=dialect is SchemaDialect.GRAMMAR), dialect)
    asked: Any = written["properties"]
    verdict = make_verdict().model_dump(mode="json")
    verdict |= {"explanation": verdict["reasoning"], "exploit_preconditions": []}
    verdict |= {"sanitiser": "", "sanitiser_line": 0}
    answer = {name: verdict[name] for name in asked}
    jsonschema.validate(answer, written)
    assert task.parse_answer(json.dumps(answer)).verdict is not None
    for broken in ({**answer, "extra": 1}, {**answer, "confidence": "certain"}):
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(broken, written)


@pytest.mark.parametrize(
    "dialect", [SchemaDialect.OPENAI, SchemaDialect.ANTHROPIC, SchemaDialect.BEDROCK]
)
def test_bounds_titles_and_defaults_are_left_out_of_a_strict_schema(dialect: SchemaDialect) -> None:
    before = copy.deepcopy(RICH)
    written: Any = to_dialect(RICH, dialect)
    assert before == RICH  # the task's own schema is not changed
    assert written == {
        "type": "object",
        "properties": {
            "why": {"type": "string"},
            "kind": {"const": "verdict"},
            "lines": {"type": "array", "items": {"type": "integer"}},
            "title": {"type": "string", "description": "a field called title"},
        },
        "additionalProperties": False,
        "required": ["why", "kind", "lines", "title"],
    }


def test_gemini_is_told_the_order_of_the_fields_and_gets_an_enum_for_a_constant() -> None:
    written: Any = to_dialect(RICH, SchemaDialect.GEMINI)
    assert written["propertyOrdering"] == ["why", "kind", "lines", "title"]
    assert written["properties"]["kind"] == {"enum": ["verdict"]}


def test_a_grammar_server_gets_the_bounds_it_enforces() -> None:
    fields: Any = to_dialect(RICH, SchemaDialect.GRAMMAR)["properties"]
    assert fields["why"] == {"type": "string", "maxLength": 200}
    assert fields["lines"]["maxItems"] == 3
    assert fields["lines"]["items"] == {"type": "integer", "minimum": 1, "maximum": 9}


@pytest.mark.parametrize(
    ("schema", "reason"),
    [
        ({"oneOf": [{"type": "string"}]}, "schema_keyword_not_supported oneOf"),
        ({"type": "array", "items": True}, "schema_without_a_type"),
        ({"$ref": "#/$defs/Gone"}, "schema_reference_unknown Gone"),
        ({"$ref": "#/$defs/A", "$defs": {"A": {"$ref": "#/$defs/A"}}}, "schema_nested_too_deeply"),
    ],
)
def test_what_no_vendor_could_honour_is_an_error_and_not_a_refused_scan(
    schema: dict[str, Any], reason: str
) -> None:
    with pytest.raises(SchemaNotPortable, match=reason.replace("$", r"\$")):
        to_dialect(schema, SchemaDialect.OPENAI)
