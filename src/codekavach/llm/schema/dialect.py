"""The answer schema in the words each vendor's structured-output mode knows (E22-02).

Owning epic: E22.

An answer model gives one JSON Schema. The vendors compile it into a grammar, and each compiler
knows a different part of JSON Schema: a keyword outside that part is a 400 answer, and the whole
review of a candidate is lost with it. ``to_dialect`` turns the schema of a task into the one an
adapter sends, for every task and for whatever a plugin's task states:

* only the keywords the dialect knows are kept. A removed bound costs nothing, because the answer
  is validated against the Pydantic model afterwards;
* every object is closed and every property is required, which the strict modes demand;
* a reference is written out, because one dialect refuses ``$ref`` beside other keywords;
* a construct that cannot be left out without changing the meaning (``oneOf``, ``allOf``, a
  conditional) is an error here and not a refusal in the middle of a scan;
* Gemini is told the order of the fields, which its older models would otherwise sort by name: the
  explanation has to be written before the verdict.

``GRAMMAR`` is for a server that holds the model to the bounds as well (Ollama, vLLM, SGLang).
"""

import copy
from collections.abc import Callable
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Final

from codekavach.llm.schema.portable import enforceable


class SchemaDialect(StrEnum):
    """Whose structured-output mode the schema is for."""

    OPENAI = "openai"  # strict response formats and function tools, Azure and xAI included
    ANTHROPIC = "anthropic"  # ``output_config.format`` and strict tools
    BEDROCK = "bedrock"  # Converse: ``outputConfig.textFormat`` and strict tools
    GEMINI = "gemini"  # ``responseJsonSchema`` and ``parametersJsonSchema``
    GRAMMAR = "grammar"  # a self-hosted server that compiles the bounds too


_COMMON: Final = frozenset(
    {
        "additionalProperties",
        "anyOf",
        "const",
        "description",
        "enum",
        "items",
        "properties",
        "required",
        "type",
    }
)
KEYWORDS: Final = MappingProxyType(
    {
        SchemaDialect.OPENAI: _COMMON,
        SchemaDialect.ANTHROPIC: _COMMON,
        SchemaDialect.BEDROCK: _COMMON,
        # Gemini has no ``const``; it is written as an ``enum`` of one value.
        SchemaDialect.GEMINI: (_COMMON - {"const"}) | {"propertyOrdering"},
        SchemaDialect.GRAMMAR: _COMMON | {"maxItems", "maxLength", "maximum", "minimum"},
    }
)
# What only describes or only bounds: leaving it out makes the schema wider, never different.
_OPTIONAL: Final = frozenset(
    {
        "$comment",
        "$id",
        "$schema",
        "default",
        "deprecated",
        "examples",
        "exclusiveMaximum",
        "exclusiveMinimum",
        "format",
        "maxItems",
        "maxLength",
        "maximum",
        "minItems",
        "minLength",
        "minimum",
        "multipleOf",
        "pattern",
        "readOnly",
        "title",
        "uniqueItems",
        "writeOnly",
    }
)
_MAX_DEPTH: Final = 32


class SchemaNotPortable(ValueError):  # noqa: N818 - the name says what is wrong
    """The schema says something the dialect has no word for; the message names the keyword."""


def to_dialect(schema: dict[str, Any], dialect: SchemaDialect) -> dict[str, object]:
    """``schema`` in the words of ``dialect``; ``schema`` itself is not changed.

    Raises:
        SchemaNotPortable: a keyword that cannot be left out, an unknown reference, or a schema
            that refers to itself.
    """
    definitions = {**schema.get("definitions", {}), **schema.get("$defs", {})}
    outer = {key: value for key, value in schema.items() if key not in {"$defs", "definitions"}}
    return _written(outer, dialect, definitions, 0)


def _written(
    node: Any, dialect: SchemaDialect, definitions: dict[str, Any], depth: int
) -> dict[str, object]:
    if depth > _MAX_DEPTH:
        raise SchemaNotPortable("schema_nested_too_deeply")
    if not isinstance(node, dict):  # ``items: true`` says nothing a grammar could use
        raise SchemaNotPortable("schema_without_a_type")
    if "$ref" in node:
        name = str(node["$ref"]).rpartition("/")[2]
        if name not in definitions:
            raise SchemaNotPortable(f"schema_reference_unknown {name}")
        node = {**definitions[name], **{k: v for k, v in node.items() if k != "$ref"}}
        return _written(node, dialect, definitions, depth + 1)
    known = KEYWORDS[dialect]
    if "const" in node and "const" not in known:
        node = {**{k: v for k, v in node.items() if k != "const"}, "enum": [node["const"]]}
    written: dict[str, object] = {}
    for key, value in node.items():
        if _is_kept(key, value, known):
            written[key] = _value(key, value, lambda each: _written(
                each, dialect, definitions, depth + 1
            ))  # fmt: skip
    if "properties" in written or written.get("type") == "object":
        names = list(node.get("properties", {}))
        written["additionalProperties"] = False
        written["required"] = names
        if "propertyOrdering" in known:
            written["propertyOrdering"] = names
    return written


def _is_kept(key: str, value: Any, known: frozenset[str]) -> bool:
    """Whether the dialect has the keyword; one that cannot be left out is an error."""
    if key in _OPTIONAL:
        return key in known and enforceable(key, value)
    if key not in known:
        raise SchemaNotPortable(f"schema_keyword_not_supported {key}")
    return True


def _value(key: str, value: Any, written: Callable[[Any], dict[str, object]]) -> object:
    if key == "properties":
        return {name: written(each) for name, each in value.items()}
    if key == "items":
        return written(value)
    if key == "anyOf":
        return [written(each) for each in value]
    return copy.deepcopy(value)
