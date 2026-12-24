"""JSON Schema keywords that every structured-output mode accepts (E22-02).

Owning epic: E22.

The vendors compile the answer schema into a grammar, and each refuses the keywords its compiler
does not know: Anthropic, Bedrock and OpenAI's strict mode answer 400 to a numeric bound or an
array length. The adapters therefore send schemas without them. Nothing is lost by it: the answer
is validated against the Pydantic model afterwards, bounds included, whatever the vendor enforced.

Ollama is the exception (``enforced``): its grammar holds a model to an array length and to a
numeric bound. A small local model often breaks one that only the description states, and the whole
answer is then rejected.

``canonical_text`` writes a schema, or a request body around one. The order of the answer's fields
is part of what a schema says: a server that compiles it into a grammar makes the model write the
fields in that order, and the answer schemas put the explanation before the verdict.
"""

import json
from typing import Any, Final

UNSUPPORTED: Final = frozenset(
    {
        "default",
        "exclusiveMaximum",
        "exclusiveMinimum",
        "maxItems",
        "maxLength",
        "maximum",
        "minItems",
        "minLength",
        "minimum",
        "multipleOf",
        "pattern",
    }
)


# The limits a llama.cpp grammar enforces. It refuses more than 2000 repetitions, so the length of
# a long text is left to validation.
ENFORCEABLE: Final = frozenset({"maxItems", "maxLength", "maximum", "minimum"})
MAX_ENFORCED_LENGTH: Final = 1000


def enforceable(key: str, limit: Any) -> bool:
    """Whether a grammar holds a model to the bound ``key`` of this size."""
    return key in ENFORCEABLE and not (key == "maxLength" and limit > MAX_ENFORCED_LENGTH)


def strip_unsupported(node: Any, *, state_limits: bool = False, enforced: bool = False) -> None:
    """Remove the unsupported keywords of ``node`` in place, at every depth.

    The keys of a ``properties`` map are field names, not keywords, and are left alone. With
    ``state_limits`` a removed array length is stated in the description, unless that names a limit
    already, so the model is still told what validation will apply. ``enforced`` keeps the limits
    that a grammar can hold the model to.
    """
    if isinstance(node, list):
        for item in node:
            strip_unsupported(item, state_limits=state_limits, enforced=enforced)
        return
    if not isinstance(node, dict):
        return
    if state_limits and isinstance(node.get("maxItems"), int):
        text = str(node.get("description", "")).strip()
        if not any(words in text.lower() for words in ("up to", "at most")):
            node["description"] = f"{text} At most {node['maxItems']} items.".strip()
    for key in UNSUPPORTED & node.keys():
        if not (enforced and enforceable(key, node[key])):
            del node[key]
    for key, value in node.items():
        if key == "properties" and isinstance(value, dict):
            for schema in value.values():
                strip_unsupported(schema, state_limits=state_limits, enforced=enforced)
        else:
            strip_unsupported(value, state_limits=state_limits, enforced=enforced)


def _ordered(node: Any, *, fields: bool = False) -> Any:
    if isinstance(node, dict):
        names = list(node) if fields else sorted(node)
        return {name: _ordered(node[name], fields=not fields and name == "properties")
                for name in names}  # fmt: skip
    if isinstance(node, list | tuple):
        return [_ordered(item) for item in node]
    return node


def canonical_text(document: Any) -> str:
    """``document`` as compact JSON with sorted keys, but the fields of an answer in their order.

    The same document gives the same text, because the field order comes from the answer models.
    """
    return json.dumps(_ordered(document), separators=(",", ":"))
