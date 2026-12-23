"""JSON Schema keywords that every structured-output mode accepts (E22-02).

Owning epic: E22.

The vendors compile the answer schema into a grammar, and each refuses the keywords its compiler
does not know: Anthropic, Bedrock and OpenAI's strict mode answer 400 to a numeric bound or an
array length. The adapters therefore send schemas without them. Nothing is lost by it: the answer
is validated against the Pydantic model afterwards, bounds included, whatever the vendor enforced.
"""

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


def strip_unsupported(node: Any, *, state_limits: bool = False) -> None:
    """Remove the unsupported keywords of ``node`` in place, at every depth.

    The keys of a ``properties`` map are field names, not keywords, and are left alone. With
    ``state_limits`` a removed array length is stated in the description, unless that names a limit
    already, so the model is still told what validation will apply.
    """
    if isinstance(node, list):
        for item in node:
            strip_unsupported(item, state_limits=state_limits)
        return
    if not isinstance(node, dict):
        return
    if state_limits and isinstance(node.get("maxItems"), int):
        text = str(node.get("description", "")).strip()
        if not any(words in text.lower() for words in ("up to", "at most")):
            node["description"] = f"{text} At most {node['maxItems']} items.".strip()
    for key in UNSUPPORTED & node.keys():
        del node[key]
    for key, value in node.items():
        if key == "properties" and isinstance(value, dict):
            for schema in value.values():
                strip_unsupported(schema, state_limits=state_limits)
        else:
            strip_unsupported(value, state_limits=state_limits)
