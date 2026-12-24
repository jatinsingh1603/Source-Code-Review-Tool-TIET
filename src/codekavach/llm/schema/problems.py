"""What was wrong with an answer, in words that hold none of it (E22-03).

Owning epic: E22.

An answer that breaks its schema is asked for once more, and the second request says what to
correct: a model that answers the same question at temperature 0 would otherwise repeat itself. The
answer itself is untrusted and may hold anything, an instruction included, so nothing of it goes
into the next request. ``problems_of`` keeps the place and the kind of each error, never the value;
``repair_text`` then writes only

* field names that the schema we sent has (a name the model made up is "a field that the schema does
  not have"),
* positions in a list,
* limits and allowed values, which come from our own model.

The text is therefore CodeKavach's own, whatever the model wrote, and is reported to the egress
guard as such.
"""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from pydantic import ValidationError

from codekavach.llm.schema.triage import EXPLANATION, FIRST_FIELD

MAX_PROBLEMS: Final = 5
REPAIR_HEAD: Final = (
    "Your last answer to this request could not be used, because it did not have the required "
    "form:\n"
)
REPAIR_TAIL: Final = (
    "\nAnswer again from the beginning, with one complete JSON object that has every required "
    "field and corrects this. Judge the material afresh and do not mention the correction.\n\n"
)
NOT_ONE_OBJECT: Final = "it was not one complete JSON object without other text"
UNKNOWN_FIELD: Final = "a field that the schema does not have"
# What the validators of the answer models say, in our own words.
OWN_RULES: Final = frozenset(
    {
        "CWE number must be between 1 and 99999",
        "is_vulnerable may be null only when needs_context is not empty",
        "is_vulnerable may be null only when missing_facts is not empty",
    }
)
_VALUE_ERROR: Final = "Value error, "
# Kind of error to rule; the braces are the limits and allowed values of our own model.
_RULES: Final[Mapping[str, str]] = {
    "missing": "is required and was missing",
    "extra_forbidden": "must not be there",
    "enum": "must be {expected}",
    "literal_error": "must be {expected}",
    "string_too_long": "must have at most {max_length} characters",
    "string_too_short": "must have at least {min_length} characters",
    "string_type": "must be a string",
    "too_long": "must have at most {max_length} items",
    "too_short": "must have at least {min_length} items",
    "less_than": "must be less than {lt}",
    "less_than_equal": "must be at most {le}",
    "greater_than": "must be more than {gt}",
    "greater_than_equal": "must be at least {ge}",
    "bool_type": "must be true or false",
    "bool_parsing": "must be true or false",
    "int_type": "must be a whole number",
    "int_parsing": "must be a whole number",
    "int_from_float": "must be a whole number",
    "tuple_type": "must be a list",
    "list_type": "must be a list",
    "model_type": "must be an object",
}
_OTHER_RULE: Final = "does not have the form the schema asks for"


@dataclass(frozen=True, slots=True, repr=False)
class Problem:
    """One thing wrong with an answer. ``path`` can hold a name the model wrote: never log it."""

    path: tuple[str | int, ...]
    rule: str

    def __repr__(self) -> str:
        return f"Problem(depth={len(self.path)}, rule={self.rule!r})"


class AnswerInvalid(ValueError):  # noqa: N818 - says what the answer is
    """An answer that breaks its schema; the message is a fixed reason and names no content."""

    def __init__(self, reason: str, problems: Iterable[Problem] = ()) -> None:
        super().__init__(reason)
        self.problems = tuple(problems)


def _rule(kind: str, context: Mapping[str, Any], message: str) -> str:
    """What the answer has to do, from the kind of the error and the limits of our own model."""
    if kind == "value_error":
        said = message.removeprefix(_VALUE_ERROR)
        return said if said in OWN_RULES else _OTHER_RULE
    rule = _RULES.get(kind, _OTHER_RULE)
    try:
        return rule.format_map(context)
    except KeyError:  # a kind that no longer says its limit
        return _OTHER_RULE


def problems_of(error: ValidationError) -> tuple[Problem, ...]:
    """The first few errors of a failed validation: place and rule, without the value."""
    found = error.errors(include_url=False, include_input=False)[:MAX_PROBLEMS]
    return tuple(
        Problem((), NOT_ONE_OBJECT)
        if each["type"] == "json_invalid"
        else Problem(tuple(each["loc"]), _rule(each["type"], each.get("ctx", {}), each["msg"]))
        for each in found
    )


def field_names(schema: object) -> frozenset[str]:
    """Every property name of ``schema``, at every depth."""
    found: set[str] = set()
    waiting = [schema]
    while waiting:
        node = waiting.pop()
        if isinstance(node, dict):
            properties = node.get("properties")
            if isinstance(properties, dict):
                found.update(properties)
                waiting.extend(properties.values())
            waiting.extend(value for key, value in node.items() if key != "properties")
        elif isinstance(node, list):
            waiting.extend(node)
    return frozenset(found)


def place_of(path: Sequence[str | int], names: frozenset[str]) -> str:
    """Where the error is (``needs_context[0].symbol``), or that the field is not one of ours."""
    place = ""
    for part in path:
        if isinstance(part, int):
            place += f"[{part}]"
            continue
        if part not in names and part in {EXPLANATION, FIRST_FIELD}:  # one field, two names
            part = EXPLANATION if part == FIRST_FIELD else FIRST_FIELD  # noqa: PLW2901
        if part not in names:
            return UNKNOWN_FIELD
        place += f".{part}" if place else part
    return place


def repair_text(problems: Iterable[Problem], schema: object) -> str:
    """The closing words of the next request: what to correct, and nothing of the last answer."""
    names = field_names(schema)
    lines: list[str] = []
    for problem in problems:
        place = place_of(problem.path, names)
        if place == UNKNOWN_FIELD:
            line = f"- {UNKNOWN_FIELD} must not be there"
        else:
            line = f"- `{place}`: {problem.rule}" if place else f"- {problem.rule}"
        if line not in lines:
            lines.append(line)
    lines = lines or [f"- {NOT_ONE_OBJECT}"]
    return REPAIR_HEAD + "\n".join(lines) + REPAIR_TAIL
