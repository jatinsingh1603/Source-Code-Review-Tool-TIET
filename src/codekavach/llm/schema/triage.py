"""The triage output schema, built on ``LLMVerdict.llm_output_schema()``.

Owning epic: E13. MVP; extended by E23, which adds the schemas of the other tasks.

**The explanation comes first.** The model is asked for ``explanation`` before the verdict
fields, because an answer that commits to ``is_vulnerable`` first and explains afterwards tends to
rationalise it (``docs/research/INSIGHTS.md`` section 1.4). Providers that honour property order in
structured output therefore generate the explanation first; for the others the order is still the
order the prompt asks for.

**It is an explanation, not the model's reasoning.** ``LLMVerdict`` calls the field ``reasoning``,
and so did the wire until prompt versions triage@v3 and review@v2. Anthropic documents that its
current models may decline a request with a ``reasoning`` field in the JSON answer, or one that
asks for the reasoning itself, and recommends a short explanation of the evidence. The answer
models read both names, so stored answers stay readable. A pinned older prompt still names
``reasoning``, and ``as_named_by`` gives the schema that name too.

``triage_schema(strict=True)`` is the variant for providers with a strict structured-output mode:
the same schema wrapped in the envelope those modes expect (a name and ``strict: true``), with
every property required and no additional properties, which ``llm_output_schema`` already
guarantees.
"""

import copy
from functools import cache
from typing import Annotated, Any, Final

from pydantic import BaseModel, Field, model_validator

from codekavach.core.models.base import KavachModel
from codekavach.core.models.verdict import MAX_LINE, ClaimedSanitiser, LLMVerdict, UntrustedText
from codekavach.llm.schema.portable import strip_unsupported

SCHEMA_NAME: Final = "triage_verdict"
FIRST_FIELD: Final = "reasoning"
EXPLANATION: Final = "explanation"  # what the wire calls it
EXPLANATION_DESCRIPTION: Final = (
    "The evidence in the code shown that decides the verdict, briefly; use stand-in names exactly."
)


def with_first_called(name: str, data: Any) -> Any:
    """An answer with its explanation under ``name``, whichever of the two names it came with."""
    other = FIRST_FIELD if name == EXPLANATION else EXPLANATION
    if isinstance(data, dict) and other in data and name not in data:
        return {name if key == other else key: value for key, value in data.items()}
    return data


def _reordered(schema: dict[str, object]) -> dict[str, object]:
    properties: dict[str, Any] = dict(schema["properties"])  # type: ignore[call-overload]
    ordered = {FIRST_FIELD: properties[FIRST_FIELD]}
    ordered.update({name: value for name, value in properties.items() if name != FIRST_FIELD})
    required: list[str] = list(schema.get("required", []))  # type: ignore[call-overload]
    schema_out = dict(schema)
    schema_out["properties"] = ordered
    schema_out["required"] = [FIRST_FIELD, *(name for name in required if name != FIRST_FIELD)]
    return schema_out


@cache
def _built() -> dict[str, object]:
    """The schema is a function of the model alone; building it costs milliseconds per request."""
    return _reordered(LLMVerdict.llm_output_schema())


def triage_schema(*, strict: bool = False) -> dict[str, object]:
    """The JSON Schema of a triage answer; with ``strict`` the strict-mode envelope around it.

    Every call returns a copy, so a caller may change what it gets without affecting the next one.
    """
    schema = copy.deepcopy(_built())
    if strict:
        return {"name": SCHEMA_NAME, "strict": True, "schema": schema}
    return schema


# --- the triage wire schema (E23-02) -------------------------------------------------------------

MAX_PRECONDITIONS: Final = 5
MAX_PRECONDITION_CHARS: Final = 200
_Precondition = Annotated[UntrustedText, Field(max_length=MAX_PRECONDITION_CHARS)]


SANITISER_DESCRIPTION: Final = (
    "Only if not vulnerable because one function, method or check makes the data safe: its name "
    "exactly as written in the code; otherwise empty."
)
SANITISER_LINE_DESCRIPTION: Final = (
    "The line number where that function, method or check is applied; otherwise 0."
)


def claimed(is_vulnerable: bool | None, name: str, line: int) -> ClaimedSanitiser | None:
    """What a dismissal rests on; ``None`` for any other answer and when nothing was named."""
    if is_vulnerable is not False or not name.strip():
        return None
    return ClaimedSanitiser(name=name.strip(), line=line)


class TriageExtras(KavachModel):
    """What a triage answer says beyond ``LLMVerdict``: the exploit preconditions.

    In pseudonym space, like the verdict text, and restored the same way. An empty tuple means the
    model committed to none.
    """

    exploit_preconditions: Annotated[tuple[_Precondition, ...], Field(max_length=MAX_PRECONDITIONS)]


class ParsedAnswer(KavachModel):
    """A task's answer as the review flow uses it: the shared verdict and the task's own extras.

    ``verdict`` is set by the tasks that decide a candidate (triage, the combined review); an
    enrichment task (explain, remediate, classify, discover, summarise, authz) carries its whole
    validated answer in ``extras`` and no verdict, because projecting prose onto a yes-or-no
    verdict would invent a decision the model did not make.
    """

    verdict: LLMVerdict | None = None
    extras: BaseModel | None = None


# The schema the triage task asks for: the ``LLMVerdict`` fields plus the preconditions and what a
# dismissal rests on.
# ``LLMVerdict`` forbids unknown keys and belongs to E02-13, so it is not widened; a provider
# adapter that validated this body straight into ``LLMVerdict`` would fail on
# ``exploit_preconditions``, and ``to_answer`` is the projection. The docstring is the schema
# description the provider sees, so it stays one line.
class TriageAnswer(LLMVerdict):
    """The model's verdict on one reported finding, with the exploit preconditions."""

    exploit_preconditions: Annotated[
        tuple[_Precondition, ...], Field(max_length=MAX_PRECONDITIONS)
    ] = Field(
        default=(),
        description=(
            "Up to five short statements of what must already be true for the flow to be "
            "exploitable, for example that a stand-in function is reachable without "
            "authentication; empty if you commit to none."
        ),
    )

    sanitiser: Annotated[UntrustedText, Field(max_length=128)] = Field(
        default="", description=SANITISER_DESCRIPTION
    )
    sanitiser_line: Annotated[int, Field(ge=0, le=MAX_LINE)] = Field(
        default=0, description=SANITISER_LINE_DESCRIPTION
    )

    @model_validator(mode="before")
    @classmethod
    def _read_explanation(cls, data: Any) -> Any:
        return with_first_called(FIRST_FIELD, data)

    def to_answer(self) -> ParsedAnswer:
        """The ``LLMVerdict`` a schema without the preconditions would have produced, and them."""
        own = {"exploit_preconditions", "sanitiser", "sanitiser_line", "schema_version"}
        data = self.model_dump(exclude=own | set(self.NOT_ASKED))
        data["claimed_sanitiser"] = claimed(self.is_vulnerable, self.sanitiser, self.sanitiser_line)
        return ParsedAnswer(
            verdict=LLMVerdict.model_validate(data),
            extras=TriageExtras(exploit_preconditions=self.exploit_preconditions),
        )


@cache
def _built_answer(limits: bool) -> dict[str, object]:
    schema = renamed_first(_reordered(TriageAnswer.llm_output_schema()), EXPLANATION)
    schema["properties"][EXPLANATION]["description"] = EXPLANATION_DESCRIPTION  # type: ignore[index]
    strip_unsupported(schema, state_limits=True, enforced=limits)
    return schema


def renamed_first(schema: dict[str, object], name: str) -> dict[str, object]:
    """``schema`` with its first property called ``name``."""
    properties: dict[str, Any] = dict(schema["properties"])  # type: ignore[call-overload]
    first = next(iter(properties))
    named = {name if key == first else key: value for key, value in properties.items()}
    return {**schema, "properties": named, "required": list(named)}


def as_named_by(template: str, schema: dict[str, object]) -> dict[str, object]:
    """``schema`` as the prompt ``template`` speaks of it.

    The explanation goes under the name the prompt uses, and the fields about a dismissal's
    sanitiser are asked for only by a prompt that explains them.
    """
    if "`sanitiser`" not in template:
        kept = {
            name: value
            for name, value in dict(schema["properties"]).items()  # type: ignore[call-overload]
            if name not in {"sanitiser", "sanitiser_line"}
        }
        required = [name for name in schema.get("required", []) if name in kept]  # type: ignore[attr-defined]
        schema = {**schema, "properties": kept, "required": required}
    if next(iter(schema["properties"])) == EXPLANATION and f"`{FIRST_FIELD}`" in template:  # type: ignore[call-overload]
        return renamed_first(schema, FIRST_FIELD)
    return schema


def triage_answer_schema(*, limits: bool = False) -> dict[str, object]:
    """The JSON Schema of the triage wire answer (``TriageAnswer``), the explanation first.

    Only keywords that every vendor's structured-output mode accepts (``schema.portable``).
    ``limits`` adds the lengths and bounds, for a server that enforces them.
    """
    return copy.deepcopy(_built_answer(limits))
