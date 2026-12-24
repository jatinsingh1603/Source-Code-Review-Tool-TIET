"""Answer models and strict JSON Schemas of the review tasks other than triage (E23-02).

Owning epic: E23. Every answer is untrusted: text fields go through ``clean_untrusted_text``,
lengths are capped (over-long text is rejected, never truncated), unknown keys are rejected, and
the free-text ``analysis`` field comes first so that a provider that honours property order
generates the reasoning before the conclusions (``docs/research/INSIGHTS.md`` section 1.4).

``schema_for(model)`` returns a provider-ready schema: every object closed with
``additionalProperties: false`` and every property required, which is what strict structured
output modes (OpenAI Responses ``json_schema`` with ``strict: true``) demand.
"""

import copy
import json
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from codekavach.core.cwe import load_cwe_list
from codekavach.core.models.enums import Confidence
from codekavach.core.models.verdict import (
    MAX_LINE,
    ContextRequest,
    UntrustedText,
    offer_supported_context,
)
from codekavach.llm.schema.portable import strip_unsupported
from codekavach.llm.schema.problems import AnswerInvalid, problems_of
from codekavach.llm.schema.triage import (
    EXPLANATION,
    EXPLANATION_DESCRIPTION,
    SANITISER_DESCRIPTION,
    SANITISER_LINE_DESCRIPTION,
    with_first_called,
)

Severity = Literal["critical", "high", "medium", "low", "info"]
Token = Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.:/{}<>@$-]+$")]
Line = Annotated[int, Field(ge=1, le=MAX_LINE)]
Cwe = Annotated[int, Field(ge=0, le=99999)]
Short = Annotated[UntrustedText, Field(max_length=300)]
Medium = Annotated[UntrustedText, Field(max_length=1500)]


class _Answer(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    analysis: Annotated[UntrustedText, Field(max_length=3000)] = Field(
        description="What in the material decides the answer, briefly; use stand-in names exactly."
    )


class ExplainAnswer(_Answer):
    """The impact explanation of one confirmed finding."""

    impact: Medium = Field(description="What an attacker can achieve, concretely.")
    attack_scenario: Medium = Field(description="One realistic attack sequence.")
    affected_assets: Annotated[tuple[Short, ...], Field(max_length=6)] = Field(
        description="What is exposed or affected."
    )
    severity: Severity = Field(description="Severity judged on the code shown.")
    exploit_preconditions: Medium = Field(description="What must hold for the attack to work.")


class RemediateAnswer(_Answer):
    """Fix guidance and a secure code example, in pseudonym space."""

    guidance: Annotated[UntrustedText, Field(max_length=2000)] = Field(
        description="The fix in plain ordered steps."
    )
    secure_example: Annotated[UntrustedText, Field(max_length=2500)] = Field(
        description="Corrected version of the vulnerable lines, using the same stand-in names."
    )
    secure_example_language: Annotated[UntrustedText, Field(max_length=32)] = Field(
        description="Name of the programming language of the example."
    )
    defence_in_depth: Annotated[tuple[Short, ...], Field(max_length=3)] = Field(
        description="Additional hardening measures."
    )


class ClassifyAnswer(_Answer):
    """The CWE classification of one weakness."""

    primary_cwe: Cwe = Field(description="Most specific CWE number; 0 if the code is not weak.")
    related_cwes: Annotated[tuple[Cwe, ...], Field(max_length=3)] = Field(
        description="Up to three related CWE numbers."
    )
    weakness_class: Annotated[UntrustedText, Field(max_length=80)] = Field(
        description="Short class name, for example injection."
    )
    confidence: Confidence = Field(description="low, medium or high.")


class ClassificationRejectedError(ValueError):
    """A classification named a CWE that may not name a weakness; ``reason`` is a fixed code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def classification_problem(answer: "ClassifyAnswer") -> str | None:
    """Why ``answer`` may not be used, else ``None`` (E23-02).

    ``cwe_pillar``: one of the ten pillars of the Research View, too abstract to act on.
    ``cwe_catch_all``: MITRE's guidance prohibits the entry, as it does for every category and
    deprecated entry. ``cwe_unknown``: the CWE List does not have the number, or the list is not
    installed. A rejected classification is recorded with its reason, not replaced; the number 0
    says that the code is not weak.
    """
    published = load_cwe_list()
    for number in (answer.primary_cwe, *answer.related_cwes):
        if number == 0:
            continue
        entry = published.entries.get(number) if published is not None else None
        if entry is None:
            return "cwe_unknown"
        if entry.abstraction == "pillar":
            return "cwe_pillar"
        if entry.usage == "prohibited":
            return "cwe_catch_all"
    return None


class Hotspot(BaseModel):
    """One suspected security hotspot."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    line: Annotated[int, Field(ge=1, le=100_000)] = Field(description="Line number in the code.")
    cwe: Cwe = Field(description="CWE number that applies.")
    title: Annotated[UntrustedText, Field(max_length=120)] = Field(description="Short title.")
    reason: Short = Field(description="One concrete sentence.")


class DiscoverAnswer(_Answer):
    """Hotspots found in a slice no rule flagged."""

    hotspots: Annotated[tuple[Hotspot, ...], Field(max_length=5)] = Field(
        description="At most five hotspots; empty when nothing stands out."
    )


class SummariseAnswer(_Answer):
    """The executive summary of a review, written from non-code facts."""

    headline: Short = Field(description="One sentence headline.")
    summary: Annotated[UntrustedText, Field(max_length=1200)] = Field(
        description="At most 120 words for a non-technical reader."
    )
    top_risks: Annotated[tuple[Short, ...], Field(max_length=5)] = Field(
        description="Up to five short risk statements."
    )
    next_steps: Annotated[tuple[Short, ...], Field(max_length=5)] = Field(
        description="Up to five ordered, actionable next steps."
    )
    overall_risk: Literal["critical", "high", "medium", "low"] = Field(
        description="Overall risk posture."
    )


class AuthzMapEntry(BaseModel):
    """One route of the pseudonymised route map: token, method, handler and its guards.

    Every text field is a stand-in token or a framework construct (public API, so in clear): the
    pattern admits identifiers, dots, colons, slashes and braces only, never spaces or quotes, so
    no sentence, comment or code line fits.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    route: Token = Field(description="Stand-in token of the route.")
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ANY"] = Field(
        description="HTTP method."
    )
    handler: Token = Field(description="Stand-in name of the handler.")
    guards: Annotated[tuple[Token, ...], Field(max_length=8)] = Field(
        description="Guard candidates on the path to the handler: stand-in, place and state."
    )
    resource_param: Token | None = Field(
        description="Stand-in name of the request parameter that names a resource, if any."
    )
    owner_check: Literal["found", "not_found", "no_record"] = Field(
        description="Whether the record the request names is compared with the caller."
    )
    cited_lines: Annotated[tuple[Line, ...], Field(max_length=10)] = Field(
        description="Payload lines of the route and handler."
    )


class AuthzFinding(BaseModel):
    """One suspected authorisation flaw on one route."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    route_token: Token = Field(description="Stand-in token of the route.")
    missing_guard: bool = Field(description="true if the handler is reached without a guard.")
    broken_object_level: bool = Field(
        description="true if a resource identifier from the request is used without an owner check."
    )
    cwe: Annotated[tuple[Cwe, ...], Field(max_length=3)] = Field(
        description="CWE numbers, for example 862, 863 or 639."
    )
    confidence: Confidence = Field(description="low, medium or high.")
    cited_lines: Annotated[tuple[Line, ...], Field(min_length=1, max_length=10)] = Field(
        description="Payload lines the finding relies on."
    )


class AuthzAnswer(_Answer):
    """Authorisation flaws in a pseudonymised route map."""

    findings: Annotated[tuple[AuthzFinding, ...], Field(max_length=5)] = Field(
        description="At most five routes with a missing guard or a broken object-level check."
    )


# The combined review (``review`` task): triage, impact and remediation of one candidate in one
# answer, for providers that serve one request at a time. The request still carries exactly one
# payload. The triage fields mirror ``LLMVerdict`` and come first, the explanation before everything
# else (``schema.triage`` says why it is not called ``reasoning``); the enrichment fields are empty
# strings when the code is not vulnerable. The review flow folds the answer into an ``LLMVerdict``
# in pseudonym space (``llm.review.verdict_of``), which the output defence, consensus and the
# restore stage then treat like a triage verdict. The docstring is the schema description the
# provider sees, so it stays one line.
class ReviewAnswer(BaseModel):
    """Triage verdict, impact and remediation of one finding."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    explanation: Annotated[UntrustedText, Field(max_length=4000)] = Field(
        description=EXPLANATION_DESCRIPTION
    )
    is_vulnerable: bool | None = Field(
        description="true if vulnerable, false if not; null only together with needs_context."
    )
    confidence: Confidence = Field(description="low, medium or high.")
    cwe: Annotated[tuple[Cwe, ...], Field(max_length=5)] = Field(
        description="Applicable CWE numbers, most specific first, at most five."
    )
    cited_lines: Annotated[
        tuple[Annotated[int, Field(ge=1, le=MAX_LINE)], ...], Field(max_length=20)
    ] = Field(description="Line numbers of the given code the answer relies on.")
    needs_context: Annotated[tuple[ContextRequest, ...], Field(max_length=3)] = Field(
        description="Up to three pieces of additional code, only if you cannot decide."
    )
    severity: Severity = Field(description="Severity judged on the code shown.")
    impact: Medium = Field(description="What an attacker can achieve; empty if not vulnerable.")
    exploit_scenario: Medium = Field(
        description="One realistic attack sequence; empty if not vulnerable."
    )
    remediation: Annotated[UntrustedText, Field(max_length=2000)] = Field(
        description="The fix in plain ordered steps; empty if not vulnerable."
    )
    secure_example: Annotated[UntrustedText, Field(max_length=2500)] = Field(
        description="Corrected vulnerable lines with the same stand-in names; empty if none."
    )
    secure_example_language: Annotated[UntrustedText, Field(max_length=32)] = Field(
        description="Programming language of the example; empty if none."
    )
    # Defaults, so that an answer recorded before these were asked for can still be read.
    sanitiser: Annotated[UntrustedText, Field(max_length=128)] = Field(
        default="", description=SANITISER_DESCRIPTION
    )
    sanitiser_line: Annotated[int, Field(ge=0, le=MAX_LINE)] = Field(
        default=0, description=SANITISER_LINE_DESCRIPTION
    )

    @model_validator(mode="before")
    @classmethod
    def _read_explanation(cls, data: Any) -> Any:
        return with_first_called(EXPLANATION, data)


def _inline(node: Any, defs: dict[str, Any]) -> Any:
    if isinstance(node, dict):
        if "$ref" in node:
            name = node["$ref"].rsplit("/", 1)[-1]
            extra = {k: v for k, v in node.items() if k != "$ref"}
            return _inline({**copy.deepcopy(defs[name]), **extra}, defs)
        return {k: _inline(v, defs) for k, v in node.items() if k not in ("$defs", "title")}
    if isinstance(node, list):
        return [_inline(item, defs) for item in node]
    return node


def _close(node: Any) -> None:
    if isinstance(node, dict):
        if node.get("type") == "object" or "properties" in node:
            node["additionalProperties"] = False
            node["required"] = list(node.get("properties", {}))
        for value in node.values():
            _close(value)
    elif isinstance(node, list):
        for item in node:
            _close(item)


def schema_for(model: type[BaseModel], *, limits: bool = False) -> dict[str, object]:
    """The strict-mode JSON Schema of ``model`` (a fresh copy on every call).

    ``limits`` keeps the lengths and bounds, for a server that enforces them (``schema.portable``).
    """
    raw = model.model_json_schema(mode="validation")
    definitions: dict[str, Any] = raw.get("$defs", {})
    offer_supported_context(definitions)
    schema: dict[str, Any] = _inline(raw, definitions)
    _close(schema)
    # JSON Schema keywords that strict modes reject: the length bounds stay in the prose.
    strip_unsupported(schema, enforced=limits)
    return schema


def parse_answer[A: BaseModel](model: type[A], text: str) -> A:
    """Validate ``text`` (a JSON object) as ``model``.

    Raises:
        AnswerInvalid: not JSON, or it breaks the model; a ``ValueError`` that says where. The
            message never repeats the text.
    """
    try:
        return model.model_validate(json.loads(text))
    except (json.JSONDecodeError, RecursionError):  # also brackets nested past the limit
        raise AnswerInvalid("answer_not_json") from None
    except ValidationError as error:
        raise AnswerInvalid("answer_violates_schema", problems_of(error)) from None
    except ValueError:  # a number longer than Python converts
        raise AnswerInvalid("answer_not_json") from None
