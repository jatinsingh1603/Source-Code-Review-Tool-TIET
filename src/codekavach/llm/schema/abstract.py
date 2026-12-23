"""The answer schema of the L4 abstract triage task (E27-02).

Owning epic: E27.

``AbstractVerdict`` is what a model returns about a fact bundle. The free-text ``analysis`` comes
first, as in every task. ``cited_facts`` names the fact identifiers the answer rests on, and is
how an L4 answer stays anchored: the restore stage maps each identifier back to the file and line
the extractor recorded, and an identifier that is not in the bundle is a hallucination and is
dropped. ``missing_facts`` lets the model abstain: "I would need to know which guard this is" is a
valid answer at L4, recorded as an abstention and never answered by sending more, because sending
more is exactly what the level exists to prevent.

``to_verdict`` projects the answer onto the shared ``LLMVerdict`` the rest of the pipeline reads:
each cited fact becomes the payload line that states it, and an abstention becomes a verdict with
``is_vulnerable`` null and one ``other`` context request per missing fact kind, which the review
stage never serves at L4.
"""

import re
from collections.abc import Mapping
from typing import Annotated, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from codekavach.core.models.enums import Confidence, ContextKind
from codekavach.core.models.verdict import ContextRequest, LLMVerdict, UntrustedText
from codekavach.llm.schema.tasks import Cwe

FactKindName = Literal[
    "source",
    "sink",
    "sanitiser",
    "path",
    "guard",
    "control",
    "type",
    "framework",
    "literal_shape",
]
FactId = Annotated[str, Field(pattern=r"^f[1-9]\d{0,3}$")]
ABSTAINED_REASON: Final = "the facts do not include this kind"
_FACT_LINE: Final = re.compile(r"^(f[1-9]\d{0,3}) ")


class AbstractVerdict(BaseModel):
    """Verdict on one fact bundle, citing the facts it relies on."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    analysis: Annotated[UntrustedText, Field(max_length=3000)] = Field(
        description="The facts that decide the question and how, briefly; name them by identifier."
    )
    is_vulnerable: bool | None = Field(
        description="true if exploitable as described, false if not; null only with missing_facts."
    )
    confidence: Confidence = Field(description="low, medium or high.")
    cwe: Annotated[tuple[Cwe, ...], Field(max_length=5)] = Field(
        description="Applicable CWE numbers, most specific first, at most five."
    )
    cited_facts: Annotated[tuple[FactId, ...], Field(max_length=16)] = Field(
        description="Identifiers of the facts the answer relies on, such as f3."
    )
    missing_facts: Annotated[tuple[FactKindName, ...], Field(max_length=9)] = Field(
        description="Fact kinds you would need to decide; empty when you can decide."
    )
    fix_pattern: Annotated[UntrustedText, Field(max_length=1000)] = Field(
        description="The fix pattern for this class of flaw; empty if not exploitable."
    )

    @model_validator(mode="after")
    def _check_abstention(self) -> Self:
        if self.is_vulnerable is None and not self.missing_facts:
            raise ValueError("is_vulnerable may be null only when missing_facts is not empty")
        return self

    @property
    def abstained(self) -> bool:
        """True when the model could not judge from the facts it was given."""
        return self.is_vulnerable is None


def fact_lines(text: str) -> dict[str, int]:
    """The payload line (from 1) on which each fact identifier is stated."""
    found: dict[str, int] = {}
    for number, line in enumerate(text.splitlines(), start=1):
        match = _FACT_LINE.match(line)
        if match is not None:
            found.setdefault(match.group(1), number)
    return found


def to_verdict(answer: AbstractVerdict, lines: Mapping[str, int]) -> tuple[LLMVerdict, int]:
    """``(verdict, dropped)``: the shared verdict, and how many citations named no stated fact."""
    cited = tuple(lines[fact] for fact in dict.fromkeys(answer.cited_facts) if fact in lines)
    dropped = len(set(answer.cited_facts)) - len(cited)
    needs = tuple(
        ContextRequest(kind=ContextKind.OTHER, symbol=kind, reason=ABSTAINED_REASON)
        for kind in dict.fromkeys(answer.missing_facts)
    )
    verdict = LLMVerdict(
        is_vulnerable=answer.is_vulnerable,
        confidence=answer.confidence,
        cwe=answer.cwe,
        reasoning=answer.analysis,
        impact="",
        remediation=answer.fix_pattern if answer.is_vulnerable else "",
        needs_context=needs if answer.abstained else (),
        cited_lines=cited,
    )
    return verdict, dropped
