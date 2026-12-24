"""LLMVerdict: the structured model answer, in pseudonym space.

Owning epic: E02.

The content comes from an untrusted source: the reviewed code may have prompt-injected the
model. The type therefore bounds what can come back: lengths are limited (over-long text is
rejected, never truncated), control and bidirectional characters are removed, unknown keys are
rejected and confidence is a three-value enum. The verdict must never be evaluated, executed or
used to select file paths. Its text may contain Markdown or HTML written by the model; renderers
and the GitHub sync (E31, E34) must escape it.

Deterministic findings are never discarded because a model disagrees (ARCHITECTURE section 7):
a verdict adjusts confidence and ordering and is shown to the auditor; nothing here is
permission to drop a candidate.
"""

import copy
import re
from typing import Annotated, Any, ClassVar, Literal, Self

from pydantic import BeforeValidator, Field, field_validator, model_validator

from codekavach.core.models.base import DataClassification, KavachModel, VersionedModel
from codekavach.core.models.enums import (
    Confidence,
    ContextKind,
    PrivacyLevel,
    Severity,
)
from codekavach.core.models.ids import CandidateIdField
from codekavach.core.models.taxonomy import CweId

MAX_CWES = 5
MAX_CONTEXT_REQUESTS = 3
MAX_CITED_LINES = 20
MAX_LINE = 100_000
# The kinds of context the privacy layer can answer; the answer schemas offer no other.
# ``config_value`` stays in the enum, so a stored verdict or a model that names it still parses.
SUPPORTED_CONTEXT_KINDS = frozenset(
    {
        ContextKind.CALLEE_BODY,
        ContextKind.CALLER,
        ContextKind.TYPE_DEFINITION,
        ContextKind.OTHER,
    }
)

_FORBIDDEN_CHARACTERS = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f\u202a-\u202e\u2066-\u2069]"  # keeps \t (x09) and \n (x0a)
)


# Characters that show nothing. Between two letters, digits or signs of a stand-in (``fn_1``) or a
# placeholder they only keep the name from being recognised. ZWJ and ZWNJ have a use in Indic
# and Arabic scripts, and U+2028 between two words is a line break, so all of them stay there.
_INVISIBLE_IN_WORD = re.compile(
    "(?<=[A-Za-z0-9_<:])[\u00ad\u034f\u180e\u200b-\u200f\u2060-\u2064\ufeff]+(?=[A-Za-z0-9_:>])"
    "|(?<=[_<:])[\u2028\u2029]+(?=[A-Za-z0-9_:>])|(?<=[A-Za-z0-9_<:])[\u2028\u2029]+(?=[_:>])"
)


def join_split_words(text: str) -> str:
    """``text`` without invisible characters inside words written in ASCII."""
    return _INVISIBLE_IN_WORD.sub("", text)


def clean_untrusted_text(value: Any) -> Any:
    """Strip surrounding whitespace, control and bidirectional characters, and split words."""
    if isinstance(value, str):
        return join_split_words(_FORBIDDEN_CHARACTERS.sub("", value)).strip()
    return value


UntrustedText = Annotated[str, BeforeValidator(clean_untrusted_text)]
_PLACEHOLDER_NOTE = "Names in the code are placeholders; repeat them exactly as written."


class ContextRequest(KavachModel):
    """A request for more code before the model can decide."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.UNTRUSTED

    kind: ContextKind = Field(description="State which kind of additional code you need.")
    symbol: UntrustedText = Field(
        min_length=1,
        max_length=128,
        description=f"Give the name you need more code for. {_PLACEHOLDER_NOTE}",
    )
    reason: UntrustedText = Field(
        max_length=300,
        description=f"Explain in one sentence why you need it. {_PLACEHOLDER_NOTE}",
    )


MAX_EXAMPLE_CHARS = 2500


class SecureExample(KavachModel):
    """The corrected code a model proposes: advice, checked on this machine and never applied."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.UNTRUSTED

    code: UntrustedText = Field(min_length=1, max_length=MAX_EXAMPLE_CHARS)
    language: UntrustedText = Field(
        default="", max_length=32, description="The language as the model named it; may be empty."
    )


class ClaimedSanitiser(KavachModel):
    """The one check or sanitiser a dismissal rests on, and the payload line that applies it."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.UNTRUSTED

    name: UntrustedText = Field(min_length=1, max_length=128)
    line: int = Field(ge=0, le=MAX_LINE, description="0 when the model named no line.")


class LLMVerdict(VersionedModel):
    """The model's structured answer for one candidate, in pseudonym space."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.UNTRUSTED
    SCHEMA_VERSION: ClassVar[int] = 1
    # Fields the review flow fills from the wire answer of a task; never asked for by this schema.
    NOT_ASKED: ClassVar[tuple[str, ...]] = ("secure_example", "claimed_sanitiser")

    is_vulnerable: bool | None = Field(
        description=(
            "Answer true if the code is vulnerable, false if not; use null only together with "
            "needs_context."
        )
    )
    confidence: Confidence = Field(description="Rate your confidence as low, medium or high.")
    cwe: tuple[CweId, ...] = Field(
        default=(),
        max_length=MAX_CWES,
        description="List the CWE numbers that apply, most specific first, at most five.",
    )
    reasoning: UntrustedText = Field(
        max_length=4000,
        description=(
            f"Explain the data flow and why it is or is not exploitable. {_PLACEHOLDER_NOTE}"
        ),
    )
    impact: UntrustedText = Field(
        default="",
        max_length=2000,
        description=(
            f"Describe what an attacker could achieve; leave empty if none. {_PLACEHOLDER_NOTE}"
        ),
    )
    remediation: UntrustedText = Field(
        default="",
        max_length=4000,
        description=f"Describe how to fix the code; leave empty if none. {_PLACEHOLDER_NOTE}",
    )
    needs_context: tuple[ContextRequest, ...] = Field(
        default=(),
        max_length=MAX_CONTEXT_REQUESTS,
        description="Request up to three pieces of additional code if you cannot decide.",
    )
    cited_lines: tuple[Annotated[int, Field(ge=1, le=MAX_LINE)], ...] = Field(
        default=(),
        max_length=MAX_CITED_LINES,
        description="List the line numbers of the given code that your answer relies on.",
    )
    secure_example: SecureExample | None = Field(
        default=None, description="The corrected code of a confirmed finding, when one was written."
    )
    claimed_sanitiser: ClaimedSanitiser | None = Field(
        default=None, description="What a dismissal says makes the value safe, when it named one."
    )

    @field_validator("cited_lines", mode="before")
    @classmethod
    def _sort_lines(cls, value: Any) -> Any:
        if isinstance(value, list | tuple) and all(
            isinstance(item, int) and not isinstance(item, bool) for item in value
        ):
            return tuple(sorted(set(value)))
        return value

    @model_validator(mode="after")
    def _check_decision(self) -> Self:
        if self.is_vulnerable is None and not self.needs_context:
            raise ValueError("is_vulnerable may be null only when needs_context is not empty")
        return self

    @classmethod
    def llm_output_schema(cls, *, inline_refs: bool = True) -> dict[str, object]:
        """Return a provider-friendly JSON Schema for structured output.

        No ``schema_version``, every object closed with ``additionalProperties: false`` and every
        property required; with ``inline_refs`` all ``$ref`` are replaced by their definitions.
        """
        schema: dict[str, Any] = copy.deepcopy(cls.model_json_schema(mode="validation"))
        schema.pop("x-schema-version", None)
        for name in ("schema_version", *cls.NOT_ASKED):
            schema["properties"].pop(name, None)
        definitions: dict[str, Any] = schema.get("$defs", {})
        for name in ("SecureExample", "ClaimedSanitiser"):
            definitions.pop(name, None)
        offer_supported_context(definitions)
        if inline_refs:
            schema = _inline(schema, definitions)
            schema.pop("$defs", None)
        schema["properties"]["cwe"]["items"] = {"type": "integer", "minimum": 1, "maximum": 99999}
        _close_objects(schema)
        return schema


def offer_supported_context(definitions: dict[str, Any]) -> None:
    """Leave only the kinds the privacy layer can answer in the ``ContextKind`` definition.

    Only for a schema a model answers to: the exported schemas keep every kind, because a stored
    verdict may hold any of them.
    """
    if "ContextKind" in definitions:
        definitions["ContextKind"]["enum"] = [
            kind.value for kind in ContextKind if kind in SUPPORTED_CONTEXT_KINDS
        ]


def _inline(node: Any, definitions: dict[str, Any]) -> Any:
    if isinstance(node, dict):
        if "$ref" in node:
            name = node["$ref"].rsplit("/", 1)[-1]
            merged = {key: value for key, value in node.items() if key != "$ref"}
            return _inline({**copy.deepcopy(definitions[name]), **merged}, definitions)
        return {key: _inline(value, definitions) for key, value in node.items() if key != "$defs"}
    if isinstance(node, list):
        return [_inline(item, definitions) for item in node]
    return node


def _close_objects(node: Any) -> None:
    if isinstance(node, dict):
        if node.get("type") == "object" or "properties" in node:
            node["additionalProperties"] = False
            node["required"] = list(node.get("properties", {}))
        for value in node.values():
            _close_objects(value)
    elif isinstance(node, list):
        for item in node:
            _close_objects(item)


MAX_DISCOVERED = 5
# What a second question about a suggested issue came to. ``not_checked``: it was not asked, or
# got no answer; ``not_confirmed``: the model, asked about that issue alone, did not stand by it.
Verification = Literal["confirmed", "not_confirmed", "not_checked"]


class DiscoveredHotspot(KavachModel):
    """One issue the discover task suggested in a hotspot slice (E23-02), in pseudonym space.

    ``line`` is a payload line; restoration maps it to a real file line or drops the item as a
    hallucination. A discovery is never a finding: it is reported apart, unconfirmed.
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.UNTRUSTED

    line: int = Field(ge=1, le=100_000)
    cwe: CweId
    title: Annotated[UntrustedText, Field(max_length=120)]
    reason: Annotated[UntrustedText, Field(max_length=300)]
    task: Literal["discover", "authz"] = "discover"
    verification: Verification = "not_checked"


class ReviewProvenance(KavachModel):
    """Which request produced a verdict: the prompt, the payload and the ledger entry.

    Recorded by the review stage from the request it sent, so a report never has to guess the task
    or look for "the last entry of this candidate". With several samples it describes the sample
    whose verdict was kept. An answer served from the response cache left the machine in an
    earlier scan: this scan has no ledger entry for it, so ``ledger_seq`` is empty and
    ``from_cache`` says why.
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    provider: str = Field(min_length=1, max_length=64)
    model: str = Field(min_length=1, max_length=128)
    task: str = Field(min_length=1, max_length=64)
    prompt_version: str = Field(min_length=1, max_length=16)
    prompt_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    level: PrivacyLevel
    payload_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    ledger_seq: int | None = Field(default=None, ge=0)
    from_cache: bool = False
    context_rounds: int = Field(
        default=0, ge=0, description="Context rounds delivered before this answer."
    )
    injection_suspected: bool = Field(
        default=False,
        description="The payload held text that addresses the model, or hidden characters.",
    )


ReviewRoute = Literal["default", "local", "local_first"]
"""Who answers for a finding: the default provider, the client's own model and nobody else, or that
model first and the default provider only when it could not decide."""


class ReviewHint(KavachModel):
    """What the review stage may know about a candidate and must never tell the model.

    Written by the privacy layer beside the payload. It decides how many requests a candidate is
    worth, not what they say: the engine's severity would anchor the model, so it is kept out of
    ``PayloadFacts`` and out of every prompt.
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    candidate_id: CandidateIdField
    engine_severity: Severity | None = None
    complete_path: bool = Field(
        default=False,
        description="A taint path reaches the sink and no sanitiser was found on it.",
    )
    route: ReviewRoute = "default"


MAX_SAMPLES = 6  # llm.consensus allows five, and one second look may follow
MAX_MODELS = 4  # the selected provider and up to three of llm.consensus_models

# The two names below come from the configuration. Neither may hold a blank, so a record of votes
# has no room for a sentence or a line of code (invariant I2).
PROVIDER_ID = r"^[a-z][a-z0-9_]{0,31}$"
MODEL_WORD = r"^[!-~]{0,128}$"


def model_word(name: str) -> str:
    """``name`` as a record of votes holds it: printable ASCII without blanks."""
    return re.sub(r"[^!-~]+", "_", name)[:128]


SecondLook = Literal["agreed", "disagreed", "undecided", "unsupported", "unanswered"]


class SampleVote(KavachModel):
    """How one answer about a candidate voted, and the request it belongs to."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    is_vulnerable: bool | None
    confidence: Confidence
    role: Literal["sample", "second_look"] = "sample"
    ledger_seq: int | None = Field(default=None, ge=0)
    from_cache: bool = False
    provider: str | None = Field(
        default=None,
        pattern=PROVIDER_ID,
        description="Who answered, when several models were asked.",
    )
    model: str | None = Field(default=None, pattern=MODEL_WORD)


class ModelOpinion(KavachModel):
    """What one of several models decided about a candidate, or why it gave no answer."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    provider: str = Field(pattern=PROVIDER_ID)
    model: str = Field(default="", pattern=MODEL_WORD)
    is_vulnerable: bool | None = Field(
        default=None,
        description="What its own answers decided together; null when undecided or not answered.",
    )
    confidence: Confidence | None = None
    samples: int = Field(default=0, ge=0, le=MAX_SAMPLES)
    second_look: SecondLook | None = None
    failure: str | None = Field(
        default=None,
        pattern=r"^[a-z_]{1,40}$",
        description="Why there is no answer: blocked, not_released, failed, over_budget and so on.",
    )

    @property
    def answered(self) -> bool:
        """Whether the model gave an answer, decided or not."""
        return self.failure is None


class ConsensusSummary(KavachModel):
    """How the answers about one candidate voted, and what they decided together.

    ``decision`` is null when they decided nothing: a tie, a dismissal the second look did not
    support, answers that all abstained, or models that contradict each other. Such a finding
    stands on its deterministic evidence and asks for a person.
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    votes: tuple[SampleVote, ...] = Field(min_length=1, max_length=MAX_SAMPLES * MAX_MODELS)
    decision: bool | None
    tie: bool = False
    second_look: SecondLook | None = Field(
        default=None,
        description=(
            "What the second look at a dismissal or a low-confidence answer gave: agreed, "
            "disagreed, undecided, unsupported (a dismissal repeated without a cited line) or "
            "unanswered (a limit, a block or a failed request); null when none was needed."
        ),
    )
    models: tuple[ModelOpinion, ...] = Field(
        default=(),
        max_length=MAX_MODELS,
        description="Each model with what it decided, when llm.consensus_models names more.",
    )

    @property
    def samples(self) -> int:
        """How many answers there were."""
        return len(self.votes)

    @property
    def votes_vulnerable(self) -> int:
        """Answers that call the code vulnerable."""
        return sum(1 for vote in self.votes if vote.is_vulnerable is True)

    @property
    def votes_safe(self) -> int:
        """Answers that call the code not vulnerable."""
        return sum(1 for vote in self.votes if vote.is_vulnerable is False)

    @property
    def abstained(self) -> int:
        """Answers without a verdict."""
        return sum(1 for vote in self.votes if vote.is_vulnerable is None)

    @property
    def disagreement(self) -> bool:
        """Whether one model calls the code vulnerable and another one does not."""
        return {True, False} <= {opinion.is_vulnerable for opinion in self.models}

    @property
    def agreement(self) -> float:
        """The share of the larger side; 0 when none decided.

        Of the models that decided when several were asked, else of the answers of the one: a model
        that is asked more often does not weigh more.
        """
        yes, no = self.votes_vulnerable, self.votes_safe
        if self.models:
            yes = sum(1 for opinion in self.models if opinion.is_vulnerable is True)
            no = sum(1 for opinion in self.models if opinion.is_vulnerable is False)
        return max(yes, no) / (yes + no) if yes + no else 0.0


class OtherAnswer(KavachModel):
    """The answer of a model whose words are not the ones shown first (pseudonym space)."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.UNTRUSTED

    verdict: LLMVerdict
    provenance: ReviewProvenance

    def __repr__(self) -> str:
        return f"OtherAnswer({self.provenance.provider})"

    __str__ = __repr__


class CandidateVerdict(KavachModel):
    """One model answer for one candidate, as ``verdicts.raw`` carries it (pseudonym space)."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.UNTRUSTED

    candidate_id: CandidateIdField
    verdict: LLMVerdict
    provenance: ReviewProvenance | None = Field(
        default=None,
        description=(
            "The request that produced the verdict. Its payload hash also names the payload "
            "(the first one, or one extended by a context round) the cited lines refer to."
        ),
    )
    exploit_preconditions: tuple[Annotated[UntrustedText, Field(max_length=200)], ...] = Field(
        default=(),
        max_length=5,
        description=(
            "What the triage answer said must already be true for the flow to be exploitable "
            "(E23-02); pseudonym space until restored."
        ),
    )
    discovered: tuple[DiscoveredHotspot, ...] = Field(
        default=(),
        max_length=MAX_DISCOVERED,
        description="Issues the discover task suggested in this hotspot slice (E23-02).",
    )
    consensus: ConsensusSummary | None = Field(
        default=None,
        description=(
            "How the answers voted. When its decision is null the candidate is undecided, "
            "whatever the representative answer in ``verdict`` says."
        ),
    )
    others: tuple[OtherAnswer, ...] = Field(
        default=(),
        max_length=MAX_MODELS - 1,
        description="What the other models said, when llm.consensus_models names more.",
    )

    @property
    def decision(self) -> bool | None:
        """What the answers decided together: the consensus when there is one."""
        if self.consensus is not None:
            return self.consensus.decision
        return self.verdict.is_vulnerable

    def __repr__(self) -> str:
        return f"CandidateVerdict({self.candidate_id})"

    __str__ = __repr__


class DiscoveryAnswer(KavachModel):
    """What the model suggested about one function no rule flagged (``discovery.raw``).

    Pseudonym space until restored. It carries no verdict, because there is no finding to judge:
    an answer without hotspots says that the function was looked at and nothing stood out.
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.UNTRUSTED

    candidate_id: CandidateIdField
    provenance: ReviewProvenance
    hotspots: tuple[DiscoveredHotspot, ...] = Field(default=(), max_length=MAX_DISCOVERED)

    def __repr__(self) -> str:
        return f"DiscoveryAnswer({self.candidate_id}, {len(self.hotspots)} hotspots)"

    __str__ = __repr__
