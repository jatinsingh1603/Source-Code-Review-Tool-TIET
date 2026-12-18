"""The L4 fact schema: vocabulary-bound facts about one candidate (E27-01).

Owning epic: E27.

A ``FactBundle`` is what an L4 payload is made from. Every fact value belongs to the closed
vocabulary of its kind, every number is clamped at ``CLAMP`` and every API name is either a
public name the allowlist vouches for or a family token, so ``assert_closed_vocabulary`` can prove
that a bundle spells no client text. Where each fact came from is kept apart in a ``FactIndex``,
which is raw data held on the trusted side only and never part of the rendered text.
"""

from collections.abc import Mapping
from enum import StrEnum
from typing import ClassVar, Self

from pydantic import Field, model_validator

from codekavach.core.models import Language, Location
from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.canonical import canonical_json, sha256_hex
from codekavach.privacy.ir.vocab import (
    API_FAMILIES,
    CLAMP,
    NUMERIC_ATTRIBUTES,
    VOCABULARY_VERSION,
    FrameworkContext,
    GuardKind,
    PositionFact,
    SanitiserKind,
    SinkKind,
    SkeletonClass,
    SourceKind,
    TypeFact,
)
from codekavach.privacy.pseudonymise.allowlist import PublicAllowlist

FACT_ID_PATTERN = r"^f[1-9][0-9]{0,3}$"


class FactKind(StrEnum):
    """What a fact is about."""

    SOURCE = "source"
    SINK = "sink"
    SANITISER = "sanitiser"
    PATH = "path"
    GUARD = "guard"
    CONTROL = "control"
    TYPE = "type"
    FRAMEWORK = "framework"
    LITERAL_SHAPE = "literal_shape"


# The vocabulary each kind's value is drawn from; ``None`` means the fact carries no value.
VALUES: Mapping[FactKind, frozenset[str] | None] = {
    FactKind.SOURCE: frozenset(SourceKind),
    FactKind.SINK: frozenset(SinkKind),
    FactKind.SANITISER: frozenset(SanitiserKind),
    FactKind.PATH: None,
    FactKind.GUARD: frozenset(GuardKind),
    FactKind.CONTROL: None,
    FactKind.TYPE: frozenset(TypeFact),
    FactKind.FRAMEWORK: frozenset(FrameworkContext),
    FactKind.LITERAL_SHAPE: frozenset(SkeletonClass),
}
# The numeric attributes each kind may carry.
ATTRIBUTES: Mapping[FactKind, frozenset[str]] = {
    FactKind.SOURCE: frozenset({"param_index"}),
    FactKind.SINK: frozenset(),
    FactKind.SANITISER: frozenset(),
    FactKind.PATH: frozenset({"path_length", "concat_count", "distinct_sinks"}),
    FactKind.GUARD: frozenset(),
    FactKind.CONTROL: frozenset({"branch_count", "loop_depth"}),
    FactKind.TYPE: frozenset(),
    FactKind.FRAMEWORK: frozenset(),
    FactKind.LITERAL_SHAPE: frozenset({"occurrences"}),
}
POSITIONED = frozenset({FactKind.SANITISER, FactKind.GUARD})


class AbstractionError(Exception):
    """A bundle that cannot be proven free of client text; the candidate is not prepared."""


class VocabularyVersionError(AbstractionError):
    """A stored bundle written under another vocabulary version; it is never reinterpreted."""


class Fact(KavachModel):
    """One vocabulary-bound statement about a candidate."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.SANITISED

    id: str = Field(pattern=FACT_ID_PATTERN)
    kind: FactKind
    value: str | None = None
    api: str | None = None
    position: PositionFact | None = None
    attributes: tuple[tuple[str, int], ...] = ()
    clamped: bool = False

    def attribute(self, name: str) -> int | None:
        """The value of one numeric attribute, or None."""
        return dict(self.attributes).get(name)


class FactBundle(KavachModel):
    """Every fact about one candidate, in extraction order."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.SANITISED

    version: int = VOCABULARY_VERSION
    cwe: tuple[int, ...] = ()
    language: Language = Language.UNKNOWN
    facts: tuple[Fact, ...] = ()
    truncated: bool = False

    @model_validator(mode="after")
    def _check_version_and_ids(self) -> Self:
        if self.version != VOCABULARY_VERSION:
            raise VocabularyVersionError(
                f"fact bundle vocabulary v{self.version} differs from the running "
                f"v{VOCABULARY_VERSION}; it is not reinterpreted"
            )
        ids = [fact.id for fact in self.facts]
        if ids != [f"f{n}" for n in range(1, len(ids) + 1)]:
            raise ValueError("fact identifiers must be f1, f2, ... in extraction order")
        return self

    def bundle_hash(self) -> str:
        """The sha256 of the bundle's canonical JSON; stable across processes."""
        return sha256_hex(canonical_json(self.model_dump(mode="json")))

    def fact(self, fact_id: str) -> Fact | None:
        """The fact with this identifier, or None."""
        return next((fact for fact in self.facts if fact.id == fact_id), None)


class FactIndex(KavachModel):
    """Where each fact of a bundle came from: raw, trusted side only, never rendered or sent."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    bundle_hash: str
    locations: tuple[tuple[str, Location], ...] = ()

    def location(self, fact_id: str) -> Location | None:
        """The location a fact was taken from, or None."""
        return dict(self.locations).get(fact_id)


def is_public_api(name: str, allowlist: PublicAllowlist | None) -> bool:
    """Whether ``name`` may be emitted verbatim: a builtin or a listed member of a listed package.

    A receiver that is a client variable (``cur.execute``) is not a package, so it never passes.
    """
    if allowlist is None or not name:
        return False
    head, _, member = name.rpartition(".")
    if not head:
        return allowlist.is_keyword_or_builtin(name)
    return allowlist.kind_of(head) is not None and member in allowlist.members_of(head)


def assert_closed_vocabulary(bundle: FactBundle, *, allowlist: PublicAllowlist | None) -> None:
    """Raise ``AbstractionError`` unless every value of ``bundle`` is inside its vocabulary.

    Values, positions, attribute names and API names are checked; numbers must lie in
    ``0..CLAMP``. The message names the fact and the field, never the offending value.
    """
    for fact in bundle.facts:
        allowed = VALUES[fact.kind]
        if (allowed is None) is not (fact.value is None):
            raise AbstractionError(f"{fact.id}: value presence is wrong for {fact.kind}")
        if allowed is not None and fact.value not in allowed:
            raise AbstractionError(f"{fact.id}: value outside the {fact.kind} vocabulary")
        if fact.position is not None and fact.kind not in POSITIONED:
            raise AbstractionError(f"{fact.id}: a {fact.kind} fact carries no position")
        if fact.api is not None:
            if fact.kind is not FactKind.SINK:
                raise AbstractionError(f"{fact.id}: only a sink fact carries an api")
            if fact.api not in API_FAMILIES and not is_public_api(fact.api, allowlist):
                raise AbstractionError(f"{fact.id}: api is neither public nor a family token")
        for name, number in fact.attributes:
            if name not in ATTRIBUTES[fact.kind] or name not in NUMERIC_ATTRIBUTES:
                raise AbstractionError(f"{fact.id}: attribute outside the {fact.kind} schema")
            if not 0 <= number <= CLAMP:
                raise AbstractionError(f"{fact.id}: attribute {name} is not clamped")
