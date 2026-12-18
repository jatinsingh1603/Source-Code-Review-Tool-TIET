"""The canonical L4 rendering and the L4 payload (E27-01).

Owning epic: E27.

``render_facts`` turns a ``FactBundle`` into the text a model receives: a version header, one
candidate line and one line per fact, sorted by fact number, keys in a fixed order. The same
bundle renders byte-identically in every process, which invariant I5 and the verdict cache need.
``in_grammar`` is the strict check every rendered line must pass: its value positions accept
vocabulary members, integers and API names only, so a grammar test can prove the text is free.
"""

import re
from typing import Final

from codekavach.core.models import Candidate, PayloadFacts, PrivacyLevel, SanitisedPayload
from codekavach.core.models.text import SanitisedText
from codekavach.privacy.ir.schema import AbstractionError, Fact, FactBundle, FactKind
from codekavach.privacy.ir.vocab import (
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
from codekavach.privacy.policy.decision import PolicyDecision

HEADER: Final = f"# codekavach abstract facts v{VOCABULARY_VERSION}"
STRATEGY: Final = "abstract_facts"


_VALUES: Final = frozenset(
    member.value
    for enum in (
        SourceKind,
        SinkKind,
        SanitiserKind,
        GuardKind,
        TypeFact,
        FrameworkContext,
        SkeletonClass,
    )
    for member in enum
)
_KINDS: Final = frozenset(kind.value for kind in FactKind)
_POSITIONS: Final = frozenset(f"position={member.value}" for member in PositionFact)
_FACT_ID: Final = re.compile(r"f\d{1,4}")
_API: Final = re.compile(r"api=[A-Za-z_$][\w$]{0,63}(?:\.[A-Za-z_$][\w$]{0,63}){0,4}")
_NUMBER: Final = re.compile(r"\d{1,2}")
_CANDIDATE: Final = re.compile(
    r"candidate: (?:cwe-none|cwe-\d{1,5}(?:,cwe-\d{1,5})*) language=[a-z][a-z0-9_+-]{0,23}"
)


def _attributes_in_grammar(tokens: list[str]) -> bool:
    last = -1
    for token in tokens:
        name, _, number = token.partition("=")
        if name not in NUMERIC_ATTRIBUTES or not _NUMBER.fullmatch(number):
            return False
        index = NUMERIC_ATTRIBUTES.index(name)
        if index <= last:
            return False
        last = index
    return True


def _fact_line_in_grammar(tokens: list[str]) -> bool:
    if len(tokens) < 2 or not _FACT_ID.fullmatch(tokens[0]) or tokens[1] not in _KINDS:
        return False
    rest = tokens[2:]
    if rest and rest[-1] == "clamped=yes":
        rest = rest[:-1]
    if rest and rest[0] in _VALUES:
        rest = rest[1:]
    if rest and _API.fullmatch(rest[0]):
        rest = rest[1:]
    if rest and rest[0] in _POSITIONS:
        rest = rest[1:]
    return _attributes_in_grammar(rest)


def in_grammar(line: str) -> bool:
    """Whether ``line`` is a well-formed line of the L4 rendering.

    The check is by token, never by one large pattern: every value position accepts vocabulary
    members, bounded integers and API names only, in the fixed key order of ``render_facts``.
    """
    if line in (HEADER, "truncated: yes"):
        return True
    if line.startswith("candidate: "):
        return _CANDIDATE.fullmatch(line) is not None
    return _fact_line_in_grammar(line.split(" "))


def _fact_line(fact: Fact) -> str:
    parts = [fact.id, fact.kind.value]
    if fact.value is not None:
        parts.append(fact.value)
    if fact.api is not None:
        parts.append(f"api={fact.api}")
    if fact.position is not None:
        parts.append(f"position={fact.position.value}")
    attributes = dict(fact.attributes)
    parts.extend(f"{name}={attributes[name]}" for name in NUMERIC_ATTRIBUTES if name in attributes)
    if fact.clamped:
        parts.append("clamped=yes")
    return " ".join(parts)


def render_facts(bundle: FactBundle) -> str:
    """The canonical, line-oriented text of ``bundle``; raises if a line breaks the grammar."""
    cwe = ",".join(f"cwe-{number}" for number in bundle.cwe) or "cwe-none"
    lines = [HEADER, f"candidate: {cwe} language={bundle.language.value}"]
    ordered = sorted(bundle.facts, key=lambda fact: int(fact.id[1:]))
    lines.extend(_fact_line(fact) for fact in ordered)
    if bundle.truncated:
        lines.append("truncated: yes")
    for line in lines:
        if not in_grammar(line):
            raise AbstractionError("a rendered fact line is outside the L4 grammar")
    return "\n".join(lines) + "\n"


def build_l4_payload(
    bundle: FactBundle,
    candidate: Candidate,
    decision: PolicyDecision,
    *,
    rule: str = "custom-rule",
) -> SanitisedPayload:
    """The L4 payload of ``candidate``: rendered facts, no slice and no code lines.

    ``rule`` is the prompt-safe rule name (``prompt_rule`` of the prepare stage). A decision that
    is not L4, or that withholds the candidate, is refused rather than rendered.
    """
    if decision.never_send:
        raise AbstractionError("a never-send candidate has no payload at any level")
    if decision.level is not PrivacyLevel.L4:
        raise AbstractionError("an L4 payload is built only for an L4 decision")
    sink = next((fact.value for fact in bundle.facts if fact.kind is FactKind.SINK), None)
    return SanitisedPayload.build(
        candidate_id=candidate.id,
        slice_id=None,
        text=SanitisedText(render_facts(bundle)),
        level=PrivacyLevel.L4,
        facts=PayloadFacts(
            rule=rule,
            cwe=tuple(candidate.cwe),
            sink_family=sink if sink not in (None, SinkKind.UNKNOWN.value) else None,
            strategy=STRATEGY,
        ),
    )
