"""The closed set of L4 questions and the text an L4 payload carries (E27-02).

Owning epic: E27.

An L4 payload is a fact bundle and one question about it. The question is chosen by the CWE family
of the candidate from a small, fixed set, and its blanks are filled with vocabulary members and
clamped integers only, so the question can say nothing the bundle does not already say. A free
question over facts would invite a caller to smuggle context into it, which is how a strict level
erodes; the set is therefore closed, versioned (``QUESTION_SET_VERSION``, pinned by
``privacy.ir.question_set_version``) and checked token by token before it leaves
(``assert_closed_question``).

The injection family covers CWE-89, 78, 79, 90, 643 and 917; traversal and SSRF cover CWE-22, 23,
36, 73 and 918; deserialisation CWE-502; authorisation CWE-862, 863 and 639, where the level costs
the most because the resource vocabulary is exactly what is gone; crypto CWE-327, 328, 326 and
916. Any other CWE gets the generic question, which asks only about reachability and the observed
sanitisers.
"""

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from codekavach.privacy.ir.render import render_facts
from codekavach.privacy.ir.schema import AbstractionError, Fact, FactBundle, FactKind
from codekavach.privacy.ir.vocab import (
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

QUESTION_SET_VERSION: Final = 1
SUPPORTED_QUESTION_SETS: Final = frozenset({QUESTION_SET_VERSION})


class QuestionFamily(StrEnum):
    """The CWE families the question set covers."""

    INJECTION = "injection"
    TRAVERSAL_SSRF = "traversal_ssrf"
    DESERIALISATION = "deserialisation"
    AUTHORISATION = "authorisation"
    CRYPTO = "crypto"
    GENERIC = "generic"


_FAMILY_OF: Final[dict[int, QuestionFamily]] = {
    **dict.fromkeys((89, 78, 79, 90, 643, 917), QuestionFamily.INJECTION),
    **dict.fromkeys((22, 23, 36, 73, 918), QuestionFamily.TRAVERSAL_SSRF),
    502: QuestionFamily.DESERIALISATION,
    **dict.fromkeys((862, 863, 639), QuestionFamily.AUTHORISATION),
    **dict.fromkeys((327, 328, 326, 916), QuestionFamily.CRYPTO),
}


@dataclass(frozen=True, slots=True)
class QuestionTemplate:
    """One question of the set: its family and its text with named blanks."""

    family: QuestionFamily
    text: str

    def static_words(self) -> frozenset[str]:
        """The words of the template outside its blanks."""
        return frozenset(_words(_BLANK.sub(" ", self.text)))


_BLANK: Final = re.compile(r"\{[a-z_]+\}")
_WORD: Final = re.compile(r"[A-Za-z0-9_.$-]+")

TEMPLATES: Final[dict[QuestionFamily, QuestionTemplate]] = {
    QuestionFamily.INJECTION: QuestionTemplate(
        QuestionFamily.INJECTION,
        "A value of kind {source} reaches a sink of kind {sink} using the API {api} after "
        "{path_length} steps and {concat_count} string concatenations; the statement built has "
        "skeleton class {skeleton}; the sanitisers observed on the path are {sanitisers}; the "
        "guards observed are {guards}. Is this exploitable as written, which CWE applies, and "
        "what is the fix pattern?",
    ),
    QuestionFamily.TRAVERSAL_SSRF: QuestionTemplate(
        QuestionFamily.TRAVERSAL_SSRF,
        "A value of kind {source} reaches a sink of kind {sink} using the API {api} after "
        "{path_length} steps; the strings on the path have skeleton class {skeleton}; the "
        "sanitisers observed on the path are {sanitisers}; the guards observed are {guards}. Can "
        "the value choose a file or a destination outside the intended set, which CWE applies, "
        "and what is the fix pattern?",
    ),
    QuestionFamily.DESERIALISATION: QuestionTemplate(
        QuestionFamily.DESERIALISATION,
        "A value of kind {source} reaches a deserialiser of kind {sink} using the API {api} after "
        "{path_length} steps; the sanitisers observed on the path are {sanitisers}; the guards "
        "observed are {guards}. Is the source trusted enough for this deserialiser, which CWE "
        "applies, and what is the fix pattern?",
    ),
    QuestionFamily.AUTHORISATION: QuestionTemplate(
        QuestionFamily.AUTHORISATION,
        "An operation of kind {sink} using the API {api} is reached from a value of kind {source} "
        "in the context {framework}; the guards observed are {guards}. Are these guard kinds "
        "sufficient for an operation on a resource chosen by that value, which CWE applies, and "
        "what is the fix pattern?",
    ),
    QuestionFamily.CRYPTO: QuestionTemplate(
        QuestionFamily.CRYPTO,
        "A cryptographic operation of kind {sink} uses the API {api}; the values reaching it have "
        "types {types} and come from a value of kind {source}. Is the operation weak or misused "
        "as written, which CWE applies, and what is the fix pattern?",
    ),
    QuestionFamily.GENERIC: QuestionTemplate(
        QuestionFamily.GENERIC,
        "A value of kind {source} reaches a sink of kind {sink} using the API {api} after "
        "{path_length} steps; the sanitisers observed on the path are {sanitisers}. Is the sink "
        "reachable with attacker-influenced data, and are the observed sanitisers sufficient for "
        "it?",
    ),
}

QUESTION_HEADER: Final = "question set"
QUESTION_LINE: Final = "question"


def _words(text: str) -> list[str]:
    return _WORD.findall(text)


def family_of(bundle: FactBundle) -> QuestionFamily:
    """The family of the first CWE of ``bundle`` the set covers; ``generic`` if none is covered."""
    for number in bundle.cwe:
        family = _FAMILY_OF.get(int(number))
        if family is not None:
            return family
    return QuestionFamily.GENERIC


def select_question(bundle: FactBundle) -> QuestionTemplate:
    """The question to ask about ``bundle``; the generic question when its family has none."""
    return TEMPLATES[family_of(bundle)]


def _values(bundle: FactBundle, kind: FactKind) -> list[Fact]:
    return [fact for fact in bundle.facts if fact.kind is kind]


def _first(bundle: FactBundle, kind: FactKind, default: str) -> str:
    facts = _values(bundle, kind)
    return facts[0].value if facts and facts[0].value else default


def _joined(items: list[str]) -> str:
    unique = list(dict.fromkeys(items))
    return ", ".join(unique) if unique else "none"


def _guard(fact: Fact) -> str:
    value = fact.value or GuardKind.UNKNOWN.value
    return f"{value}({fact.position.value})" if fact.position is not None else value


def _substitutions(bundle: FactBundle) -> dict[str, str]:
    sinks = _values(bundle, FactKind.SINK)
    paths = _values(bundle, FactKind.PATH)
    path = paths[0] if paths else None
    api = next((fact.api for fact in sinks if fact.api), None)
    sanitisers = [
        fact.value
        for fact in _values(bundle, FactKind.SANITISER)
        if fact.value and fact.value != SanitiserKind.NONE.value
    ]
    return {
        "source": _first(bundle, FactKind.SOURCE, SourceKind.UNKNOWN.value),
        "sink": _first(bundle, FactKind.SINK, SinkKind.UNKNOWN.value),
        "api": api or "none",
        "path_length": str(path.attribute("path_length") or 0) if path else "0",
        "concat_count": str(path.attribute("concat_count") or 0) if path else "0",
        "skeleton": _first(bundle, FactKind.LITERAL_SHAPE, "none"),
        "sanitisers": _joined(sanitisers),
        "guards": _joined([_guard(fact) for fact in _values(bundle, FactKind.GUARD)]),
        "framework": _first(bundle, FactKind.FRAMEWORK, FrameworkContext.NONE.value),
        "types": _joined([fact.value for fact in _values(bundle, FactKind.TYPE) if fact.value]),
    }


def render_question(bundle: FactBundle, template: QuestionTemplate | None = None) -> str:
    """The question of ``template`` (default: the selected one) filled from ``bundle``.

    Raises:
        AbstractionError: the filled question holds a word outside the closed set.
    """
    chosen = template or select_question(bundle)
    values = _substitutions(bundle)
    text = _BLANK.sub(lambda match: values[match.group(0)[1:-1]], chosen.text)
    assert_closed_question(text, chosen, bundle)
    return text


_VOCABULARY: Final = frozenset(
    member.value
    for enum in (
        SourceKind,
        SinkKind,
        SanitiserKind,
        GuardKind,
        TypeFact,
        FrameworkContext,
        SkeletonClass,
        PositionFact,
    )
    for member in enum
)
_INTEGER: Final = re.compile(r"\d{1,2}")


def allowed_words(template: QuestionTemplate, bundle: FactBundle) -> frozenset[str]:
    """Every word a filled ``template`` may contain: its own text, the vocabularies, the APIs."""
    apis = {fact.api for fact in bundle.facts if fact.api}
    guards = {f"{guard}({position})" for guard in GuardKind for position in PositionFact}
    return template.static_words() | _VOCABULARY | apis | guards


def assert_closed_question(text: str, template: QuestionTemplate, bundle: FactBundle) -> None:
    """Fail closed when ``text`` holds a word that is not template, vocabulary, integer or API.

    Raises:
        AbstractionError: a word of ``text`` is outside the closed set; the word is not repeated.
    """
    allowed = allowed_words(template, bundle)
    for token in text.split():
        word = token.rstrip(",;.?")
        if word in allowed or _INTEGER.fullmatch(word):
            continue
        if all(part in allowed or _INTEGER.fullmatch(part) for part in _words(word)):
            continue
        raise AbstractionError("an L4 question holds a word outside the closed set")


def render_l4_text(bundle: FactBundle, *, question_set_version: int = QUESTION_SET_VERSION) -> str:
    """The whole text of an L4 payload: the rendered facts, then the question set and question.

    Raises:
        AbstractionError: the question set version is not supported, or a line is outside the
            grammar or the closed set.
    """
    if question_set_version not in SUPPORTED_QUESTION_SETS:
        raise AbstractionError("the L4 question set version is not supported")
    template = select_question(bundle)
    question = render_question(bundle, template)
    return (
        render_facts(bundle)
        + f"{QUESTION_HEADER}: v{question_set_version} {template.family.value}"
        + f" vocabulary=v{VOCABULARY_VERSION}\n"
        + f"{QUESTION_LINE}: {question}\n"
    )
