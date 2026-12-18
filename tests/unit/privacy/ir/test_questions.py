"""The closed L4 question set (E27-02)."""

import re
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from codekavach.core.models import Language
from codekavach.privacy.ir.questions import (
    QUESTION_SET_VERSION,
    TEMPLATES,
    QuestionFamily,
    QuestionTemplate,
    allowed_words,
    assert_closed_question,
    family_of,
    render_l4_text,
    render_question,
    select_question,
)
from codekavach.privacy.ir.schema import AbstractionError, Fact, FactBundle, FactKind
from codekavach.privacy.ir.vocab import (
    GuardKind,
    PositionFact,
    SanitiserKind,
    SinkKind,
    SkeletonClass,
    SourceKind,
    TypeFact,
)
from tests.unit.privacy.ir.test_render import BUNDLE


def bundle(*cwe: int, facts: tuple[Fact, ...] = ()) -> FactBundle:
    return FactBundle(cwe=cwe, language=Language.PYTHON, facts=facts)


@pytest.mark.parametrize(
    ("cwe", "family"),
    [
        ((89,), QuestionFamily.INJECTION),
        ((78,), QuestionFamily.INJECTION),
        ((22,), QuestionFamily.TRAVERSAL_SSRF),
        ((918,), QuestionFamily.TRAVERSAL_SSRF),
        ((502,), QuestionFamily.DESERIALISATION),
        ((639,), QuestionFamily.AUTHORISATION),
        ((327,), QuestionFamily.CRYPTO),
        ((1004,), QuestionFamily.GENERIC),
        ((), QuestionFamily.GENERIC),
        ((1004, 79), QuestionFamily.INJECTION),
    ],
)
def test_the_family_follows_the_first_covered_cwe(
    cwe: tuple[int, ...], family: QuestionFamily
) -> None:
    assert family_of(bundle(*cwe)) is family
    assert select_question(bundle(*cwe)).family is family


def test_every_family_has_one_template() -> None:
    assert set(TEMPLATES) == set(QuestionFamily)


def test_the_worked_example() -> None:
    text = render_question(BUNDLE)
    assert text.startswith("A value of kind http_param reaches a sink of kind sql_execute")
    assert "using the API sqlite3.connect after 3 steps and 2 string concatenations" in text
    assert "the sanitisers observed on the path are none" in text
    assert "the guards observed are authentication_check(after_source)" in text


def test_the_payload_text_ends_with_the_question_set_and_question() -> None:
    lines = render_l4_text(BUNDLE).splitlines()
    assert lines[0] == "# codekavach abstract facts v1"
    assert lines[-2] == f"question set: v{QUESTION_SET_VERSION} injection vocabulary=v1"
    assert lines[-1].startswith("question: A value of kind http_param")


def test_an_unsupported_question_set_is_refused() -> None:
    with pytest.raises(AbstractionError):
        render_l4_text(BUNDLE, question_set_version=QUESTION_SET_VERSION + 1)


@pytest.mark.parametrize("word", ["premium_accounts", "alice", "SELECT", "owner_id"])
def test_a_word_outside_the_closed_set_is_refused(word: str) -> None:
    template = TEMPLATES[QuestionFamily.INJECTION]
    with pytest.raises(AbstractionError):
        assert_closed_question(f"A value of kind {word} reaches", template, BUNDLE)


def test_an_api_is_allowed_only_when_the_bundle_names_it() -> None:
    template = TEMPLATES[QuestionFamily.GENERIC]
    assert "sqlite3.connect" in allowed_words(template, BUNDLE)
    assert "sqlite3.connect" not in allowed_words(template, bundle(89))


def _every_member_bundle() -> list[FactBundle]:
    bundles = []
    for source, sink, sanitiser, guard, skeleton, type_ in zip(
        list(SourceKind),
        list(SinkKind),
        list(SanitiserKind) * 2,
        list(GuardKind) * 2,
        list(SkeletonClass) * 2,
        list(TypeFact) * 2,
        strict=False,
    ):
        bundles.append(
            bundle(
                89,
                facts=(
                    Fact(id="f1", kind=FactKind.SOURCE, value=source.value),
                    Fact(id="f2", kind=FactKind.SINK, value=sink.value, api="os.system"),
                    Fact(id="f3", kind=FactKind.SANITISER, value=sanitiser.value),
                    Fact(
                        id="f4",
                        kind=FactKind.GUARD,
                        value=guard.value,
                        position=PositionFact.BEFORE_SINK,
                    ),
                    Fact(id="f5", kind=FactKind.LITERAL_SHAPE, value=skeleton.value),
                    Fact(id="f6", kind=FactKind.TYPE, value=type_.value),
                ),
            )
        )
    return bundles


@pytest.mark.parametrize("family", list(QuestionFamily))
def test_every_template_renders_closed_with_every_member(family: QuestionFamily) -> None:
    template = TEMPLATES[family]
    for each in _every_member_bundle():
        text = render_question(each, template)
        assert "{" not in text


_FACT_VALUES: dict[FactKind, list[Any]] = {
    FactKind.SOURCE: list(SourceKind),
    FactKind.SINK: list(SinkKind),
    FactKind.SANITISER: list(SanitiserKind),
    FactKind.GUARD: list(GuardKind),
    FactKind.LITERAL_SHAPE: list(SkeletonClass),
    FactKind.TYPE: list(TypeFact),
}


@st.composite
def bundles(draw: st.DrawFn) -> FactBundle:
    kinds = draw(st.lists(st.sampled_from(list(_FACT_VALUES)), min_size=0, max_size=8))
    facts = []
    for number, kind in enumerate(kinds, start=1):
        value = draw(st.sampled_from(_FACT_VALUES[kind])).value
        api = draw(st.sampled_from([None, "subprocess.run", "pickle.loads"]))
        facts.append(
            Fact(
                id=f"f{number}",
                kind=kind,
                value=value,
                api=api if kind is FactKind.SINK else None,
            )
        )
    cwe = draw(st.lists(st.sampled_from([22, 78, 89, 327, 502, 639, 918, 1004]), max_size=2))
    return bundle(*cwe, facts=tuple(facts))


@settings(max_examples=150, deadline=None)
@given(bundles())
def test_a_rendered_question_holds_no_free_string(generated: FactBundle) -> None:
    template: QuestionTemplate = select_question(generated)
    text = render_question(generated, template)
    allowed = allowed_words(template, generated)
    for word in re.findall(r"[A-Za-z_][A-Za-z0-9_.$()-]{3,}", text):
        stripped = word.rstrip(",;.?")
        assert stripped in allowed or all(part in allowed for part in stripped.split("("))
