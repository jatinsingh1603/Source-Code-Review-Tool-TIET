"""The closed L4 vocabularies (E27-01)."""

import re
from enum import StrEnum

import pytest

from codekavach.privacy.ir import vocab

ENUMS: list[type[StrEnum]] = [
    vocab.SourceKind,
    vocab.SinkKind,
    vocab.SanitiserKind,
    vocab.GuardKind,
    vocab.TypeFact,
    vocab.FrameworkContext,
    vocab.SkeletonClass,
    vocab.PositionFact,
]


def test_the_version_is_explicit() -> None:
    assert vocab.VOCABULARY_VERSION == 1


@pytest.mark.parametrize("enum", ENUMS, ids=lambda e: e.__name__)
def test_every_member_is_a_lower_case_word(enum: type[StrEnum]) -> None:
    for member in enum:
        assert re.fullmatch(r"[a-z][a-z_]*", member.value), member


@pytest.mark.parametrize(
    "enum",
    [vocab.SourceKind, vocab.SinkKind, vocab.GuardKind, vocab.TypeFact],
    ids=lambda e: e.__name__,
)
def test_open_ended_vocabularies_end_with_unknown(enum: type[StrEnum]) -> None:
    assert list(enum)[-1].value == "unknown"


def test_absence_has_its_own_member() -> None:
    assert vocab.SanitiserKind.NONE.value == "none"
    assert vocab.FrameworkContext.NONE.value == "none"
    assert vocab.SkeletonClass.OPAQUE.value == "opaque"


def test_family_tokens_and_the_clamp() -> None:
    assert "unknown" in vocab.API_FAMILIES
    assert {"db.execute", "proc.spawn", "fs.open"} <= vocab.API_FAMILIES
    assert vocab.CLAMP == 32
