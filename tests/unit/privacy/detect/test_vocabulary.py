"""The coarse classes of placeholder labels: complete, and silent about vendor and country."""

import pytest

from codekavach.core.models import PlaceholderKind
from codekavach.privacy.detect.vocabulary import (
    COARSE_LABELS,
    LABELS,
    VOCABULARY,
    UnknownSubtype,
    coarse_label,
    is_coarse,
)

CLASSES = {
    PlaceholderKind.SECRET: {"key", "token", "password", "connection", "private_key"},
    PlaceholderKind.PII: {"contact", "person", "identifier", "network", "date"},
    PlaceholderKind.TERM: {"domain"},
}


@pytest.mark.parametrize("kind", list(PlaceholderKind))
def test_every_subtype_has_one_of_the_fixed_classes(kind: PlaceholderKind) -> None:
    """A new subtype without a class fails here."""
    assert set(COARSE_LABELS[kind]) == set(VOCABULARY[kind])
    assert set(COARSE_LABELS[kind].values()) == CLASSES[kind]
    assert LABELS[kind] == VOCABULARY[kind] | CLASSES[kind]


def test_no_class_but_the_one_for_terms_is_also_an_exact_type() -> None:
    """Otherwise the guard could not tell an exact label from a coarse one."""
    for kind in (PlaceholderKind.SECRET, PlaceholderKind.PII):
        assert not CLASSES[kind] & VOCABULARY[kind]
        assert all(is_coarse(kind, label) for label in CLASSES[kind])
        assert not any(is_coarse(kind, subtype) for subtype in VOCABULARY[kind])


def test_an_unknown_subtype_has_no_class_and_is_not_quoted() -> None:
    with pytest.raises(UnknownSubtype) as caught:
        coarse_label(PlaceholderKind.PII, "zebra_customer")
    assert "zebra" not in str(caught.value)
