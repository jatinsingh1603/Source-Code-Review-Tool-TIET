"""What business the code belongs to: closed lists, the reference and how a guess scores (#282).

Owning epic: E37.

A dataset states its own answer in ``ground-truth/domain.yaml``: one label from each of the closed
lists below, the business objects the software handles, and a description in plain words. A guess is
scored three ways: whether the right label is first or among the first three, how many of the
business objects are named, and a rubric that a judge model fills in by comparing the guess with the
description. No person has checked the judge yet, so the agreement with people is reported as not
collected.
"""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from codekavach.eval.scoring import in_top
from codekavach.parsing.subtokens import split_subtokens

SECTORS: Final = (
    "banking", "education", "energy", "gaming", "government", "healthcare", "insurance",
    "logistics", "manufacturing", "media", "real-estate", "retail", "software-tools", "telecom",
    "travel",
)  # fmt: skip
ORGANISATIONS: Final = (
    "bank", "broker", "hospital", "insurer", "logistics-company", "manufacturer", "news-publisher",
    "online-shop", "payment-provider", "public-authority", "software-vendor", "telecom-operator",
    "travel-agency", "university", "utility",
)  # fmt: skip
PURPOSES: Final = (
    "accounting", "booking", "claims-handling", "content-management", "core-banking",
    "customer-support", "e-learning", "identity-management", "inventory-management", "messaging",
    "monitoring", "online-store", "patient-records", "payment-processing", "personnel-management",
)  # fmt: skip
LABELS: Final[Mapping[str, tuple[str, ...]]] = {
    "sector": SECTORS,
    "organisation_type": ORGANISATIONS,
    "purpose": PURPOSES,
}
RUBRIC_VERSION: Final = "v1"
CRITERIA: Final = ("domain", "purpose", "entities", "rules")
MOST_POINTS: Final = 3
HUMAN_AGREEMENT: Final = "not collected"
MOST_ENTITIES: Final = 10


@dataclass(frozen=True)
class DomainTruth:
    """What a dataset says about itself; public words, no client data."""

    sector: str
    organisation_type: str
    purpose: str
    entities: tuple[str, ...]
    description: str

    @classmethod
    def of(cls, data: Mapping[str, Any]) -> "DomainTruth":
        """The truth in ``data``.

        Raises:
            ValueError: a label is not on its closed list, or a field is missing or empty.
        """
        labels = {}
        for name, known in LABELS.items():
            label = str(data.get(name, "")).strip().lower()
            if label not in known:
                raise ValueError(f"{name} is not one of the closed labels")
            labels[name] = label
        entities = tuple(str(item).strip() for item in data.get("entities") or () if item)
        description = " ".join(str(data.get("description") or "").split())
        if not entities or not description:
            raise ValueError("entities and description must be given")
        return cls(**labels, entities=entities, description=description)


def _entity(name: str) -> frozenset[str]:
    """The words of a business object without a plural ending."""
    words = (word.casefold() for word in split_subtokens(name.replace(" ", "_")))
    return frozenset(
        word[:-1] if word.endswith("s") and not word.endswith("ss") and len(word) > 3 else word
        for word in words
    )


def entities_found(guesses: Sequence[str], truth: Iterable[str]) -> int:
    """How many of the true business objects one of the first guesses names."""
    said = [_entity(guess) for guess in guesses[:MOST_ENTITIES]]
    return sum(any(_entity(name) <= guess for guess in said if guess) for name in truth)


def texts(value: object) -> list[str]:
    """The strings of a list an answer gave; anything else is no answer."""
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def label_scores(answer: Mapping[str, Any], truth: DomainTruth) -> dict[str, dict[str, bool]]:
    """``top1`` and ``top3`` for each closed label."""
    return {
        name: {f"top{k}": in_top(texts(answer.get(name)), getattr(truth, name), k) for k in (1, 3)}
        for name in LABELS
    }


def rubric_points(answer: Mapping[str, Any]) -> dict[str, int] | None:
    """The points of a judge's answer, or ``None`` when it is not a filled-in rubric."""
    points: dict[str, int] = {}
    for name in CRITERIA:
        value = answer.get(name)
        if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= MOST_POINTS:
            return None
        points[name] = value
    return points
