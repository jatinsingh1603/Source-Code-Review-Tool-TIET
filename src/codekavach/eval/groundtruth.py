"""Ground truth of an evaluation corpus, and the data-hygiene helpers that keep a metric honest.

Owning epic: E36.

A ``GroundTruthItem`` is one labelled location: a file, an optional line region, an optional CWE
and a label of ``vulnerable`` or ``safe``. Paired corpora (a vulnerable revision and its fix) share
a ``pair_id``. ``GroundTruthSet`` holds the items in a deterministic order (dataset, path, first
line, id) and offers the three hygiene operations that a recall figure needs before it means
anything:

* ``deduplicate``: items whose labelled code is the same after whitespace and comments are
  normalised are one item, kept at its first occurrence in that order;
* ``split_by_project``: no project (the first path segment) appears on two sides of a split;
* ``split_by_time``: items collected after a model's training cutoff go to the second set.

``audit_labels`` draws a deterministic sample for a person to check by hand and reads the
reviewed file back; a sample nobody has reviewed reports ``accuracy = None``, never an assumed
1.0. Ground truth never reaches a prompt: nothing here is imported by ``codekavach.llm``.
"""

import hashlib
import json
import random
import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import date
from pathlib import Path
from typing import ClassVar, Final, Literal

from pydantic import Field

from codekavach.core.log import get_logger
from codekavach.core.models import Language
from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.location import CodeRegion
from codekavach.core.models.paths import RepoPath
from codekavach.core.models.taxonomy import CweId

_log = get_logger(__name__)

AUDIT_FILE: Final = "label-audit.jsonl"
MAX_METADATA: Final = 16
_LINE_COMMENT: Final = re.compile(r"(#|//).*$", re.MULTILINE)
_BLOCK_COMMENT: Final = re.compile(r"/\*.*?\*/", re.DOTALL)
_SPACE: Final = re.compile(r"\s+")

Label = Literal["vulnerable", "safe"]


class GroundTruthError(ValueError):
    """The ground truth is malformed, or a hygiene operation was asked for something impossible."""


class GroundTruthItem(KavachModel):
    """One labelled location of a corpus."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    id: str = Field(min_length=1, max_length=128)
    dataset: str = Field(min_length=1, max_length=64)
    path: RepoPath
    region: CodeRegion | None = None
    cwe: CweId | None = None
    label: Label
    pair_id: str | None = Field(default=None, max_length=128)
    language: Language
    collected: date | None = None
    metadata: Mapping[str, str] = Field(default_factory=dict, max_length=MAX_METADATA)

    @property
    def project(self) -> str:
        """The first path segment: the unit a project split keeps together."""
        return self.path.split("/", 1)[0]

    @property
    def sort_key(self) -> tuple[str, str, int, str]:
        """Dataset, path, first line and id: the order every set keeps."""
        line = 0 if self.region is None else self.region.start_line
        return (self.dataset, self.path, line, self.id)


class DedupReport(KavachModel):
    """What ``deduplicate`` removed: counts and ids, never code."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    kept: int = Field(ge=0)
    removed: tuple[str, ...] = ()
    unreadable: tuple[str, ...] = ()


class LabelAudit(KavachModel):
    """A hand-checked sample of labels; ``accuracy`` is ``None`` until someone has reviewed it."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    sampled: int = Field(ge=0)
    reviewed: int = Field(ge=0)
    correct: int = Field(ge=0)
    path: Path

    @property
    def accuracy(self) -> float | None:
        """Correct over reviewed rows, or ``None`` when no row has been reviewed."""
        return None if self.reviewed == 0 else round(self.correct / self.reviewed, 4)


def normalised_body(text: str) -> str:
    """``text`` with comments removed and every run of whitespace made one space."""
    without = _LINE_COMMENT.sub("", _BLOCK_COMMENT.sub("", text))
    return _SPACE.sub(" ", without).strip()


def _body_hash(text: str) -> str:
    return hashlib.sha256(normalised_body(text).encode("utf-8")).hexdigest()


class GroundTruthSet:
    """The labelled items of one corpus, in a deterministic order."""

    __slots__ = ("_items",)

    def __init__(self, items: Iterable[GroundTruthItem]) -> None:
        ordered = sorted(items, key=lambda item: item.sort_key)
        seen: set[tuple[str, str]] = set()
        for item in ordered:
            key = (item.dataset, item.id)
            if key in seen:
                raise GroundTruthError(f"duplicate ground-truth id {item.id!r} in {item.dataset!r}")
            seen.add(key)
        self._items = tuple(ordered)

    def __repr__(self) -> str:
        return f"GroundTruthSet(items={len(self._items)})"

    def __len__(self) -> int:
        return len(self._items)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, GroundTruthSet) and other._items == self._items

    def __hash__(self) -> int:
        return hash(self._items)

    @property
    def items(self) -> tuple[GroundTruthItem, ...]:
        """Every item, in the deterministic order."""
        return self._items

    @property
    def by_path(self) -> Mapping[str, tuple[GroundTruthItem, ...]]:
        """The items of each file."""
        grouped: dict[str, list[GroundTruthItem]] = {}
        for item in self._items:
            grouped.setdefault(item.path, []).append(item)
        return {path: tuple(found) for path, found in grouped.items()}

    def pairs(self) -> tuple[tuple[GroundTruthItem, GroundTruthItem], ...]:
        """``(vulnerable, safe)`` items that share a ``pair_id``; an incomplete pair is left out."""
        grouped: dict[str, dict[str, GroundTruthItem]] = {}
        for item in self._items:
            if item.pair_id is not None:
                grouped.setdefault(item.pair_id, {}).setdefault(item.label, item)
        return tuple(
            (sides["vulnerable"], sides["safe"])
            for _, sides in sorted(grouped.items())
            if "vulnerable" in sides and "safe" in sides
        )

    def counts_by_cwe(self) -> Mapping[int | None, int]:
        """How many vulnerable items each CWE has; ``None`` counts items with no CWE."""
        return dict(Counter(item.cwe for item in self._items if item.label == "vulnerable"))

    def save_jsonl(self, path: Path) -> None:
        """Write one item per line, in order."""
        lines = (item.model_dump_json() for item in self._items)
        path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")

    @classmethod
    def load_jsonl(cls, path: Path) -> "GroundTruthSet":
        """Read what ``save_jsonl`` wrote; a malformed line is refused with its number."""
        items = []
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if not line.strip():
                continue
            try:
                items.append(GroundTruthItem.model_validate_json(line))
            except ValueError as error:
                raise GroundTruthError(
                    f"{path.name} line {number} is not a ground-truth item"
                ) from error
        return cls(items)

    def deduplicate(
        self,
        *,
        on: Literal["content", "function_body"],
        read: Callable[[GroundTruthItem], str | None],
    ) -> tuple["GroundTruthSet", DedupReport]:
        """Drop items whose normalised code is already labelled by an earlier item.

        ``content`` hashes the whole file; ``function_body`` hashes the labelled region. ``read``
        returns that text for an item, or ``None`` when it cannot be read; such an item is kept
        and listed as unreadable, because dropping it would bias the set without evidence.
        """
        seen: set[tuple[str, str]] = set()
        kept: list[GroundTruthItem] = []
        removed: list[str] = []
        unreadable: list[str] = []
        for item in self._items:
            if on == "function_body" and item.region is None:
                kept.append(item)
                continue
            text = read(item)
            if text is None:
                unreadable.append(item.id)
                kept.append(item)
                continue
            key = (item.label, _body_hash(text))
            if key in seen:
                removed.append(item.id)
                continue
            seen.add(key)
            kept.append(item)
        report = DedupReport(kept=len(kept), removed=tuple(removed), unreadable=tuple(unreadable))
        _log.debug("ground_truth_deduplicated", kept=report.kept, removed=len(removed))
        return GroundTruthSet(kept), report

    def split_by_project(self, *, ratios: Sequence[float]) -> tuple["GroundTruthSet", ...]:
        """Split by project so no project is on two sides; sizes follow ``ratios`` greedily.

        Projects are assigned in sorted order to the split furthest below its target share, so the
        result is deterministic and a project is never cut.
        """
        if not ratios or any(ratio <= 0 for ratio in ratios):
            raise GroundTruthError("split ratios must be positive")
        total_ratio = float(sum(ratios))
        projects: dict[str, list[GroundTruthItem]] = {}
        for item in self._items:
            projects.setdefault(item.project, []).append(item)
        sides: list[list[GroundTruthItem]] = [[] for _ in ratios]
        size = max(len(self._items), 1)
        for _, members in sorted(projects.items()):
            deficits = [
                ratio / total_ratio - len(side) / size
                for ratio, side in zip(ratios, sides, strict=True)
            ]
            sides[deficits.index(max(deficits))].extend(members)
        return tuple(GroundTruthSet(side) for side in sides)

    def split_by_time(
        self, cutoff: date, *, collected_until: date | None = None
    ) -> tuple["GroundTruthSet", "GroundTruthSet"]:
        """``(on or before cutoff, after cutoff)``; an undated item falls back to the corpus date.

        An item with neither date cannot be placed and is refused rather than guessed.
        """
        before: list[GroundTruthItem] = []
        after: list[GroundTruthItem] = []
        for item in self._items:
            when = item.collected or collected_until
            if when is None:
                raise GroundTruthError(f"item {item.id!r} has no date and the corpus has none")
            (after if when > cutoff else before).append(item)
        return GroundTruthSet(before), GroundTruthSet(after)


def audit_labels(
    truth: GroundTruthSet, *, directory: Path, sample: int = 50, seed: int = 0
) -> LabelAudit:
    """Write (once) and read back a deterministic sample of labels for a person to check.

    The file ``label-audit.jsonl`` holds one row per sampled item with empty ``verdict`` and
    ``reviewer`` fields. An existing file is never overwritten, so a reviewer's work survives a
    rerun. A row counts as reviewed when ``verdict`` is ``correct`` or ``wrong`` and ``reviewer``
    is not empty.
    """
    if sample < 1:
        raise GroundTruthError("the audit sample must hold at least one item")
    path = directory / AUDIT_FILE
    if not path.exists():
        rng = random.Random(seed)  # noqa: S311 - a reproducible audit sample, not a secret
        chosen = sorted(rng.sample(range(len(truth)), min(sample, len(truth))))
        rows = []
        for index in chosen:
            item = truth.items[index]
            rows.append(
                {
                    "id": item.id,
                    "dataset": item.dataset,
                    "path": item.path,
                    "region": None if item.region is None else item.region.model_dump(),
                    "cwe": item.cwe,
                    "label": item.label,
                    "verdict": "",
                    "reviewer": "",
                }
            )
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    sampled = reviewed = correct = 0
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as error:
            raise GroundTruthError(f"{AUDIT_FILE} line {number} is not JSON") from error
        sampled += 1
        verdict = row.get("verdict") if isinstance(row, dict) else None
        reviewer = row.get("reviewer") if isinstance(row, dict) else None
        if verdict in ("correct", "wrong") and isinstance(reviewer, str) and reviewer.strip():
            reviewed += 1
            correct += verdict == "correct"
    return LabelAudit(sampled=sampled, reviewed=reviewed, correct=correct, path=path)
