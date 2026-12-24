"""Every planted secret and personal-data canary is detected, measured per placement class.

Issue E28-02. Detection is measured on the materialised corpus with the detectors a default scan
registers, before any pseudonymisation: a canary counts as detected when a detected span overlaps
its line (the manifest's template line, shifted past any multi-line value written above
it). Recall per placement class is recorded in ``tests/golden/privacy/canary_detection.json``
and a class whose recall falls below the recorded figure fails with the class named, never the
value. Raise the record with ``CODEKAVACH_UPDATE_GOLDEN=1`` once a detector improves.
"""

import json
import os
from collections import defaultdict
from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.core.models import RawCode
from codekavach.ingest.langdetect import detect_language
from codekavach.privacy.detect.build import build_detectors
from codekavach.privacy.detect.runner import detect_all
from tests.support.canary import (
    Canary,
    load_canaries,
    materialise,
    materialised_line,
    materialised_path,
)

BASELINE = Path(__file__).resolve().parents[1] / "golden" / "privacy" / "canary_detection.json"
DETECTED_KINDS = frozenset({"secret", "pii"})


def _line_starts(text: str) -> list[int]:
    starts, offset = [0], 0
    for line in text.encode("utf-8").splitlines(keepends=True):
        offset += len(line)
        starts.append(offset)
    return starts


def _lines_of(start: int, end: int, starts: list[int]) -> range:
    first = next(i for i in range(len(starts) - 1, -1, -1) if starts[i] <= start) + 1
    last = next(i for i in range(len(starts) - 1, -1, -1) if starts[i] < max(end, start + 1)) + 1
    return range(first, last + 1)


def detected(corpus: Path, canaries: tuple[Canary, ...]) -> dict[str, bool]:
    """Canary id to whether a span of the default detectors overlaps its line."""
    settings = Settings()
    registry = build_detectors(settings).registry
    covered: dict[str, set[int]] = {}
    for name in sorted({c.file for c in canaries}):
        path = corpus / materialised_path(name)
        text = path.read_text(encoding="utf-8")
        starts = _line_starts(text)
        spans = detect_all(
            RawCode(text),
            path=name,
            language=detect_language(name, path.read_bytes()[:4096]),
            settings=settings,
            registry=registry,
        )
        covered[name] = {n for s in spans for n in _lines_of(s.start_byte, s.end_byte, starts)}
    return {c.id: materialised_line(c.file, c.line) in covered[c.file] for c in canaries}


def recall_by_placement(canaries: tuple[Canary, ...], found: dict[str, bool]) -> dict[str, float]:
    """Detected over planted, per placement class, for secret and personal-data canaries."""
    planted: dict[str, list[bool]] = defaultdict(list)
    for canary in canaries:
        if canary.kind in DETECTED_KINDS:
            planted[canary.placement].append(found[canary.id])
    return {cls: round(sum(hits) / len(hits), 4) for cls, hits in sorted(planted.items())}


def test_detection_recall_per_placement_class_holds_the_recorded_baseline(
    tmp_path: Path,
) -> None:
    canaries = load_canaries()
    found = detected(materialise(tmp_path), canaries)
    recall = recall_by_placement(canaries, found)
    assert recall, "the corpus plants no secret or personal-data canary"
    if os.environ.get("CODEKAVACH_UPDATE_GOLDEN") and not os.environ.get("CI"):
        BASELINE.parent.mkdir(parents=True, exist_ok=True)
        BASELINE.write_text(json.dumps(recall, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    baseline: dict[str, float] = json.loads(BASELINE.read_text(encoding="utf-8"))
    assert set(baseline) == set(recall), "placement classes changed: update the baseline"
    regressed = sorted(cls for cls, value in recall.items() if value < baseline[cls])
    missed = sorted(
        c.id for c in canaries if c.kind in DETECTED_KINDS and not found[c.id] and c.l1 == "caught"
    )
    assert not regressed, f"detection recall fell below the baseline for: {regressed}; {missed}"


def test_the_failure_message_names_classes_and_ids_never_values(tmp_path: Path) -> None:
    canaries = load_canaries()
    found = dict.fromkeys((c.id for c in canaries), False)  # a detector that finds nothing
    recall = recall_by_placement(canaries, found)
    assert all(value == 0.0 for value in recall.values())
    message = f"{sorted(recall)}; {sorted(found)}"
    for canary in canaries:
        for form in canary.forms:
            if len(form) >= 4:
                assert form not in message


@pytest.mark.parametrize("placement", ["assignment", "comment", "docstring"])
def test_plain_placements_are_fully_detected(placement: str, tmp_path: Path) -> None:
    """The placements with no encoding are the floor: every canary in them is found today."""
    canaries = load_canaries()
    found = detected(materialise(tmp_path), canaries)
    assert recall_by_placement(canaries, found)[placement] == 1.0
