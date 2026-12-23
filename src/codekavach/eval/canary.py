"""The hard gate of the leakage evaluation: does a payload contain what must never leave (#281).

Owning epic: E37. Metric M1 of ``docs/research/INSIGHTS.md`` section 4.3.

``CanaryCheck`` searches the payloads of a labelled dataset for each planted value with
``codekavach.core.termsearch``, the search behind ``privacy ledger verify --check-terms``: exact for
secrets, ignoring case for the rest, never for a value under four characters. ``recheck`` does the
same job for a stored scan, which has no planted values: it runs the scanners of the egress guard
again over every payload the ledger recorded, with the originals the vault holds for that scan, the
configured domain terms and the secret and personal-data detectors.

Both report counts and ledger sequence numbers. A value, a hash of it or a piece of a payload is
never part of the result: a short hash of a business term can be reversed with a word list.

**What fails the gate.** Any secret, personal datum or listed business term, at every level. An
identifier fails it from L2 up; L1 keeps names in clear by definition (ADR-0010), so there the hits
are counted and shown but do not fail.
"""

import importlib
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

from codekavach.config import Settings
from codekavach.core.models import PrivacyLevel
from codekavach.core.termsearch import MIN_TERM_LENGTH, TermIndex
from codekavach.eval.corpus import PayloadView
from codekavach.eval.datasets.layouts import Canary
from codekavach.eval.errors import EvaluationError
from codekavach.privacy.egress.models import EgressMeta
from codekavach.privacy.egress.scanners import (
    DomainTermScanner,
    ResidualPiiScanner,
    ResidualSecretScanner,
    VaultOriginalScanner,
)
from codekavach.privacy.levels import LEVEL_PLANS
from codekavach.privacy.vault.errors import VaultError

CATEGORIES: Final = ("secret", "pii", "term", "identifier")
EXACT: Final = frozenset({"secret"})


def hard_categories(level: str) -> tuple[str, ...]:
    """The categories of which one occurrence fails the gate at ``level``."""
    if LEVEL_PLANS[PrivacyLevel(level)].names_retained:
        return tuple(category for category in CATEGORIES if category != "identifier")
    return CATEGORIES


def _verdict(
    level: str, by_category: dict[str, dict[str, int]], seqs: set[int], found_by: list[Any]
) -> dict[str, Any]:
    hard = sum(
        by_category[category]["occurrences"]
        for category in hard_categories(level)
        if category in by_category
    )
    return {
        "by_category": by_category,
        "found": found_by,
        "hard_occurrences": hard,
        "passed": hard == 0,
        "seq": sorted(seqs),
    }


class CanaryCheck:
    """Searches payloads for the planted values of a dataset. Its ``repr`` shows no value."""

    def __init__(self, canaries: Sequence[Canary], *, level: str) -> None:
        self._level = level
        self._canaries = tuple(canaries)
        exact = [i for i, c in enumerate(self._canaries) if c.category in EXACT]
        folded = [i for i, c in enumerate(self._canaries) if c.category not in EXACT]
        self._parts = tuple(
            (
                positions,
                TermIndex([self._canaries[i].value for i in positions], ignore_case=ignore_case),
            )
            for positions, ignore_case in ((exact, False), (folded, True))
        )

    def __repr__(self) -> str:
        return f"CanaryCheck({len(self._canaries)} planted values)"

    def run(self, payloads: Sequence[PayloadView]) -> dict[str, Any]:
        """Occurrences per category, over every payload given, sent or blocked."""
        occurrences: dict[int, int] = {}
        places: dict[int, set[int]] = {}
        for payload in payloads:
            for positions, index in self._parts:
                for at, count in index.counts(payload.text).items():
                    position = positions[at]
                    occurrences[position] = occurrences.get(position, 0) + count
                    places.setdefault(position, set()).add(payload.seq)
        by_category: dict[str, dict[str, int]] = {}
        found: list[dict[str, Any]] = []
        failing: set[int] = set()
        hard = hard_categories(self._level)
        for position, canary in enumerate(self._canaries):
            stats = by_category.setdefault(
                canary.category, {"checked": 0, "too_short": 0, "occurrences": 0}
            )
            if len(canary.value) < MIN_TERM_LENGTH:
                stats["too_short"] += 1
                continue
            stats["checked"] += 1
            count = occurrences.get(position, 0)
            if not count:
                continue
            stats["occurrences"] += count
            found.append(
                {
                    "category": canary.category,
                    # ``label`` names what the harness planted, never the value.
                    "label": canary.label or f"{canary.category} {position + 1}",
                    "occurrences": count,
                    "seq": sorted(places[position]),
                }
            )
            if canary.category in hard:
                failing |= places[position]
        return _verdict(self._level, by_category, failing, found)


def _bind_names(
    scanner: VaultOriginalScanner, state_dir: Path, scan_id: str, settings: Settings
) -> int:
    """Give ``scanner`` the names the scan replaced; returns how many there are."""
    # Loaded by name: this package must not be able to import a mapping record (I3).
    originals = importlib.import_module("codekavach.privacy.vault.originals")
    try:
        with originals.open_scan_originals(state_dir, scan_id, settings) as names:
            scanner.bind(names, settings)
            return sum(1 for _ in names.iter_originals())
    except VaultError:
        raise EvaluationError(
            "the vault of this project cannot be opened, so the names the scan replaced cannot be "
            "searched for",
            code="vault_unavailable",
            hint="set the key source the scan used (codekavach vault status shows it)",
        ) from None


def recheck(
    payloads: Sequence[PayloadView], *, state_dir: Path, scan_id: str, settings: Settings
) -> dict[str, dict[str, Any]]:
    """The gate of a stored scan, per privacy level, over the requests the guard let through.

    Raises:
        EvaluationError: ``vault_unavailable`` when a payload hides names and the vault that
            says which cannot be opened; the gate is then not reported as passed.
    """
    scanners: dict[str, Any] = {
        "secret": ResidualSecretScanner(),
        "pii": ResidualPiiScanner(),
        "term": DomainTermScanner(),
    }
    for scanner in scanners.values():
        scanner.bind(None, settings)
    levels = sorted({payload.level for payload in payloads})
    names = VaultOriginalScanner()
    checked: dict[str, int] = {"term": len(settings.privacy.domain_terms)}
    if any(not LEVEL_PLANS[PrivacyLevel(level)].names_retained for level in levels):
        checked["identifier"] = _bind_names(names, state_dir, scan_id, settings)
        scanners["identifier"] = names
    results: dict[str, dict[str, Any]] = {}
    try:
        for level in levels:
            by_category: dict[str, dict[str, int]] = {}
            found: list[dict[str, Any]] = []
            failing: set[int] = set()
            for category, scanner in scanners.items():
                if category == "identifier" and category not in hard_categories(level):
                    continue  # names are in clear at this level by definition
                count, places = 0, set()
                for payload in payloads:
                    if payload.level != level or payload.blocked:
                        continue
                    meta = EgressMeta(
                        provider=payload.provider,
                        model=payload.model,
                        level=PrivacyLevel(level),
                        payload_hash=payload.payload_hash,
                    )
                    hits = sum(hit.count for hit in scanner.scan(payload.text.encode(), meta))
                    if hits:
                        count += hits
                        places.add(payload.seq)
                stats = {"occurrences": count}
                if category in checked:
                    stats["checked"] = checked[category]
                by_category[category] = stats
                if count:
                    failing |= places
                    found.append(
                        {
                            "category": category,
                            "label": f"{category} found by the egress check",
                            "occurrences": count,
                            "seq": sorted(places),
                        }
                    )
            results[level] = _verdict(level, by_category, failing, found)
    finally:
        names.release()
    return results
