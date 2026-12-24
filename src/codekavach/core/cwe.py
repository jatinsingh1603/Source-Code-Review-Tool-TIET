"""The published CWE List and MITRE's guidance on which of its entries may name a weakness.

Owning epic: E29. This is public reference data and nothing else, so it lives below the packages
that use it: the rate stage corrects the weaknesses of a finding with it, and the model layer, which
must not import ``codekavach.risk`` (that package holds what the client told us), checks the numbers
a model names. The table is ``data/cwe/mitre.json``, made by ``tools/dev/gen_cwe_catalogue.py``.

MITRE marks every entry as allowed, allowed with review, discouraged or prohibited for naming the
weakness behind a vulnerability: a pillar such as CWE-284 says too little, a category groups entries
and is no weakness, and a deprecated entry was replaced.
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Final, Literal, Protocol

from codekavach.config.release_data import data_file
from codekavach.core.log import get_logger

_log = get_logger(__name__)

CWE_FILE: Final = "cwe/mitre.json"
MappingUsage = Literal["allowed", "allowed_with_review", "discouraged", "prohibited"]
"""MITRE's guidance on naming an entry as the weakness behind a vulnerability."""
MAPPABLE: Final = frozenset({"allowed", "allowed_with_review"})


class _HasParents(Protocol):
    @property
    def parents(self) -> tuple[int, ...]: ...


def ancestors_of(cwe: int, entries: Mapping[int, _HasParents]) -> frozenset[int]:
    """Every entry above ``cwe`` in the Research View, itself left out."""
    found: set[int] = set()
    above = [cwe]
    while above:
        entry = entries.get(above.pop())
        fresh = set(entry.parents if entry is not None else ()) - found
        found |= fresh
        above.extend(fresh)
    return frozenset(found - {cwe})


@dataclass(frozen=True, slots=True)
class PublishedCwe:
    """What the guidance needs to know about one entry of the CWE List."""

    id: int
    abstraction: str
    usage: MappingUsage
    parents: tuple[int, ...] = ()
    """The parents in the Research View, the primary one first."""
    suggest: tuple[int, ...] = ()
    """The entries MITRE suggests instead."""

    @property
    def mappable(self) -> bool:
        """Whether a finding may name this entry."""
        return self.usage in MAPPABLE


@dataclass(frozen=True, slots=True)
class CweList:
    """One release of the CWE List."""

    version: str
    entries: dict[int, PublishedCwe]

    def ancestors(self, cwe: int) -> frozenset[int]:
        """Every entry above ``cwe`` in the Research View, itself left out."""
        return ancestors_of(cwe, self.entries)

    def suggested(self, cwe: int) -> tuple[int, ...]:
        """The entries MITRE suggests instead of ``cwe`` that may themselves be used."""
        entry = self.entries.get(cwe)
        return tuple(
            number
            for number in (entry.suggest if entry is not None else ())
            if (other := self.entries.get(number)) is not None and other.mappable
        )

    def nearest_mappable(self, cwe: int) -> int | None:
        """``cwe`` itself when it may be used, else the entry that certainly holds in its place.

        That is the one entry MITRE suggests, or else the closest ancestor that may be used, which
        is true of everything below it. One of several suggestions, or a descendant, would be a
        guess: "improper access control" does not say whether the check is missing or wrong.
        """
        entry = self.entries.get(cwe)
        if entry is None:
            return None
        if entry.mappable:
            return cwe
        if suggested := self.suggested(cwe):
            return suggested[0] if len(suggested) == 1 else None
        level, seen = list(entry.parents), {cwe}
        while level:
            above: list[int] = []
            for number in level:
                parent = self.entries.get(number)
                if parent is None or number in seen:
                    continue
                seen.add(number)
                if parent.mappable:
                    return number
                above.extend(parent.parents)
            level = above
        return None


def default_data_dir() -> Path:
    """``$CODEKAVACH_DATA_DIR`` when set, else ``data/`` of the checkout or image."""
    return data_file("cwe/catalogue.yaml").parents[1]


def parse_cwe_list(release: dict[str, Any]) -> CweList:
    """The list held by the content of ``data/cwe/mitre.json``."""
    return CweList(
        version=str(release["release"]["version"]),
        entries={
            int(number): PublishedCwe(
                id=int(number),
                abstraction=row["abstraction"],
                usage=row.get("usage", "allowed"),
                parents=tuple(row.get("parents", ())),
                suggest=tuple(row.get("suggest", ())),
            )
            for number, row in release["entries"].items()
        },
    )


def load_cwe_list(directory: Path | None = None) -> CweList | None:
    """The list under ``directory`` (default: the shipped data); None when it cannot be read."""
    return _load(directory or default_data_dir())


@lru_cache(maxsize=4)
def _load(directory: Path) -> CweList | None:
    path = directory / CWE_FILE
    try:
        return parse_cwe_list(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        _log.warning("cwe_list_unavailable", error=type(error).__name__)
        return None
