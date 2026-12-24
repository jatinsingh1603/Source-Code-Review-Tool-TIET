"""Settle the weaknesses named for a finding under MITRE's mapping guidance.

Owning epic: E29. The guidance itself is in ``codekavach.core.cwe``. A number that may not name a
weakness is replaced only where that is safe (``CweList.nearest_mappable``), and what was named, by
whom and what became of it is recorded with the finding. A rule or an engine that names only a vague
entry keeps it, with MITRE's suggestions beside it; a model does not, because an unanchored answer
must not fall back to "something is wrong somewhere".
"""

from collections.abc import Sequence
from typing import ClassVar, Final, Literal

from pydantic import Field

from codekavach.core.cwe import CweList, MappingUsage
from codekavach.core.models.base import DataClassification, KavachModel

CweOrigin = Literal["rule", "engine", "model"]
MAX_SUGGESTED: Final = 8


class CweMapping(KavachModel):
    """How one weakness named for a finding was taken over."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.METADATA

    cwe: int = Field(ge=1, description="The number the rule, the engine or the model named.")
    origin: CweOrigin
    usage: MappingUsage | Literal["unknown"] = Field(
        description="MITRE's guidance; unknown for a number the CWE List does not have."
    )
    used: int | None = Field(description="The number on the finding; None when it was left out.")
    suggested: tuple[int, ...] = Field(default=(), max_length=MAX_SUGGESTED)


def settle(
    cwes: Sequence[int], published: CweList, *, origin: CweOrigin
) -> tuple[tuple[int, ...], tuple[CweMapping, ...]]:
    """The weaknesses to record for a finding and how each named one was taken over.

    A vague entry gives way to a more specific one that was named with it.
    """
    named = tuple(dict.fromkeys(cwes))
    entries = {cwe: published.entries.get(cwe) for cwe in named}
    specific = [cwe for cwe, entry in entries.items() if entry is not None and entry.mappable]
    rows: list[CweMapping] = []
    for cwe, entry in entries.items():
        used = published.nearest_mappable(cwe)
        if used is None:
            below = (other for other in specific if cwe in published.ancestors(other))
            used = next(below, None if origin == "model" else cwe)
        vague = entry is not None and not entry.mappable
        rows.append(
            CweMapping(
                cwe=cwe,
                origin=origin,
                usage=entry.usage if entry is not None else "unknown",
                used=used,
                suggested=published.suggested(cwe)[:MAX_SUGGESTED] if vague else (),
            )
        )
    kept = tuple(dict.fromkeys(row.used for row in rows if row.used is not None))
    return kept, tuple(rows)
