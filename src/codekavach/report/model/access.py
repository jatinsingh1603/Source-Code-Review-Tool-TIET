"""The access-control map as a reader sees it: one row per route, in words (E17).

Owning epic: E30 (report model). ``authz.map`` holds what the analysis found; this module says it.
The report, the workbook and the dashboard use the same rows, so they never word a state in two
ways. The map holds route texts and names of the project. It is written into the files the client
keeps (HTML, PDF, Word, Excel) and shown in the dashboard. The formats that are made to be passed on
(SARIF, JSON, CSV, Markdown) do not have it, and no integration gets it.
"""

from collections import Counter
from collections.abc import Iterable, Mapping
from typing import ClassVar, Final

from codekavach.core.models.access import AccessMap, Endpoint, OwnershipState, Protection
from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.enums import Language
from codekavach.report.model.masking import mask_text

ACCESS_NOTE: Final = (
    "Every web route the analysis found, what stands in front of it and whether the record it "
    "names is compared with the caller. It covers Python, JavaScript and TypeScript applications "
    "built with Flask, FastAPI, Django, Django REST framework, Express or NestJS. A check made in "
    "front of the service, for example by a gateway, is not visible in the code."
)
NOT_COVERED: Final = (
    Language.JAVA, Language.KOTLIN, Language.CSHARP, Language.GO, Language.PHP, Language.RUBY,
)  # fmt: skip
"""Languages web services are written in whose routes and guards the analysis does not read."""
MAX_PRINTED: Final = 400
"""Routes printed in the document formats, those that need attention first."""

_PROTECTION: Final[Mapping[Protection, str]] = {
    "guarded": "Guarded",
    "unverified": "Guard not verified",
    "public": "Public",
    "open": "Declared open",
    "unguarded": "No guard found",
}
_OWNERSHIP: Final[Mapping[OwnershipState, str]] = {
    "checked": "Compared with the caller",
    "missing": "No owner check found",
    "role": "Limited to a role",
    "not_applicable": "No record named",
}


def access_limit(languages: Iterable[Language]) -> str | None:
    """What a scan with one of ``NOT_COVERED`` must say about access control, or ``None``."""
    present = set(languages)
    names = [item.display_name for item in NOT_COVERED if item in present]
    if not names:
        return None
    return (
        "Access-control analysis reads Python, JavaScript and TypeScript only. Missing sign-in, "
        f"role and owner checks in the {', '.join(names)} code of this scan are reported only "
        "where a pattern rule finds one, so review its routes by hand."
    )


class AccessRow(KavachModel):
    """One route in words."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    method: str
    route: str
    handler: str
    path: str
    line: int
    protection: Protection
    protection_label: str
    guards: tuple[str, ...] = ()
    ownership: OwnershipState
    ownership_label: str
    changes_state: bool = False
    attention: bool = False

    @classmethod
    def of(cls, item: Endpoint) -> "AccessRow":
        """``item`` in words."""
        label = _PROTECTION[item.protection]
        return cls(
            method=item.method,
            route=mask_text(item.path),
            handler=item.handler,
            path=item.location.path,
            line=item.location.start_line,
            protection=item.protection,
            protection_label=f"{label} ({item.note})" if item.note else label,
            guards=tuple(
                f"{guard.name} ({guard.kind}, not verified)"
                if guard.status == "unverified"
                else f"{guard.name} ({guard.kind})"
                for guard in item.guards
            ),
            ownership=item.ownership,
            ownership_label=_OWNERSHIP[item.ownership],
            changes_state=item.changes_state,
            attention=_needs_attention(item),
        )


def _needs_attention(item: Endpoint) -> bool:
    return item.protection in {"unguarded", "unverified"} or item.ownership == "missing"


class AccessView(KavachModel):
    """The map in words, with its totals."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    rows: tuple[AccessRow, ...] = ()
    totals: tuple[tuple[str, int], ...] = ()
    omitted: int = 0

    @classmethod
    def of(cls, access: AccessMap) -> "AccessView":
        """The rows of ``access``: those that need attention first, then by file and line."""
        rows = sorted(
            map(AccessRow.of, access.endpoints),
            key=lambda row: (not row.attention, row.path, row.line, row.route, row.method),
        )
        states = Counter(item.protection for item in access.endpoints)
        missing = sum(item.ownership == "missing" for item in access.endpoints)
        totals = [(label, states[state]) for state, label in _PROTECTION.items() if states[state]]
        if missing:
            totals.append((_OWNERSHIP["missing"], missing))
        return cls(rows=tuple(rows), totals=tuple(totals), omitted=access.omitted)

    @property
    def printed(self) -> tuple[AccessRow, ...]:
        """The rows a document prints."""
        return self.rows[:MAX_PRINTED]

    @property
    def not_printed(self) -> int:
        """How many routes a document leaves out, those beyond the cap of the analysis included."""
        return len(self.rows) - len(self.printed) + self.omitted


__all__ = ["ACCESS_NOTE", "MAX_PRINTED", "AccessRow", "AccessView"]
