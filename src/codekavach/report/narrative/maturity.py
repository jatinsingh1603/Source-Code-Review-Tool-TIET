"""The security-maturity table: one row per control family, from findings only (E30-03).

Owning epic: E30.

A row's status comes from the findings the scan reported in that family, never from their
absence: a family with no finding is ``missing`` evidence, not ``strong``, because a scan that did
not look cannot vouch for a control. A family whose code the scan could not observe at all (no
file was analysed) says so in its note. Nothing here reaches a model.
"""

from collections.abc import Sequence
from typing import ClassVar, Final, Literal

from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.report.model.finding_view import FindingView
from codekavach.report.narrative.base import NOT_A_RISK

Status = Literal["weak", "partial", "missing"]

# Control families by the CWE numbers that show a gap in them.
FAMILIES: Final[tuple[tuple[str, frozenset[int]], ...]] = (
    (
        "Input validation and output encoding",
        frozenset({20, 74, 77, 78, 79, 89, 90, 91, 94, 611, 643, 917, 918, 1336}),
    ),
    (
        "Authentication and session management",
        frozenset({287, 306, 307, 384, 521, 613, 620, 640, 798}),
    ),
    ("Authorisation and access control", frozenset({22, 23, 284, 285, 639, 862, 863, 915, 601})),
    (
        "Cryptography and secrets",
        frozenset({256, 259, 295, 312, 319, 321, 326, 327, 328, 330, 338, 522, 916}),
    ),
    ("Deserialisation and data handling", frozenset({434, 502, 776, 1321})),
    ("Error handling and logging", frozenset({117, 209, 532, 778})),
    ("Configuration and dependencies", frozenset({16, 489, 1104, 1395, 942, 1004, 614})),
)


class MaturityRow(KavachModel):
    """One control family: its status, the findings behind it and a note."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    family: str
    status: Status
    findings: int = 0
    note: str = ""


def build_maturity(views: Sequence[FindingView], *, files_analysed: int) -> tuple[MaturityRow, ...]:
    """The maturity table of a scan: weak with a high or critical finding, partial with others."""
    rows: list[MaturityRow] = []
    open_views = [v for v in views if v.status not in NOT_A_RISK]
    for family, numbers in FAMILIES:
        members = [v for v in open_views if numbers.intersection(v.cwe)]
        if members:
            serious = any(v.severity in {"critical", "high"} for v in members)
            rows.append(
                MaturityRow(
                    family=family,
                    status="weak" if serious else "partial",
                    findings=len(members),
                    note="findings in this family need fixing",
                )
            )
        else:
            note = (
                "not observed: no file was analysed"
                if files_analysed == 0
                else "no finding; absence of findings is not evidence of a strong control"
            )
            rows.append(MaturityRow(family=family, status="missing", note=note))
    return tuple(rows)
