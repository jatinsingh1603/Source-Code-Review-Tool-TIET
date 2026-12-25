"""The columns of a finding row fit the table, whatever another scanner calls its rules."""

import pytest

pytest.importorskip("fastapi")

from codekavach.server.db.models import FindingRow, column_width
from codekavach.server.results import finding_columns
from tests.support.factories import make_finding


def test_a_long_rule_name_and_many_weaknesses_fit_their_columns() -> None:
    """PostgreSQL refuses a value longer than its column, and the scan would have failed there."""
    finding = make_finding(cwe=tuple(range(100, 150)))
    rule = "home.reviewer.rules." + "very-long-name." * 14
    engine = finding.provenance.engines[0].model_copy(update={"rule_id": rule})
    provenance = finding.provenance.model_copy(update={"engines": (engine,)})
    columns = finding_columns(finding.model_copy(update={"provenance": provenance}))
    for name, value in columns.items():
        kind = FindingRow.__table__.c[name].type
        if isinstance(value, str) and getattr(kind, "length", None):
            assert len(value) <= column_width(FindingRow, name), name
    cwes = columns["cwe"].split(",")
    assert cwes == [f"CWE-{number}" for number in range(100, 100 + len(cwes))]
    assert len(columns["data"]["cwe"]) == 50
    assert columns["data"]["provenance"]["engines"][0]["rule_id"] == rule
