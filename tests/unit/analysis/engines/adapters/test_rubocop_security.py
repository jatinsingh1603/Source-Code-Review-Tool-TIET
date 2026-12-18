"""Unit tests of the rubocop-security adapter's report conversion (E15-02)."""

import json
from pathlib import Path

import pytest

from codekavach.analysis.engines.adapters.rubocop_security import (
    CONFIG_FILE,
    TITLES,
    report_to_sarif,
)
from codekavach.analysis.engines.sarif.errors import SarifFormatError


def _report(*offences: dict[str, object], path: str = "app/x.rb") -> bytes:
    return json.dumps({"files": [{"path": path, "offenses": list(offences)}]}).encode()


def _offence(cop: str, severity: str = "convention", line: int = 3) -> dict[str, object]:
    return {
        "cop_name": cop,
        "severity": severity,
        "message": "secret_token = 'hunter2' is quoted here",
        "location": {"start_line": line, "start_column": 5, "last_line": line},
    }


def test_security_offences_become_sarif_results_with_fixed_titles() -> None:
    log = json.loads(report_to_sarif(_report(_offence("Security/Eval"))))
    (result,) = log["runs"][0]["results"]
    assert result["ruleId"] == "Security/Eval"
    assert result["level"] == "warning"
    assert result["message"]["text"] == TITLES["Security/Eval"]
    region = result["locations"][0]["physicalLocation"]["region"]
    assert region == {"startLine": 3, "endLine": 3, "startColumn": 5}


def test_the_offence_message_never_reaches_the_log() -> None:
    raw = report_to_sarif(_report(_offence("Security/Eval"), _offence("Security/NewCop")))
    assert b"hunter2" not in raw
    assert b"secret_token" not in raw


def test_cops_outside_the_security_department_are_dropped() -> None:
    log = json.loads(report_to_sarif(_report(_offence("Style/StringLiterals"))))
    assert log["runs"][0]["results"] == []


@pytest.mark.parametrize(
    ("severity", "level"),
    [("fatal", "error"), ("error", "error"), ("warning", "warning"),
     ("convention", "warning"), ("refactor", "note"), ("info", "note")],
)  # fmt: skip
def test_severities_map_to_sarif_levels(severity: str, level: str) -> None:
    log = json.loads(report_to_sarif(_report(_offence("Security/Open", severity))))
    assert log["runs"][0]["results"][0]["level"] == level


@pytest.mark.parametrize(
    "raw",
    [b"not json", b"[]", b'{"files": 3}', b'{"files": [{"offenses": []}]}',
     b'{"files": [{"path": "a.rb", "offenses": [{"severity": "warning"}]}]}'],
)  # fmt: skip
def test_a_malformed_report_is_rejected(raw: bytes) -> None:
    with pytest.raises(SarifFormatError):
        report_to_sarif(raw)


def test_the_configuration_runs_only_the_security_department() -> None:
    text = Path(CONFIG_FILE).read_text(encoding="utf-8")
    assert "DisabledByDefault: true" in text
    assert "require" not in text
    assert "inherit_from" not in text
