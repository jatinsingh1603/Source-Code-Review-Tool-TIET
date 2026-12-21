"""The worked example of E30-03: the template executive summary, byte for byte.

2 critical, 5 high, 11 medium and 30 low findings concentrated in CWE-89, CWE-798 and CWE-862.
A golden file catches any unintended change to the wording; regenerate it with
CODEKAVACH_UPDATE_GOLDEN=1 when a change is intended.
"""

from pathlib import Path

from codekavach.config import Settings
from codekavach.core.models.enums import Severity
from codekavach.core.models.finding import Finding
from codekavach.core.models.ids import new_finding_id
from codekavach.report.model import build_report_document
from tests.support.factories import make_finding, make_scan
from tests.support.golden import assert_matches_golden

GOLDEN = Path(__file__).parent / "golden" / "worked_executive_summary.txt"
MIX = (
    (Severity.CRITICAL, 89, 2),
    (Severity.HIGH, 798, 5),
    (Severity.MEDIUM, 862, 11),
    (Severity.LOW, 79, 30),
)


def worked_findings() -> list[Finding]:
    findings: list[Finding] = []
    for severity, cwe, count in MIX:
        for _ in range(count):
            index = len(findings)
            findings.append(
                make_finding(
                    id=new_finding_id(),
                    severity=severity,
                    cwe=(cwe,),
                    fingerprint=f"ckfp1:{index:032x}",
                )
            )
    return findings


def summary_text() -> str:
    doc = build_report_document(make_scan(), worked_findings(), Settings())
    parts = []
    for block in doc.executive:
        parts.append(f"## {block.heading} [{block.provenance}]")
        parts.extend(block.paragraphs)
        parts.extend(f"- {item}" for item in block.bullets)
    return "\n".join(parts) + "\n"


def test_the_worked_executive_summary_matches_its_golden_byte_for_byte() -> None:
    assert_matches_golden(summary_text(), GOLDEN)


def test_the_template_summary_is_deterministic() -> None:
    assert summary_text() == summary_text()
