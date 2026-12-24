"""The yearly lists: one worked finding in both OWASP editions, and no edition written in code."""

import ast
import re
from pathlib import Path

import pytest

from codekavach.config.models.root import Settings
from codekavach.core.models.enums import Confidence
from codekavach.core.models.finding import Finding
from codekavach.report.model.annex import build_annex
from codekavach.report.model.build import build_report_document
from codekavach.report.render.html import render_html
from codekavach.report.render.sarif import build_sarif
from tests.support.factories import make_candidate, make_scan
from tests.support.golden import assert_matches_golden
from tests.unit.risk.test_risk_settings import rate

ROOT = Path(__file__).resolve().parents[3]
GOLDEN = Path(__file__).parent / "golden"
OLD = {"taxonomy": {"owasp_edition": "2021", "cwe_top25_edition": "2024"}}


def _standards(finding: Finding) -> str:
    refs = (*finding.owasp, *finding.taxonomy)
    lines = [
        f"{ref.scheme} {ref.version or '-'} {ref.id} | {ref.title or '-'} | {ref.basis or '-'}"
        for ref in refs
        if ref.scheme in {"owasp-top10", "owasp-asvs", "capec", "cwe-top25", "cwe-mapping"}
    ]
    return "\n".join([*lines, *(ref.url or "" for ref in finding.owasp)]) + "\n"


@pytest.mark.parametrize(("edition", "risk"), [("2025", {}), ("2021", OLD)])
def test_the_standards_of_a_sql_injection_in_each_edition(
    tmp_path: Path, edition: str, risk: dict[str, object]
) -> None:
    finding, _ = rate(tmp_path, make_candidate(cwe=(89,)), risk)
    assert_matches_golden(_standards(finding), GOLDEN / f"cwe-89-owasp-{edition}.txt")


def test_a_report_prints_the_editions_of_its_findings_not_of_the_settings(tmp_path: Path) -> None:
    finding, _ = rate(tmp_path, make_candidate(cwe=(89,)), OLD)
    document = build_report_document(make_scan(), [finding], Settings())
    assert document.rating_method.owasp_edition == "2021"
    assert document.rating_method.cwe_top25_edition == "2024"
    page = render_html(document)
    assert "OWASP Top 10 (2021) categories" in page and "OWASP Top 10 (2025)" not in page
    annex = build_annex(document, ["owasp-top10", "cwe-top25"])
    found = {
        (framework.version, row.clause)
        for framework in annex.frameworks
        for row in framework.rows
        if row.report_ids
    }
    assert found == {("2021", "A03:2021"), ("2024", "#3")}
    taxonomies = build_sarif(document)["runs"][0]["taxonomies"]
    assert [part["version"] for part in taxonomies] == ["5.1", "2021"]
    assert taxonomies[1]["taxa"] == [{"id": "A03:2021", "name": "Injection"}]


def test_a_report_without_findings_prints_the_configured_editions() -> None:
    chosen = Settings.model_validate({"risk": OLD})
    method = build_report_document(make_scan(), [], chosen).rating_method
    assert (method.owasp_edition, method.cwe_top25_edition) == ("2021", "2024")
    method = build_report_document(make_scan(), [], Settings()).rating_method
    assert "OWASP Top 10 (2025)" in method.cwe_mapping_rule


def test_no_edition_of_a_list_is_written_in_the_code() -> None:
    """The edition comes from the table; only the settings name the ones to choose from."""
    package = ROOT / "src" / "codekavach"
    edition = re.compile(
        r"\b(A\d\d:20\d\d|OWASP Top (10|Ten)[ :(]*20\d\d|4\.0\.3|(CWE )?Top 25 (\(|of )?20\d\d)\b"
    )
    wrong = []
    # The format of a rule pack, whose rules name an edition themselves, is described by example.
    examples = {package / "analysis/rules/schema.py", package / "analysis/rules/dsl.py"}
    for path in set(package.rglob("*.py")) - examples:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        prose = {
            id(node.body[0].value)
            for node in ast.walk(tree)
            if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef)
            and node.body
            and isinstance(node.body[0], ast.Expr)
        }
        wrong += [
            f"{path.relative_to(package)}:{node.lineno}: {node.value[:60]}"
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and id(node) not in prose
            and edition.search(node.value)
        ]
    wrong += [
        str(path.relative_to(package))
        for path in package.rglob("*.j2")
        if edition.search(path.read_text(encoding="utf-8"))
    ]
    assert not wrong, "\n".join(wrong)


def test_the_confidence_of_a_finding_does_not_depend_on_the_edition(tmp_path: Path) -> None:
    new, _ = rate(tmp_path, make_candidate(engine_confidence=Confidence.HIGH))
    old, _ = rate(tmp_path, make_candidate(engine_confidence=Confidence.HIGH), OLD)
    assert (new.severity, new.confidence, new.cvss4_vector) == (
        old.severity, old.confidence, old.cvss4_vector,
    )  # fmt: skip
