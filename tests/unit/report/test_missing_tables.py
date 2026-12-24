"""A report made without the CWE and compliance tables says so (E29-02)."""

import shutil
from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.core.cwe import default_data_dir
from codekavach.core.models.enums import Confidence
from codekavach.core.models.finding import Finding
from codekavach.report.model import build_report_document
from codekavach.report.model.build import NO_TABLES
from codekavach.report.render.html import render_html
from codekavach.risk.context import RatingContext
from codekavach.risk.rating import RatingEngine
from codekavach.risk.taxonomy.loader import KnowledgeBase, load_knowledge_base
from tests.support.factories import make_finding, make_scan


def rated(base: KnowledgeBase | None) -> Finding:
    finding = make_finding()
    result = RatingEngine(base).rate(RatingContext(cwe=finding.cwe), confidence=Confidence.HIGH)
    return finding.model_copy(update={"risk": result.to_risk()})


def statements(finding: Finding) -> list[str]:
    document = build_report_document(make_scan(), (finding,), Settings())
    return [item.statement for item in document.limitations]


def test_a_report_with_the_tables_has_no_such_limitation() -> None:
    base = load_knowledge_base()
    assert base is not None
    assert NO_TABLES not in statements(rated(base))


def test_findings_that_were_rated_without_the_tables_are_marked() -> None:
    assert statements(rated(None)).count(NO_TABLES) == 1


def test_a_report_written_where_the_tables_are_missing_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    finding = rated(load_knowledge_base())
    data = tmp_path / "data"
    shutil.copytree(default_data_dir(), data)
    (data / "cwe" / "catalogue.yaml").unlink()
    monkeypatch.setenv("CODEKAVACH_DATA_DIR", str(data))
    document = build_report_document(make_scan(), (finding,), Settings())
    assert [i.statement for i in document.limitations].count(NO_TABLES) == 1
    assert "could not be read for this scan" in render_html(document)
