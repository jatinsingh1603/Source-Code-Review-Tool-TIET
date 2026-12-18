"""Performance budget of the Word report (E31-04).

A 500-finding document with a four-line snippet per finding renders in under 20 s; it takes about
10 s on a quiet machine. The budget scales with the performance factor.
"""

from pathlib import Path

import pytest

from codekavach.report.render.docx import DocxRenderer
from tests.support.perf import assert_within_budget, measure
from tests.unit.report.render.test_docx import document, snippet_finding

pytest.importorskip("docx")

BUDGET_SECONDS = 20.0


def test_a_500_finding_document_renders_within_its_budget(tmp_path: Path) -> None:
    doc = document(*(snippet_finding(4, title=f"Finding {n}") for n in range(500)))
    elapsed = measure(lambda: DocxRenderer().render(doc, tmp_path / "big.docx"), repeat=1)
    assert_within_budget(elapsed, BUDGET_SECONDS, label="DOCX of 500 findings")
