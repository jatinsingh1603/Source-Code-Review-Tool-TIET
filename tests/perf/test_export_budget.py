"""All five machine-readable exports of a 2,000-finding document within budget (E31-03)."""

from pathlib import Path

import pytest

from codekavach.config.models.reporting import SarifSettings
from codekavach.report.model.document import ReportDocument
from codekavach.report.render import renderer_registry
from codekavach.report.render.sarif import MAX_GZIP_BYTES, build_sarif, gzipped_size
from tests.support.perf import assert_within_budget, measure
from tests.unit.report.render.fixture import _finding, document

pytestmark = pytest.mark.perf

FORMATS = ("sarif", "json", "csv", "xlsx", "markdown")


def _big_document() -> ReportDocument:
    return document(*(_finding(i, title=f"SQL built from input {i}") for i in range(1, 2_001)))


def test_five_exports_of_2000_findings_stay_under_8_seconds(tmp_path: Path) -> None:
    doc = _big_document()
    registry = renderer_registry()

    def render_all() -> None:
        for fmt in FORMATS:
            renderer = registry.get(fmt)
            renderer.render(doc, tmp_path / f"report.{renderer.extension}")

    assert_within_budget(measure(render_all, repeat=1), 8.0, label="five exports, 2,000 findings")


def test_the_2000_finding_sarif_fits_the_upload_limit_without_snippets() -> None:
    log = build_sarif(_big_document(), SarifSettings(include_snippets=False))
    assert len(log["runs"][0]["results"]) == 2_000
    assert gzipped_size(log) <= MAX_GZIP_BYTES
