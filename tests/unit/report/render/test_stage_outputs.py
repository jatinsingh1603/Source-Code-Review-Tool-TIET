"""The report stage checks prerequisites and records every file as a RenderedFile (E31-01)."""

import hashlib
from datetime import UTC, datetime
from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.core.pipeline import keys
from codekavach.core.store.memory import InMemoryArtefactStore
from codekavach.report.model.document import ReportDocument
from codekavach.report.render import stage
from codekavach.report.render.base import RenderContext, RenderedFile, RenderError, rendered_file
from codekavach.report.render.charts import render_chart
from codekavach.report.render.csv import CsvRenderer
from codekavach.report.render.json import JsonRenderer
from codekavach.report.render.registry import RendererRegistry
from codekavach.report.render.stage import ReportStage
from tests.support.factories import make_finding, make_summary
from tests.support.pipeline import make_run_context


class MissingEngineRenderer:
    """Stands in for a renderer whose engine is not installed."""

    format = "pdf"
    extension = "pdf"
    requires = ("weasyprint",)
    rendered = False

    def check_prerequisites(self) -> tuple[str, ...]:
        return ("weasyprint",)

    def render(self, doc: ReportDocument, out: Path) -> Path:
        MissingEngineRenderer.rendered = True
        raise AssertionError("a renderer with missing prerequisites must not be called")


class TooLargeRenderer:
    format = "markdown"
    extension = "md"

    def render(self, doc: ReportDocument, out: Path) -> Path:
        raise RenderError("too big", reason_code="output_too_large")


class CrashingRenderer:
    format = "sarif"
    extension = "sarif"

    def render(self, doc: ReportDocument, out: Path) -> Path:
        raise RuntimeError("unexpected")


def _run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, registry: RendererRegistry, formats: list[str]
) -> tuple[list[RenderedFile], list[tuple[str, str]]]:
    monkeypatch.setattr(stage, "renderer_registry", lambda _config=None: registry)
    store = InMemoryArtefactStore()
    store.put(keys.FINDINGS, [make_finding()])
    store.put(keys.SCAN_SUMMARY, make_summary(findings_total=1))
    settings = Settings.model_validate(
        {"reporting": {"formats": formats, "output_dir": str(tmp_path / "out")}}
    )
    ctx = make_run_context(store=store, settings=settings, project_root=tmp_path)
    ReportStage().run(ctx.for_stage("report"))
    failures = [(item.item_id, item.error_code) for item in ctx.item_failures.snapshot()]
    return store.get_list(keys.REPORT_OUTPUTS, RenderedFile), failures


def test_a_renderer_missing_prerequisites_is_a_failed_item_and_the_rest_is_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    MissingEngineRenderer.rendered = False
    registry = RendererRegistry(
        {"csv": CsvRenderer(), "json": JsonRenderer(), "pdf": MissingEngineRenderer()}
    )
    outputs, failures = _run(tmp_path, monkeypatch, registry, ["csv", "json", "pdf"])
    assert [item.format for item in outputs] == ["csv", "json"]
    for item in outputs:
        data = Path(item.path).read_bytes()
        assert item.size_bytes == len(data) > 0
        assert item.sha256 == hashlib.sha256(data).hexdigest()
    assert failures == [("pdf", stage.RENDERER_UNAVAILABLE)]
    assert not MissingEngineRenderer.rendered


def test_a_render_error_fails_its_format_with_its_own_reason_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    registry = RendererRegistry(
        {"json": JsonRenderer(), "markdown": TooLargeRenderer(), "sarif": CrashingRenderer()}
    )
    outputs, failures = _run(tmp_path, monkeypatch, registry, ["json", "markdown", "sarif"])
    assert [item.format for item in outputs] == ["json"]
    assert failures == [("markdown", "output_too_large"), ("sarif", stage.RENDER_FAILED)]


def test_a_renderer_that_cannot_be_created_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken() -> JsonRenderer:
        raise ImportError("no engine")

    registry = RendererRegistry({"csv": CsvRenderer(), "json": broken})
    outputs, failures = _run(tmp_path, monkeypatch, registry, ["csv", "json"])
    assert [item.format for item in outputs] == ["csv"]
    assert failures == [("json", stage.RENDERER_UNAVAILABLE)]


def test_rendered_file_is_the_report_output_record(tmp_path: Path) -> None:
    path = tmp_path / "r.txt"
    path.write_bytes(b"synthetic")
    record = rendered_file("csv", path)
    assert isinstance(record, RenderedFile)
    assert record.size_bytes == 9
    assert record.sha256 == hashlib.sha256(b"synthetic").hexdigest()
    assert record.path == str(path)


def test_an_unknown_reason_code_falls_back_to_template_error() -> None:
    assert RenderError("x", reason_code="not-a-code").reason_code == "template_error"


def test_the_render_context_prefers_source_date_epoch_over_now() -> None:
    now = datetime(2026, 1, 2, tzinfo=UTC)
    assert RenderContext().timestamp is None
    assert RenderContext(now=now).timestamp == now
    fixed = RenderContext(now=now, source_date_epoch=0)
    assert fixed.timestamp == datetime(1970, 1, 1, tzinfo=UTC)
    assert RenderContext(chart_renderer=render_chart).chart_renderer is render_chart
