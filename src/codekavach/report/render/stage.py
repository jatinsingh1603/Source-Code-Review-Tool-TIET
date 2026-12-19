"""The report stage: renders the findings of a scan in the configured formats.

Owning epic: E13. MVP; extended by E31, which adds the remaining formats.

Renderers are found through the ``Renderer`` registry (the ``codekavach.renderers`` entry-point
group); the stage never imports one. A format that is configured but has no installed renderer is
recorded as a failed item named for the format, so the gap is visible in the scan's failures and
the other formats are still written (policy ``DEGRADE``). A format name the configuration does not
know is refused at the start of the stage.

Before a format is rendered its prerequisites are checked (``check_prerequisites``, E31-01): a
renderer that reports something missing, such as WeasyPrint for the PDF, is a failed item with the
same ``renderer_unavailable`` code and a log line naming what is missing. A ``RenderError`` raised
while rendering fails that format with the error's own reason code; any other exception fails it
as ``render_failed``. Every written file is recorded as a ``RenderedFile`` with its SHA-256.
"""

import hashlib
import inspect
from pathlib import Path
from typing import Any

from codekavach import __version__
from codekavach.config.errors import ConfigError, ConfigErrorCode, ConfigIssue
from codekavach.config.models.reporting import ReportFormat
from codekavach.core.log import get_logger
from codekavach.core.models.enums import ScanStatus
from codekavach.core.models.finding import Finding
from codekavach.core.models.ids import ScanId, new_project_id
from codekavach.core.models.scan import Scan
from codekavach.core.models.summary import ScanSummary
from codekavach.core.models.timeutil import utc_now
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.items import guard_item
from codekavach.core.pipeline.stage import StageCategory
from codekavach.report.model.build import build_report_document, summarise_ledger
from codekavach.report.model.document import ReportOutput
from codekavach.report.narrative.llm import ModelSummary
from codekavach.report.narrative.summary_facts import build_summary_facts
from codekavach.report.render.base import RenderError, check_prerequisites, rendered_file
from codekavach.report.render.registry import renderer_registry

_log = get_logger(__name__)
RENDER_FAILED = "render_failed"
RENDERER_UNAVAILABLE = "renderer_unavailable"
FILE_MODE = 0o640


def provisional_scan(ctx: RunContext, summary: ScanSummary) -> Scan:
    """A ``Scan`` describing the scan so far; the final record exists only after the run."""
    provider_id: str | None = None
    model: str | None = None
    if ctx.config.llm.enabled:
        provider_id, provider = ctx.config.llm.selected_provider()
        model = provider.model
    return Scan(
        id=ScanId(ctx.scan_id),
        project_id=new_project_id(),
        status=ScanStatus.COMPLETED,
        started_at=utc_now(),
        finished_at=utc_now(),
        codekavach_version=__version__,
        config_hash=hashlib.sha256(ctx.config.model_dump_json().encode()).hexdigest(),
        privacy_level=ctx.config.privacy.level,
        provider=provider_id,
        model=model,
        summary=summary,
    )


class ReportStage:
    """Renders ``findings`` and ``scan.summary`` into one file per configured format."""

    name = "report"
    version = "1"
    requires = frozenset({keys.FINDINGS, keys.SCAN_SUMMARY})
    provides = frozenset({keys.REPORT_OUTPUTS})
    category = StageCategory.REPORT

    def run(self, ctx: RunContext) -> None:
        """Write each configured format below ``reporting.output_dir`` and record the files."""
        registry = renderer_registry(ctx.config)
        wanted = [item.value for item in ctx.config.reporting.formats]
        known = {item.value for item in ReportFormat}
        unknown = [name for name in wanted if name not in known]
        if unknown:
            issue = ConfigIssue(
                code=ConfigErrorCode.CK_CFG_003,
                severity="error",
                message=f"reporting.formats names {len(unknown)} unknown format(s)",
                key="reporting.formats",
            )
            raise ConfigError([issue])
        findings = ctx.artefacts.get_list(keys.FINDINGS, Finding)
        summary = ctx.artefacts.get(keys.SCAN_SUMMARY, ScanSummary)
        scan = provisional_scan(ctx, summary)
        ledger = summarise_ledger(ctx.state_dir, ctx.scan_id, ctx.config) if ctx.state_dir else None
        document = build_report_document(
            scan, findings, ctx.config, ledger, model_summary=_model_summary(ctx, summary, findings)
        )
        out_dir = (ctx.project_root / ctx.config.reporting.output_dir).resolve()
        outputs: list[ReportOutput] = []
        for name in wanted:
            ctx.check_cancelled()
            renderer = _available(registry, name)
            if renderer is None:
                ctx.fail_item(name, RENDERER_UNAVAILABLE)
                continue
            missing = check_prerequisites(renderer)
            if missing:
                _log.warning("renderer_prerequisites_missing", format=name, missing=list(missing))
                ctx.fail_item(name, RENDERER_UNAVAILABLE)
                continue
            with guard_item(ctx, name, RENDER_FAILED):
                target = out_dir / f"report.{renderer.extension}"
                try:
                    written = _render(renderer, document, target, ctx.config.reporting)
                except RenderError as error:
                    _log.warning("render_failed", format=name, reason_code=error.reason_code)
                    ctx.fail_item(name, error.reason_code)
                    continue
                outputs.append(rendered_file(name, written))
        _log.info("report_written", formats=[item.format for item in outputs])
        ctx.artefacts.put(keys.REPORT_OUTPUTS, outputs)


NARRATIVE_ITEM = "narrative"


def _model_summary(
    ctx: RunContext, summary: ScanSummary, findings: list[Finding]
) -> ModelSummary | None:
    """The summarise task's answer in ``llm_assisted`` narrative mode; None in template mode.

    Only the code-free ``SummaryFacts`` of the scan leave this function. An exception is a
    narrative fallback with a recorded reason, never a failed report: the stage policy is DEGRADE.
    """
    if ctx.config.reporting.narrative.mode != "llm_assisted":
        return None
    from codekavach.llm.stages import summarise_scan  # noqa: PLC0415 - only in this mode

    facts = build_summary_facts(
        summary,
        privacy_level=ctx.config.privacy.level.value,
        tool_version=__version__,
        dismissed=sum(
            1
            for item in findings
            if any(review.is_vulnerable is False for review in item.provenance.llm_reviews)
        ),
    )
    try:
        outcome = summarise_scan(ctx, facts)
    except Exception:  # noqa: BLE001 - a narrative problem is a fallback, not a failed report
        _log.warning("narrative_summary_failed", reason_code="summary_failed")
        ctx.fail_item(NARRATIVE_ITEM, "summary_failed")
        return ModelSummary(failure="summary_failed")
    answer = outcome.answer
    if answer is None:
        _log.info("narrative_summary_fallback", reason_code=outcome.failure)
        return ModelSummary(
            failure=outcome.failure or "summary_failed",
            block_code=outcome.block_code,
            ledger_seq=outcome.ledger_seq,
        )
    return ModelSummary(
        headline=answer.headline,
        summary=answer.summary,
        top_risks=answer.top_risks,
        next_steps=answer.next_steps,
        ledger_seq=outcome.ledger_seq,
    )


def _available(registry: Any, name: str) -> Any:
    """The renderer of format ``name``, or None when none is installed or it cannot be created."""
    if name not in registry.names():
        return None
    try:
        return registry.get(name)
    except KeyError:
        return None


def _render(renderer: Any, document: Any, target: Path, settings: Any) -> Any:
    """Call ``renderer``, handing it ``reporting`` settings when it takes a ``context``.

    The built-in renderers read their ``reporting.<format>`` subsection from it; a plugin
    renderer written to the two-argument protocol keeps working unchanged.
    """
    try:
        parameters = inspect.signature(renderer.render).parameters
    except (TypeError, ValueError):
        parameters = {}  # type: ignore[assignment]
    if "context" in parameters:
        return renderer.render(document, target, context=settings)
    return renderer.render(document, target)
