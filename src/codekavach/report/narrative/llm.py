"""The model-assisted executive summary: checked against the facts, or the template stays (E30-03).

Owning epic: E30.

In ``reporting.narrative.mode = "llm_assisted"`` the report stage asks the summarise task for an
executive summary of the scan's aggregated, code-free facts (``codekavach.llm.stages``
``summarise_facts``). What comes back is untrusted text: ``apply_model_summary`` normalises it,
caps it at ``reporting.narrative.max_words``, and runs ``validate_summary`` against the numbers the
facts state and the report identifiers the document holds. A summary that passes is added as one
block with ``provenance = "llm"`` and the ledger sequence number of its request, after the template
overview, which stays: the reader sees exactly which paragraph a model wrote. Anything else (no
answer, a blocked request, a failed check) keeps the template blocks alone and adds one limitation
naming the closed reason code, so the fallback is visible rather than silent. The narrative never
adds, removes or reclassifies a finding.
"""

import re
import unicodedata
from collections.abc import Collection, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar, Final

from codekavach import __version__
from codekavach.core.log import get_logger
from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.finding import Finding
from codekavach.core.models.summary import ScanSummary
from codekavach.report.model.scope import Limitation
from codekavach.report.narrative.base import AggregatedFacts, NarrativeBlock
from codekavach.report.narrative.validate import validate_summary

if TYPE_CHECKING:
    from codekavach.config import Settings
    from codekavach.core.pipeline.context import ConsentDecision

_log = get_logger(__name__)

_HIDDEN: Final = frozenset(
    {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"}
    | {chr(c) for c in range(0x202A, 0x202F)}
    | {chr(c) for c in range(0x2066, 0x206A)}
)
_SPACE: Final = re.compile(r"[ \t]+")
SUMMARY_FAILED: Final = "summary_failed"
SUMMARY_TOO_LONG: Final = "summary_too_long"
SUMMARY_EMPTY: Final = "summary_empty"


class ModelSummary(KavachModel):
    """The summarise call's result as the report needs it: the text, or why there is none."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    headline: str = ""
    summary: str = ""
    top_risks: tuple[str, ...] = ()
    next_steps: tuple[str, ...] = ()
    ledger_seq: int | None = None
    failure: str | None = None
    block_code: str | None = None


def normalise(text: str) -> str:
    """Collapse runs of spaces, drop bidi and zero-width characters, replace other controls."""
    out = []
    for char in text:
        if char in _HIDDEN:
            continue
        if char in "\n\t" or unicodedata.category(char) != "Cc":
            out.append(char)
        else:
            out.append("\ufffd")
    return "\n".join(_SPACE.sub(" ", line).strip() for line in "".join(out).splitlines()).strip()


def allowed_numbers(facts: AggregatedFacts) -> frozenset[int]:
    """Every count the facts state: totals, severities, weakness classes, files, lines."""
    numbers = {
        facts.total,
        facts.files_analysed,
        facts.lines_analysed,
        facts.reviewed_by_model,
        facts.confirmed_by_model,
        facts.taint_confirmed,
        facts.closed,
        facts.total - facts.closed,
    }
    numbers.update(count for _, count in facts.by_severity)
    numbers.update(count for _, count in facts.top_cwes)
    numbers.update(count for _, count in facts.top_owasp)
    return frozenset(numbers)


def _fallback(reason: str, block_code: str | None) -> Limitation:
    detail = f" (guard code {block_code})" if block_code else ""
    return Limitation(
        id="narrative-model-summary",
        kind="narrative_fallback",
        statement=(
            f"The model-assisted executive summary was not used: {reason}{detail}. The summary "
            "shown is composed from local templates and the computed facts only."
        ),
    )


def apply_model_summary(
    blocks: Sequence[NarrativeBlock],
    summary: ModelSummary,
    facts: AggregatedFacts,
    *,
    report_ids: Collection[str],
    max_words: int,
) -> tuple[tuple[NarrativeBlock, ...], Limitation | None]:
    """``blocks`` with the model's summary added after the overview, or unchanged with the reason.

    Returns the blocks and, on a fallback, the limitation that states its reason code.
    """
    if summary.failure:
        return tuple(blocks), _fallback(summary.failure, summary.block_code)
    headline = normalise(summary.headline)
    body = normalise(summary.summary)
    risks = tuple(item for item in (normalise(each) for each in summary.top_risks) if item)
    steps = tuple(item for item in (normalise(each) for each in summary.next_steps) if item)
    if not body:
        return tuple(blocks), _fallback(SUMMARY_EMPTY, None)
    text = "\n".join((headline, body, *risks, *steps))
    if len(text.split()) > max_words:
        return tuple(blocks), _fallback(SUMMARY_TOO_LONG, None)
    reasons = validate_summary(text, allowed_numbers=allowed_numbers(facts), report_ids=report_ids)
    if reasons:
        return tuple(blocks), _fallback(", ".join(reasons), None)
    block = NarrativeBlock(
        id="model_summary",
        heading="Executive summary (model-assisted)",
        paragraphs=tuple(part for part in (headline, body) if part),
        bullets=risks + steps,
        provenance="llm",
        facts_used=("summary_facts",),
        template_version=None,
        template_hash=None,
        ledger_seq=summary.ledger_seq,
    )
    out = list(blocks)
    at = next((i + 1 for i, each in enumerate(out) if each.id == "overview"), 0)
    out.insert(at, block)
    return tuple(out), None


def request_model_summary(
    summary: ScanSummary,
    findings: Sequence[Finding],
    *,
    settings: "Settings",
    state_dir: Path,
    scan_id: str,
    consent: "ConsentDecision | None",
    dry_run: bool = False,
    within_scan: bool = False,
    project_root: Path | None = None,
) -> ModelSummary:
    """Ask the summarise task about the code-free facts of ``summary``; never raises.

    Only ``SummaryFacts`` (counts, closed keys, the privacy level and the tool version) leave
    here, through the egress session of ``scan_id``. Used by the report stage of a scan and by
    ``codekavach report`` on a stored scan; the first says ``within_scan``, so the request counts
    against the scan's own budget.
    """
    from codekavach.llm.stages import summarise_facts  # noqa: PLC0415 - only in llm_assisted
    from codekavach.report.narrative.summary_facts import build_summary_facts  # noqa: PLC0415

    facts = build_summary_facts(
        summary,
        privacy_level=settings.privacy.level.value,
        tool_version=__version__,
        dismissed=sum(
            1
            for item in findings
            if any(review.is_vulnerable is False for review in item.provenance.llm_reviews)
        ),
    )
    try:
        outcome = summarise_facts(
            facts,
            settings=settings,
            state_dir=state_dir,
            scan_id=scan_id,
            consent=consent,
            dry_run=dry_run,
            within_scan=within_scan,
            project_root=project_root,
        )
    except Exception:  # noqa: BLE001 - a narrative problem is a fallback, not a failed report
        _log.warning("narrative_summary_failed", reason_code=SUMMARY_FAILED)
        return ModelSummary(failure=SUMMARY_FAILED)
    answer = outcome.answer
    if answer is None:
        _log.info("narrative_summary_fallback", reason_code=outcome.failure)
        return ModelSummary(
            failure=outcome.failure or SUMMARY_FAILED,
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
