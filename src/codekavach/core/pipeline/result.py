"""Outcomes of stage runs, recorded by the orchestrator.

Owning epic: E04.

``StageRun`` carries codes and exception class names only, never exception text, in line with the
E02 rule that stage results must not store it.
"""

import threading
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Final

from codekavach.core.models import ScanStatus, StageStatus
from codekavach.core.models.scan import StageResult

if TYPE_CHECKING:
    from codekavach.core.pipeline.items import ItemFailure
    from codekavach.core.pipeline.plan import ExcludedStage

FALLBACK_ERROR_CODES = {"failed": "stage_failed", "timed_out": "timeout"}


class StageOutcome(StrEnum):
    """How one stage run ended."""

    SUCCEEDED = "succeeded"
    CACHED = "cached"
    FAILED = "failed"
    TIMED_OUT = "timed_out"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"


_STATUS = {
    StageOutcome.SUCCEEDED: StageStatus.SUCCEEDED,
    StageOutcome.CACHED: StageStatus.SUCCEEDED,
    StageOutcome.FAILED: StageStatus.FAILED,
    StageOutcome.TIMED_OUT: StageStatus.FAILED,
    StageOutcome.SKIPPED: StageStatus.SKIPPED,
    StageOutcome.CANCELLED: StageStatus.SKIPPED,
}


@dataclass(frozen=True, slots=True)
class StageRun:
    """One run of one stage."""

    stage: str
    outcome: StageOutcome
    started_at: datetime | None = None
    finished_at: datetime | None = None
    duration_ms: int = 0
    error_code: str | None = None
    error_type: str | None = None
    skip_reason: str | None = None
    blocked_by: str | None = None
    items_in: int | None = None
    items_out: int | None = None
    stage_key: str | None = None

    def to_stage_result(self) -> StageResult:
        """The E02 ``StageResult``; ``error_summary`` is always ``None``."""
        status = _STATUS[self.outcome]
        error_code = None
        if status is StageStatus.FAILED:
            error_code = self.error_code or FALLBACK_ERROR_CODES[self.outcome.value]
        return StageResult(
            name=self.stage,
            status=status,
            started_at=self.started_at,
            finished_at=self.finished_at,
            error_code=error_code,
            error_summary=None,
            items_in=self.items_in,
            items_out=self.items_out,
        )


class RunLog:
    """A thread-safe, append-only list of stage runs."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._runs: list[StageRun] = []

    def append(self, run: StageRun) -> None:
        """Record ``run``."""
        with self._lock:
            self._runs.append(run)

    def snapshot(self) -> tuple[StageRun, ...]:
        """The runs recorded so far, in order."""
        with self._lock:
            return tuple(self._runs)


def failed_stages(runs: Iterable[StageRun]) -> tuple[str, ...]:
    """The stages of ``runs`` that failed or timed out, in order."""
    bad = {StageOutcome.FAILED, StageOutcome.TIMED_OUT}
    return tuple(run.stage for run in runs if run.outcome in bad)


_LIMIT_OF: Final = {
    "limit_file_count": ("more files", "scan.max_files and ingest.max_files"),
    "limit_total_bytes": ("more bytes", "scan.max_total_size_mb and ingest.max_total_bytes"),
    "limit_file_size": ("a larger file", "scan.max_file_size_kb and ingest.max_file_size_bytes"),
    "limit_archive_entries": ("more files", "scan.max_files and ingest.max_files"),
    "limit_archive_ratio": ("a higher compression ratio", "ingest.max_archive_ratio"),
    "limit_depth": ("deeper directories", "ingest.max_depth"),
}


def failure_cause(runs: Iterable[StageRun]) -> str:
    """Why a run ended, when it was a limit the reader can change; empty for any other error."""
    found = next((_LIMIT_OF[run.error_code] for run in runs if run.error_code in _LIMIT_OF), None)
    if found is None:
        return ""
    return f"the target has {found[0]} than the settings allow ({found[1]})"


def gaps(runs: Iterable[StageRun], failures: "Iterable[ItemFailure]") -> tuple[str, ...]:
    """What a scan did not look for: failed stages and engines that did not finish."""
    from codekavach.core.pipeline.items import engine_gaps  # noqa: PLC0415 - import cycle

    return (*failed_stages(runs), *engine_gaps(failures))


@dataclass(frozen=True, slots=True)
class PipelineResult:
    """What one orchestrator run did; the runner turns it into a ``Scan`` record."""

    scan_id: str
    status: ScanStatus
    order: tuple[str, ...]
    waves: tuple[tuple[str, ...], ...]
    stage_runs: tuple[StageRun, ...]
    produced_keys: tuple[str, ...]
    excluded: tuple["ExcludedStage", ...]
    egress_locked: bool = False
    abandoned_threads: int = 0
    item_failures: tuple["ItemFailure", ...] = ()
    cache_hits: int = 0
    cache_misses: int = 0
    memo_hits: int = 0
    memo_misses: int = 0
    tool_versions: Mapping[str, Mapping[str, str]] = field(default_factory=dict)
    started_at: datetime | None = None
    finished_at: datetime | None = None
    resumed_from_checkpoint: bool = False

    def run_of(self, stage: str) -> StageRun | None:
        """The run of ``stage``, or ``None``."""
        return next((run for run in self.stage_runs if run.stage == stage), None)

    def failed_stages(self) -> tuple[str, ...]:
        """Stages whose outcome is failed or timed out, in order."""
        return failed_stages(self.stage_runs)

    def failure_cause(self) -> str:
        """The limit that ended the run, in words; empty when it was something else."""
        return failure_cause(self.stage_runs)

    def gaps(self) -> tuple[str, ...]:
        """What was not looked for: the failed stages and the engines that did not finish."""
        return gaps(self.stage_runs, self.item_failures)
