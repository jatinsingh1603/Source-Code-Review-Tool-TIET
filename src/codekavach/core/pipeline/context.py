"""The context object every stage receives.

Owning epic: E04.

``RunContext`` carries configuration, the artefact store, the event bus, the cancellation token,
the budget, the scan salt and the per-item memo (ARCHITECTURE section 4). It carries no vault
contents. The
orchestrator derives one per stage with ``for_stage``.
"""

import dataclasses
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Literal, Protocol

from codekavach.config import Settings
from codekavach.core.pipeline.budget import Budget
from codekavach.core.pipeline.cancel import CancellationToken, ScanCancelledError
from codekavach.core.pipeline.events import (
    EventBus,
    ItemFailed,
    StageProgress,
    WarningRaised,
)
from codekavach.core.pipeline.items import ItemFailureLog
from codekavach.core.pipeline.memo import ItemMemo, NullMemo
from codekavach.core.pipeline.result import RunLog, StageRun
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.store.base import ArtefactStore
from codekavach.core.store.written import written_reports

if TYPE_CHECKING:
    from codekavach.core.pipeline.manifest import ScanManifest
    from codekavach.core.pipeline.second_tree import SecondTree


@dataclass(frozen=True, slots=True)
class ConsentDecision:
    """The operator's decision about remote egress for this scan (built by E05-13 and the APIs).

    ``None`` on ``RunContext.consent`` means no consent was given; the egress guard (E12) fails
    closed when consent is absent or not granted.
    """

    granted: bool
    source: Literal["none", "user-file", "flag", "env"]


class ScanRoot:
    """Where the files of the scan are read from when that is not ``project_root`` (E06-03).

    A git, archive or stdin target is materialised into a working directory by the ingest
    stage. Every later stage reads source files from ``RunContext.source_root``, which is this
    directory once the ingest stage has set it. The object is shared by every copy of the
    context (``dataclasses.replace`` copies the reference), so setting it in one stage is seen
    by all of them. ``close`` runs the cleanup the ingest stage registered, once.
    """

    __slots__ = ("_cleanup", "_path")

    def __init__(self) -> None:
        self._path: Path | None = None
        self._cleanup: Callable[[], None] | None = None

    @property
    def path(self) -> Path | None:
        """The materialised root, or ``None`` when the scan reads ``project_root`` directly."""
        return self._path

    def set(self, path: Path, *, cleanup: Callable[[], None] | None = None) -> None:
        """Record the root and the function that removes it."""
        self._path = path
        self._cleanup = cleanup

    def close(self, *, keep: bool = False) -> None:
        """Remove the materialised root unless ``keep``; safe to call more than once."""
        cleanup, self._cleanup = self._cleanup, None
        if cleanup is not None and not keep:
            cleanup()


@dataclass(frozen=True, slots=True, repr=False)
class ProtectedStoreRef:
    """Where the registered code and values of the project are, when not in its state directory.

    ``secret`` is what the store's key is derived from. The server passes one, because each of its
    scans has a state directory and a vault of its own.
    """

    path: Path
    secret: ScanSalt

    def __repr__(self) -> str:
        return "ProtectedStoreRef(<redacted>)"


class AnalyseTree(Protocol):
    """Runs the deterministic stages of the scan over another directory (ADR-0030)."""

    def __call__(
        self, ctx: "RunContext", *, project_root: Path, target: Path, state_dir: Path
    ) -> "SecondTree":
        """What the ingest, parse and analyse stages give for ``target``."""


@dataclass(frozen=True, slots=True)
class RunContext:
    """Everything a stage may use during a scan."""

    scan_id: str
    config: Settings
    artefacts: ArtefactStore
    events: EventBus
    cancellation: CancellationToken
    budget: Budget
    scan_salt: ScanSalt
    project_root: Path
    state_dir: Path | None = None
    run_log: RunLog = field(default_factory=RunLog)
    item_failures: ItemFailureLog = field(default_factory=ItemFailureLog)
    manifest_provider: "Callable[[], ScanManifest] | None" = None
    stage: str | None = None
    consent: ConsentDecision | None = None
    no_send: bool = False
    memo: ItemMemo = field(default_factory=NullMemo)
    scan_root: ScanRoot = field(default_factory=ScanRoot)
    policy_file: Path | None = None
    protected_store: ProtectedStoreRef | None = None
    other_state_dirs: tuple[Path, ...] = ()
    analyse_tree: AnalyseTree | None = None

    @property
    def source_root(self) -> Path:
        """The directory source files are read from: the materialised root, else the project."""
        return self.scan_root.path or self.project_root

    @property
    def own_output(self) -> tuple[Path, ...]:
        """The directories only CodeKavach writes, today the state directory.

        It may lie inside the project. No stage may read it as source code. The report directory
        is not one of them, because it may hold the client's files too: see ``own_reports``.
        """
        return () if self.state_dir is None else (self.state_dir,)

    @property
    def own_reports(self) -> dict[Path, str]:
        """The report files this and older scans wrote, with their hashes; read on each access."""
        return written_reports(self.state_dir)

    def for_stage(
        self,
        stage: str,
        *,
        artefacts: ArtefactStore | None = None,
        cancellation: CancellationToken | None = None,
        memo: ItemMemo | None = None,
    ) -> "RunContext":
        """A copy bound to ``stage``, optionally with a scoped store, a child token or a memo."""
        return dataclasses.replace(
            self,
            stage=stage,
            artefacts=artefacts if artefacts is not None else self.artefacts,
            cancellation=cancellation if cancellation is not None else self.cancellation,
            memo=memo if memo is not None else self.memo,
        )

    def fail_item(self, item_id: str, error_code: str) -> None:
        """Record that one item of this stage failed, and publish ``ItemFailed`` (E04-20).

        Raises:
            RuntimeError: the context is not bound to a stage.
            ValueError: ``item_id`` or ``error_code`` is malformed (the value is not echoed).
        """
        if self.stage is None:
            raise RuntimeError("fail_item needs a stage context")
        failure = self.item_failures.add(self.stage, item_id, error_code)
        self.events.publish(
            ItemFailed(
                scan_id=self.scan_id,
                stage=failure.stage,
                item_id=failure.item_id,
                error_code=failure.error_code,
            )
        )

    def partial_manifest(self) -> "ScanManifest":
        """The manifest of the stages completed so far, with status ``running`` (E04-24).

        Raises:
            RuntimeError: the runner did not provide one (for example in unit tests).
        """
        if self.manifest_provider is None:
            raise RuntimeError("no manifest provider for this run")
        return self.manifest_provider()

    def check_cancelled(self) -> None:
        """Raise ``ScanCancelledError`` when cancelled or when the wall-clock budget is used up."""
        self.cancellation.raise_if_cancelled()
        if self.budget.deadline_exceeded():
            self.cancellation.cancel("deadline")
            raise ScanCancelledError("deadline")

    def remaining_seconds(self) -> float | None:
        """Seconds left of the wall-clock budget, or ``None``."""
        return self.budget.remaining_seconds()

    def emit_progress(self, current: int, total: int | None, unit: str) -> None:
        """Publish ``StageProgress`` for the bound stage."""
        if self.stage is None:
            raise RuntimeError("emit_progress is only available inside a stage")
        self.events.publish(
            StageProgress(
                scan_id=self.scan_id, stage=self.stage, current=current, total=total, unit=unit
            )
        )

    def warn(self, code: str) -> None:
        """Publish ``WarningRaised`` with a machine code."""
        self.events.publish(WarningRaised(scan_id=self.scan_id, stage=self.stage, code=code))

    def stage_runs(self) -> tuple[StageRun, ...]:
        """The stage runs recorded so far."""
        return self.run_log.snapshot()
