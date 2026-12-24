"""``run_scan``: the single entry point every caller uses to execute a scan.

Owning epic: E04.

The runner prepares the state directory and the on-disk store, seeds the scan target, builds the
budget and the plan, runs the orchestrator and assembles the E02 ``Scan`` record, which it stores
under ``scan.record`` so that another process (``codekavach report``) can find it.

Privacy-relevant wiring lives here only: the salt is supplied by the caller and placed on the
context and nowhere else (the runner never generates, derives or stores one; I3, I5); the state
directory is prepared through the safe layout helper; a target URL carrying credentials is refused
before anything is written; ``Scan`` records carry no exception text. The runner opens no network
connection (I1). Consent for remote egress is passed through unchanged; ``None`` means none.

The runner keeps the resume checkpoint of the scan up to date (E04-28): before the first stage,
after every stage and at the end. ``resume`` re-enters an interrupted scan under the same scan id
after the checkpoint was verified against the version, the settings fingerprint, the salt
fingerprint and the target; outputs of stages that did not finish are discarded first (I4).

With ``persist=True`` the scan is also recorded in the local database (E04-27): a ``running`` row
before the orchestrator starts, the final scan, its stage runs and its findings afterwards. The
database modules are imported only then, and no transaction stays open while the scan runs.
"""

import contextlib
import dataclasses
import functools
import importlib.metadata
import json
import re
import sys
import threading
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final
from urllib.parse import urlsplit

from codekavach.config import LoadedConfig, Settings
from codekavach.config.endpoints import endpoint_hint, endpoint_problem
from codekavach.config.paths import resolve_state_dir, subdirectory_of
from codekavach.config.snapshot import build_snapshot, settings_fingerprint
from codekavach.core.log import get_logger
from codekavach.core.models import Language, ScanStatus
from codekavach.core.models.enums import PrivacyLevel
from codekavach.core.models.finding import Finding
from codekavach.core.models.ids import new_project_id, new_scan_id
from codekavach.core.models.paths import normalise_repo_path
from codekavach.core.models.scan import GIT_COMMIT_PATTERN, Project, Scan
from codekavach.core.models.summary import EgressTotals, ScanSummary
from codekavach.core.models.timeutil import utc_now
from codekavach.core.notices import endpoint_refused, fallback_notice, settings_notice
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.budget import (
    LLM_COST_MICRO_USD,
    LLM_INPUT_TOKENS,
    LLM_OUTPUT_TOKENS,
    LLM_REQUESTS,
    Budget,
)
from codekavach.core.pipeline.cache import StageCache
from codekavach.core.pipeline.cancel import CancellationToken
from codekavach.core.pipeline.context import ConsentDecision, ProtectedStoreRef, RunContext
from codekavach.core.pipeline.errors import PersistenceError
from codekavach.core.pipeline.events import Event, EventBus, InMemoryEventBus
from codekavach.core.pipeline.manifest import (
    ConsentSource,
    ManifestCounters,
    ScanManifest,
    build_manifest,
)
from codekavach.core.pipeline.orchestrator import Orchestrator
from codekavach.core.pipeline.plan import PlanError, RunPlan, build_plan
from codekavach.core.pipeline.result import PipelineResult, StageRun
from codekavach.core.pipeline.resume import (
    LATEST,
    Checkpoint,
    CheckpointStatus,
    ResumeMismatchError,
    completed_stages,
    find_resumable,
    load_checkpoint,
    target_digest,
    verify_resume,
    write_checkpoint,
)
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.pipeline.second_tree import analyse_second_tree
from codekavach.core.pipeline.signals import cancel_on_signals
from codekavach.core.pipeline.stage import PROTECTED_CATEGORIES
from codekavach.core.plugins.registry import PluginRegistry, registry_from_environment
from codekavach.core.store.admin import CacheAdmin
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.base import ArtefactError, ArtefactStore
from codekavach.core.store.layout import StateLayout, atomic_write_bytes
from codekavach.core.store.usage import add_notices

if TYPE_CHECKING:
    from codekavach.core.store.repositories import ScanRecorder

CREDENTIALS_IN_TARGET = (
    "target must not contain credentials; configure them through a secret reference"
)
_FINISHED = frozenset({ScanStatus.COMPLETED, ScanStatus.COMPLETED_WITH_ERRORS})
_log = get_logger("codekavach.pipeline.runner")
MEGABYTE = 1024 * 1024


@dataclass(frozen=True, slots=True)
class ScanOutcome:
    """The orchestrator result, the ``Scan`` record and where the records live."""

    result: PipelineResult
    scan: Scan
    state_dir: Path
    manifest_path: Path | None = None


def check_target(target: str) -> str:
    """Refuse a target URL with user information (``user:password@``)."""
    try:
        parts = urlsplit(target)
        has_credentials = bool(parts.username or parts.password)
    except ValueError:
        has_credentials = "@" in target and "://" in target
    if has_credentials:
        raise ValueError(CREDENTIALS_IN_TARGET)
    return target


def build_budget(settings: Settings) -> Budget:
    """Limits from ``llm.budget`` (money in micro-USD) and the wall clock from ``scan``."""
    budget = settings.llm.budget
    limits: dict[str, int] = {}
    if budget.max_requests is not None:
        limits[LLM_REQUESTS] = budget.max_requests
    if budget.max_total_input_tokens is not None:
        limits[LLM_INPUT_TOKENS] = budget.max_total_input_tokens
    if budget.max_total_output_tokens is not None:
        limits[LLM_OUTPUT_TOKENS] = budget.max_total_output_tokens
    if budget.max_cost_usd is not None:
        limits[LLM_COST_MICRO_USD] = round(budget.max_cost_usd * 1_000_000)
    return Budget(limits, wall_seconds=settings.scan.timeout_seconds)


def config_hash(settings: Settings) -> str:
    """The settings fingerprint of E03-39 (``ck-fp-v1``): volatile settings do not count."""
    return settings_fingerprint(settings)


def codekavach_version() -> str:
    """The installed version of CodeKavach."""
    try:
        return importlib.metadata.version("codekavach")
    except importlib.metadata.PackageNotFoundError:
        return "0.0.0+unknown"


def _prepare_state(loaded: LoadedConfig) -> StateLayout:
    root = resolve_state_dir(loaded.project_root, loaded.settings.project.state_dir)
    return StateLayout(root).ensure()


def _count(store: ArtefactStore, key: str) -> int:
    if not store.has(key):
        return 0
    try:
        value = store.get_json(key)
    except ArtefactError:
        return 0
    return len(value) if isinstance(value, list) else 0


def _languages(store: ArtefactStore) -> tuple[Language, ...]:
    if not store.has(keys.LANGUAGES):
        return ()
    try:
        value = store.get_json(keys.LANGUAGES)
    except ArtefactError:
        return ()
    items = value if isinstance(value, list) else []
    valid = {member.value for member in Language}
    return tuple(Language(item) for item in items if isinstance(item, str) and item in valid)


def minimal_summary(store: ArtefactStore, duration_seconds: float) -> ScanSummary:
    """A summary from the ``findings`` artefact (or none) with zero egress totals."""
    findings: list[Finding] = []
    if store.has(keys.FINDINGS):
        try:
            findings = store.get_list(keys.FINDINGS, Finding)
        except ArtefactError:
            _log.warning("findings_unreadable", key=keys.FINDINGS)
    return ScanSummary.from_findings(
        findings,
        files_scanned=_count(store, keys.FILES),
        lines_scanned=0,
        candidates_total=_count(store, keys.CANDIDATES),
        candidates_reviewed_by_llm=0,
        egress=EgressTotals.empty(),
        duration_seconds=max(0.0, duration_seconds),
    )


_COMMIT: Final = re.compile(GIT_COMMIT_PATTERN)
_MAX_BRANCH: Final = 255
_NARROWING_OPTIONS: Final = ("diff_files_only", "subprojects")


def _revision(store: ArtefactStore) -> dict[str, str | bool | None]:
    """The git fields of the scan record from ``scan.inventory``; ``None`` for what is not usable.

    The artefact is read as plain JSON, because this layer may not import the ingest package. A
    missing or damaged artefact, or one field of the wrong kind, never fails a finished scan.
    """
    value: object = None
    if store.has(keys.INVENTORY):
        try:
            value = store.get_json(keys.INVENTORY)
        except ArtefactError:
            _log.warning("inventory_unreadable", key=keys.INVENTORY)
    found = value if isinstance(value, dict) else {}
    commit, branch, dirty = (found.get(name) for name in ("git_commit", "git_branch", "git_dirty"))
    return {
        "git_commit": commit if isinstance(commit, str) and _COMMIT.fullmatch(commit) else None,
        "git_branch": branch if isinstance(branch, str) and len(branch) <= _MAX_BRANCH else None,
        "git_dirty": dirty if isinstance(dirty, bool) else None,
    }


def _coverage(store: ArtefactStore, project_root: Path | None) -> dict[str, str | bool | None]:
    """What the scan read of the project: ``subdirectory`` and ``partial`` of the scan record.

    Both come from ``scan.target``. A target that is not a directory of the project (a URL, an
    archive) covers no sub-directory a later command could name. One file covers its directory in
    part, so what is absent from its findings is not known to be fixed.
    """
    value = store.get_json(keys.TARGET) if store.has(keys.TARGET) else None
    seeded = value if isinstance(value, dict) else {}
    options, target = seeded.get("options"), seeded.get("target")
    narrowed = isinstance(options, dict) and any(options.get(n) for n in _NARROWING_OPTIONS)
    subdirectory: str | None = None
    read = store.get_json(keys.INGEST_COVERAGE) if store.has(keys.INGEST_COVERAGE) else None
    single = isinstance(read, dict) and read.get("single_file") is True
    narrowed = narrowed or single
    path = Path(target) if isinstance(target, str) else None
    if project_root is not None and path is not None and (path.is_dir() or single):
        subdirectory = subdirectory_of(path.resolve().parent if single else path, project_root)
        try:
            subdirectory = subdirectory and normalise_repo_path(subdirectory)
        except ValueError:  # a control character in its name must not lose a finished scan
            _log.warning("subdirectory_not_recorded")
            return {"subdirectory": None, "partial": True}
    return {"subdirectory": subdirectory, "partial": narrowed}


def _summary(store: ArtefactStore, duration_seconds: float) -> ScanSummary:
    if store.has(keys.SCAN_SUMMARY):
        try:
            return store.get(keys.SCAN_SUMMARY, ScanSummary)
        except ArtefactError:
            _log.warning("summary_unreadable", key=keys.SCAN_SUMMARY)
    return minimal_summary(store, duration_seconds)


def assemble_scan(
    *,
    result: PipelineResult,
    store: ArtefactStore,
    settings: Settings,
    project: Project,
    clock: Callable[[], datetime],
    project_root: Path | None = None,
) -> Scan:
    """The E02 ``Scan`` for a finished orchestrator run."""
    started_at = result.started_at or clock()
    finished_at = result.finished_at or clock()
    duration = (finished_at - started_at).total_seconds()
    summary = _summary(store, duration) if result.status in _FINISHED else None
    return Scan.model_validate(
        {
            "id": result.scan_id,
            "project_id": project.id,
            "status": result.status,
            "started_at": started_at,
            "finished_at": finished_at,
            "codekavach_version": codekavach_version(),
            "config_hash": config_hash(settings),
            "privacy_level": settings.privacy.level,
            "languages": _languages(store),
            **_revision(store),
            **_coverage(store, project_root),
            "stages": tuple(run.to_stage_result() for run in result.stage_runs),
            "summary": summary,
        }
    )


def _record_provider_notices(state_dir: Path, scan_id: str, settings: Settings) -> None:
    """Keep with the scan why no model will review it, for the summary and the report.

    ``auto`` fell back to ``mock``, or the egress settings refuse the provider's host. (A provider
    that is named and refused is an error of the configuration already.)
    """
    if not settings.llm.enabled or settings.privacy.level is PrivacyLevel.L0:
        return
    provider_id, provider, reason = settings.llm.select_provider()
    problem = endpoint_problem(provider, settings.privacy.egress.provider_host_allowlist)
    if reason is not None:
        add_notices(state_dir, scan_id, [fallback_notice(settings.llm.passed_over())])
    elif problem is not None:
        hint = endpoint_hint(problem, provider_id, provider)
        add_notices(state_dir, scan_id, [endpoint_refused(provider_id, provider.host or "?", hint)])


def run_scan(
    loaded: LoadedConfig,
    target: str,
    *,
    salt: ScanSalt | Callable[[str], ScanSalt],
    registry: PluginRegistry | None = None,
    bus: EventBus | None = None,
    cancellation: CancellationToken | None = None,
    skip: Collection[str] = (),
    until: str | None = None,
    project: Project | None = None,
    scan_id: str | None = None,
    store: ArtefactStore | None = None,
    clock: Callable[[], datetime] = utc_now,
    consent: ConsentDecision | None = None,
    use_cache: bool | None = None,
    refresh: Collection[str] = (),
    persist: bool = True,
    resume: str | None = None,
    handle_sigint: bool = False,
    no_send: bool = False,
    ingest_options: Mapping[str, object] | None = None,
    keep_work: bool = False,
    policy_file: Path | None = None,
    protected_store: ProtectedStoreRef | None = None,
) -> ScanOutcome:
    """Run one scan of ``target`` with the loaded configuration.

    ``salt`` is the salt of the pseudonyms, or what returns it for a scan id. A callable is asked
    once, after the target, the plan and the checkpoint were found good, and only by a plan with a
    privacy, LLM or restore stage: no other stage makes a pseudonym, so a scan without a model
    neither needs a vault for its salt nor is refused a resume over it.

    ``use_cache`` (default ``scan.cache``) lets unchanged cacheable stages be served from the
    stage cache (E04-21); ``refresh`` names stages or groups that must run anyway. Records are
    written even with ``use_cache=False``. The cache is used only with the default on-disk store,
    whose blobs the records point at.

    ``no_send`` runs every egress check and writes ``not_sent_dry_run`` ledger entries but sends
    nothing (``--no-send``).

    ``ingest_options`` is the per-run mapping of ingest flags (``--ref``, ``--diff-since``
    and so on); it is stored with the target and interpreted by the ingest stage only.
    A materialised working root (git, archive, stdin) is removed when the scan ends
    unless ``keep_work``.

    ``persist`` records the scan in the local database, under the project found by its root
    directory; ``persist=False`` leaves no database file behind.

    ``resume`` (``"latest"`` or a scan id) continues an interrupted scan: same scan id, same
    database row, stage cache on. Completed cacheable stages are cache hits; INGEST, PRIVACY, LLM
    and RESTORE stages run again, so until the LLM response cache (E22) exists a resumed scan may
    send the same payloads again.

    ``handle_sigint`` makes the first SIGINT or SIGTERM cancel the scan gracefully (status
    ``cancelled``, manifest and checkpoint written, resumable) and a second one exit the process
    with status 130; the previous signal handlers are restored afterwards.

    Raises:
        ResumeMismatchError: ``resume`` names no resumable scan, or the version, settings, salt
            or target differ from the interrupted scan (no stage has run).
        ValueError: ``target`` carries credentials (nothing is written).
        PlanError, GraphError: the plan cannot be built, or a ``refresh`` selector matches no
            stage (``unknown_stage_selector``); nothing has run.
        PersistenceError: the database could not record the scan; when raised after the
            orchestrator finished, the artefacts and the manifest are already on disk.
    """
    check_target(target)
    settings = loaded.settings
    plan = _checked_plan(registry, settings, skip, until, refresh)
    layout = _prepare_state(loaded)
    settings_fp = settings_fingerprint(settings)
    if resume is not None:
        scan_id = _resumable_id(layout, resume)
    scan_id = scan_id or new_scan_id()
    pseudonyms = any(plan.infos[name].category in PROTECTED_CATEGORIES for name in plan.order)
    used = pseudonyms or isinstance(salt, ScanSalt)
    if not isinstance(salt, ScanSalt):
        salt = salt(scan_id) if pseudonyms else ScanSalt.generate()
    resumed = (
        None
        if resume is None
        else _resumed_checkpoint(layout, scan_id, settings_fp, salt if used else None, target)
    )
    artefacts = store if store is not None else OnDiskArtefactStore(layout, scan_id)
    if resumed is not None:
        _discard_unfinished(plan, artefacts, resumed)
    artefacts.put(
        keys.TARGET,
        {"target": target, "options": dict(ingest_options)}
        if ingest_options
        else {"target": target},
    )
    recorder = _recorder(layout) if persist else None
    root = str(loaded.project_root)
    project = (
        project
        or (recorder.project_by_root(root) if recorder is not None else None)
        or Project.model_validate(
            {
                "id": new_project_id(),
                "name": settings.project.name or loaded.project_root.name or "project",
                "root": root,
                "created_at": clock(),
            }
        )
    )
    ctx = RunContext(
        scan_id=scan_id,
        config=settings,
        artefacts=artefacts,
        events=bus if bus is not None else InMemoryEventBus(),
        cancellation=cancellation or CancellationToken(),
        budget=build_budget(settings),
        scan_salt=salt,
        project_root=loaded.project_root,
        state_dir=layout.root,
        consent=consent,
        no_send=no_send,
        policy_file=policy_file,
        protected_store=protected_store,
        other_state_dirs=() if protected_store is not None else loaded.other_state_dirs(),
    )
    cache_on = resumed is not None or (settings.scan.cache if use_cache is None else use_cache)
    orchestrator = Orchestrator(
        clock=clock,
        cache=StageCache(layout) if store is None else None,
        use_cache=cache_on,
        refresh=refresh,
        version=codekavach_version(),
    )
    started_at = clock()
    _write_snapshot(layout, scan_id, loaded, started_at)
    _record_provider_notices(layout.root, scan_id, settings)
    if loaded.base_settings != "same":
        add_notices(
            layout.root, scan_id, [settings_notice(base_used=loaded.base_settings == "used")]
        )
    manifest_inputs = _ManifestInputs(
        scan_id=scan_id,
        plan=plan,
        registry_rows=_registry_rows(registry),
        settings_fp=settings_fp,
        salt_fp=salt.fingerprint(),
        profile=loaded.profile,
        consent_source=consent.source if consent is not None else "none",
        started_at=started_at,
        resumed=resumed is not None,
    )
    checkpointer = _Checkpointer(
        layout=layout,
        template=Checkpoint(
            scan_id=scan_id,
            status="running",
            codekavach_version=codekavach_version(),
            settings_fingerprint=settings_fp,
            salt_fingerprint=salt.fingerprint(),
            target_digest=target_digest(target),
            order=list(plan.order),
            completed=[],
            updated_at=started_at,
        ),
        clock=clock,
    )
    ctx = dataclasses.replace(
        ctx,
        analyse_tree=functools.partial(
            analyse_second_tree,
            plan,
            lambda: Orchestrator(
                use_cache=cache_on,
                version=codekavach_version(),
                memo=layout if store is None else None,
            ),
        ),
        manifest_provider=lambda: manifest_inputs.build(
            ctx.run_log.snapshot(), status="running", finished_at=None, result=None,
            tool_versions=orchestrator.tool_versions(),
        ),
    )  # fmt: skip
    stored = (
        _record_start(recorder, project, scan_id, started_at, settings)
        if recorder is not None
        else None
    )
    result = _execute(
        _Execution(
            orchestrator=orchestrator,
            plan=plan,
            ctx=ctx,
            checkpointer=checkpointer,
            manifest_inputs=manifest_inputs,
            manifest_path=layout.manifest_path(scan_id),
            recorder=recorder,
            clock=clock,
            resumed=resumed is not None,
            handle_sigint=handle_sigint,
            keep_work=keep_work,
        )
    )
    scan = assemble_scan(
        result=result,
        store=artefacts,
        settings=settings,
        project=project,
        clock=clock,
        project_root=loaded.project_root,
    )
    if resumed is not None and stored is not None:
        # A resumed scan keeps the start time and the project of its first attempt.
        scan = scan.evolve(started_at=stored.started_at, project_id=stored.project_id)
    artefacts.put(keys.SCAN_RECORD, scan)
    if recorder is not None:
        recorder.finish(scan, result.stage_runs, _findings(artefacts))
    if store is None:
        _prune_cache(layout, settings, stages=cache_on)
    return ScanOutcome(
        result=result,
        scan=scan,
        state_dir=layout.root,
        manifest_path=layout.manifest_path(scan_id),
    )


def _prune_cache(layout: StateLayout, settings: Settings, *, stages: bool) -> None:
    """Keep the cache within ``scan.cache_max_size_mb`` after a scan; never fails the scan.

    Answers of models past ``llm.cache_ttl_days`` go after every scan, one without the stage cache
    (``stages``) included.
    """
    days = settings.llm.cache_ttl_days
    try:
        if stages:
            CacheAdmin(layout).prune(
                settings.scan.cache_max_size_mb * MEGABYTE,
                settings.scan.cache_keep_scans,
                answers_max_age_days=days,
            )
        else:
            CacheAdmin(layout).prune_answers(days)
    except Exception as error:  # noqa: BLE001 - housekeeping must not lose a finished scan
        _log.warning("cache_prune_failed", error_type=type(error).__name__)


def _checked_plan(
    registry: PluginRegistry | None,
    settings: Settings,
    skip: Collection[str],
    until: str | None,
    refresh: Collection[str],
) -> RunPlan:
    plan = build_plan(
        registry or registry_from_environment(settings), settings, skip=skip, until=until
    )
    for selector in sorted(refresh):
        if not any(keys.matches_stage_selector(info, selector) for info in plan.infos.values()):
            raise PlanError("unknown_stage_selector", repr(selector))
    return plan


def _write_snapshot(
    layout: StateLayout, scan_id: str, loaded: LoadedConfig, started_at: datetime
) -> None:
    snapshot = build_snapshot(loaded, codekavach_version=codekavach_version(), now=started_at)
    text = json.dumps(snapshot.model_dump(mode="json"), indent=2, sort_keys=True) + "\n"
    atomic_write_bytes(layout.snapshot_path(scan_id), text.encode("utf-8"))


def _record_start(
    recorder: "ScanRecorder",
    project: Project,
    scan_id: str,
    started_at: datetime,
    settings: Settings,
) -> Scan:
    """Record the running scan; the returned scan is the stored one (the earlier row on resume)."""
    running = Scan.model_validate(
        {
            "id": scan_id,
            "project_id": project.id,
            "status": ScanStatus.RUNNING,
            "started_at": started_at,
            "codekavach_version": codekavach_version(),
            "config_hash": config_hash(settings),
            "privacy_level": settings.privacy.level,
        }
    )
    stale_before = started_at - timedelta(seconds=settings.scan.timeout_seconds)
    return recorder.start(project, running, stale_before=stale_before, now=started_at)


@dataclass(frozen=True, slots=True)
class _Execution:
    """What the orchestrator run and its closing records need."""

    orchestrator: Orchestrator
    plan: RunPlan
    ctx: RunContext
    checkpointer: "_Checkpointer"
    manifest_inputs: "_ManifestInputs"
    manifest_path: Path
    recorder: "ScanRecorder | None"
    clock: Callable[[], datetime]
    resumed: bool
    handle_sigint: bool = False
    keep_work: bool = False


def _execute(run: _Execution) -> PipelineResult:
    """Run the orchestrator; the checkpoint and the manifest are written however it ends."""
    ctx = run.ctx
    result: PipelineResult | None = None
    run.checkpointer.write("running", ())
    unsubscribe = ctx.events.subscribe(lambda event: run.checkpointer.on_event(event, ctx))
    signals = cancel_on_signals(ctx.cancellation) if run.handle_sigint else contextlib.nullcontext()
    try:
        with signals:
            result = run.orchestrator.run(run.plan, ctx)
        if run.resumed:
            result = dataclasses.replace(result, resumed_from_checkpoint=True)
    finally:
        unsubscribe()
        ctx.scan_root.close(keep=run.keep_work)
        failure = sys.exc_info()[1]
        status = result.status.value if result is not None else _status_after(failure, ctx)
        stage_runs = result.stage_runs if result is not None else ctx.run_log.snapshot()
        run.checkpointer.write(_CHECKPOINT_STATUS[status], stage_runs)
        manifest = run.manifest_inputs.build(
            stage_runs,
            status=status,
            finished_at=run.clock(),
            result=result,
            tool_versions=run.orchestrator.tool_versions(),
        )
        try:
            atomic_write_bytes(run.manifest_path, manifest.to_json().encode("utf-8"))
            ctx.artefacts.put(keys.MANIFEST, manifest)
        except (OSError, ArtefactError):
            _log.warning("manifest_write_failed", scan_id=ctx.scan_id)
        if result is None and run.recorder is not None:
            with contextlib.suppress(PersistenceError):  # logged; the original error propagates
                run.recorder.abort(ctx.scan_id, ScanStatus(status), run.clock())
    return result


_CHECKPOINT_EVENTS = frozenset({"stage.finished", "stage.failed", "stage.skipped"})
_CHECKPOINT_STATUS: Mapping[str, CheckpointStatus] = {
    "completed": "completed",
    "completed_with_errors": "completed_with_errors",
    "failed": "failed",
    "cancelled": "cancelled",
}


def _resumable_id(layout: StateLayout, resume: str) -> str:
    """The id of the interrupted scan that ``resume`` names.

    Raises:
        ResumeMismatchError: there is none, or it has finished. This is known without its salt.
    """
    scan_id = find_resumable(layout) if resume == LATEST else resume
    checkpoint = load_checkpoint(layout, scan_id) if scan_id is not None else None
    if scan_id is None or checkpoint is None:
        raise ResumeMismatchError(scan_id or LATEST, "checkpoint")
    if checkpoint.status == "completed":
        raise ResumeMismatchError(scan_id, "status")
    return scan_id


def _resumed_checkpoint(
    layout: StateLayout, scan_id: str, settings_fp: str, salt: ScanSalt | None, target: str
) -> Checkpoint:
    """The verified checkpoint of the scan to continue; ``salt`` is ``None`` when none is used."""
    checkpoint = load_checkpoint(layout, scan_id)
    own = "" if checkpoint is None else checkpoint.salt_fingerprint
    return verify_resume(
        checkpoint,
        scan_id=scan_id,
        codekavach_version=codekavach_version(),
        settings_fingerprint=settings_fp,
        salt_fingerprint=own if salt is None else salt.fingerprint(),
        target=target,
    )


@dataclass(slots=True)
class _Checkpointer:
    """Writes the checkpoint of the running scan; events arrive from stage threads."""

    layout: StateLayout
    template: Checkpoint
    clock: Callable[[], datetime]
    _lock: threading.Lock = dataclasses.field(default_factory=threading.Lock)

    def write(self, status: CheckpointStatus, runs: Sequence[StageRun]) -> None:
        with self._lock:
            checkpoint = self.template.model_copy(
                update={
                    "status": status,
                    "completed": completed_stages(runs),
                    "updated_at": self.clock(),
                }
            )
            try:
                write_checkpoint(self.layout, checkpoint)
            except OSError:
                _log.warning("checkpoint_write_failed", scan_id=self.template.scan_id)

    def on_event(self, event: Event, ctx: RunContext) -> None:
        if event.kind in _CHECKPOINT_EVENTS:
            self.write("running", ctx.stage_runs())


def _discard_unfinished(plan: RunPlan, store: ArtefactStore, checkpoint: Checkpoint) -> None:
    """Drop the outputs of every stage the checkpoint does not list as succeeded or cached.

    A stage interrupted by a hard kill may have written some of its outputs; the orchestrator's
    discard-on-failure did not run then, so a resumed run must not find them (I4).
    """
    reusable = checkpoint.reusable_stages()
    for info in plan.infos.values():
        if info.name in reusable:
            continue
        for key in sorted(info.provides):
            if keys.is_multi_provider(key):
                store.discard(key, part=info.name)
            else:
                store.discard(key)


def _recorder(layout: StateLayout) -> "ScanRecorder":
    from codekavach.core.store.repositories import ScanRecorder  # noqa: PLC0415 - lazy SQLAlchemy

    return ScanRecorder(layout)


def _findings(store: ArtefactStore) -> list[Finding] | None:
    """The ``findings`` artefact, or ``None`` when no stage produced a readable one."""
    if not store.has(keys.FINDINGS):
        return None
    try:
        return store.get_list(keys.FINDINGS, Finding)
    except ArtefactError:
        _log.warning("findings_unreadable", key=keys.FINDINGS)
        return None


def _registry_rows(registry: PluginRegistry | None) -> list[Any]:
    if registry is None:
        return []
    try:
        return list(registry.rows())
    except Exception:  # noqa: BLE001 - a plugin listing must not break the manifest
        return []


def _status_after(failure: BaseException | None, ctx: RunContext) -> str:
    """The status of a run whose orchestrator raised instead of returning a result."""
    if isinstance(failure, KeyboardInterrupt) or ctx.cancellation.is_cancelled:
        return ScanStatus.CANCELLED.value
    return ScanStatus.FAILED.value


@dataclass(frozen=True, slots=True)
class _ManifestInputs:
    """Everything the manifest needs that is fixed before the orchestrator runs."""

    scan_id: str
    plan: RunPlan
    registry_rows: list[Any]
    settings_fp: str
    salt_fp: str
    profile: str | None
    consent_source: ConsentSource
    started_at: datetime
    resumed: bool = False

    def build(
        self,
        stage_runs: Sequence[StageRun],
        *,
        status: str,
        finished_at: datetime | None,
        result: PipelineResult | None,
        tool_versions: Mapping[str, Mapping[str, str]],
    ) -> ScanManifest:
        counters = ManifestCounters(
            cache_hits=result.cache_hits if result else 0,
            cache_misses=result.cache_misses if result else 0,
            memo_hits=result.memo_hits if result else 0,
            memo_misses=result.memo_misses if result else 0,
            item_failures=len(result.item_failures) if result else 0,
            abandoned_threads=result.abandoned_threads if result else 0,
            egress_locked=result.egress_locked if result else False,
            resumed_from_checkpoint=self.resumed,
        )
        return build_manifest(
            scan_id=self.scan_id,
            plan=self.plan,
            stage_runs=stage_runs,
            registry_rows=self.registry_rows,
            settings_fp=self.settings_fp,
            salt_fp=self.salt_fp,
            started_at=self.started_at,
            finished_at=finished_at,
            status=status,
            counters=counters,
            profile=self.profile,
            tool_versions=tool_versions,
            consent_source=self.consent_source,
        )
