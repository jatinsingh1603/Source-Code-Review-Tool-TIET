"""``AnalyseEnginesStage``: external engines to a part of ``candidates.raw`` (E14-01).

Owning epic: E14.

The stage selects the engines for the scan (``engines.enabled``, ``engines.disabled`` and
``engines.options`` only), makes a read-only view of the source with each engine's own
configuration files hidden, runs the engines concurrently under the sandbox, and publishes their
candidates as this stage's part of the multi-provider ``candidates.raw`` key.

**Which switches.** ``engines.native.rules``, ``native.taint``, ``native.secrets``, ``native.sca``
and ``native.iac`` govern CodeKavach's own analysers and are not read here. The two sets of
switches share a settings section; do not wire the wrong one.

**Degrading.** An unavailable, timed-out, crashing, truncated or blocked engine never aborts the
scan. It is recorded with ``ctx.fail_item(engine_id, code)`` where ``code`` is one of the closed
set ``engine_unavailable``, ``engine_timeout``, ``engine_error``, ``engine_output_truncated``,
``engine_licence_blocked`` and ``engine_sandbox_error``, so the report can say which engine did not
run and why. Engine output is never put into a code or a log line: it quotes client code. This is
invariant I4 read for engines: degrade and report, never silently skip.

The stage is not cacheable as a whole, because a cached "engine unavailable" must not hide an
engine installed afterwards. Each engine's candidates are cached on their own by the scheduler.
"""

import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path, PurePosixPath
from typing import Final

from codekavach.analysis.engines.base import EngineAdapter, EngineProbe, EngineRun
from codekavach.analysis.engines.errors import CODE_ERROR
from codekavach.analysis.engines.manifest import ManifestEntry
from codekavach.analysis.engines.registry import EngineRegistry, default_registry
from codekavach.analysis.engines.sandbox import SandboxSet, build_sandboxes
from codekavach.analysis.engines.scheduler import run_all
from codekavach.analysis.engines.worktree import (
    materialise_readonly,
    neutralise_repo_config,
    neutralise_silencers,
    obeyed_silencers,
    remove_view,
)
from codekavach.config import Settings
from codekavach.core.log import get_logger
from codekavach.core.models import Candidate, Language
from codekavach.core.notices import engine_notice
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.stage import FailurePolicy, StageCategory
from codekavach.core.store.usage import add_notices
from codekavach.ingest.filters import Exclusions, globs_root
from codekavach.ingest.models import SourceFile

UNKNOWN_ID_WARNING: Final = "engine_unknown_id"
_NARROWED: Final = ("diff_excluded", "subproject_excluded", "single_file")
_log = get_logger("codekavach.analysis.engines.stage")


class AnalyseEnginesStage:
    """Runs the selected external engines and contributes their candidates."""

    name = "analyse-engines"
    version = "2"
    requires = frozenset({keys.FILES})
    optional_requires = frozenset({keys.LANGUAGES, keys.INGEST_COVERAGE})
    provides = frozenset({keys.CANDIDATES_RAW})
    category = StageCategory.ANALYSE
    failure_policy = FailurePolicy.DEGRADE
    cacheable = False

    def __init__(
        self,
        registry: EngineRegistry | None = None,
        *,
        sandboxes: Callable[[Settings], SandboxSet] = build_sandboxes,
        manifest: dict[str, ManifestEntry] | None = None,
        discover_plugins: bool = True,
    ) -> None:
        self._registry = registry if registry is not None else default_registry()
        self._sandboxes = sandboxes
        self._manifest = manifest
        self._discover = discover_plugins

    def run(self, ctx: RunContext) -> None:
        """Publish this stage's part of ``candidates.raw``."""
        files = sorted(ctx.artefacts.get_list(keys.FILES, SourceFile), key=lambda f: f.path)
        languages = sorted({f.language for f in files} - {Language.UNKNOWN}, key=_by_value)
        if self._discover:
            self._registry.load_plugins(ctx.config)
        probes: dict[str, EngineProbe] = {}

        def probe(adapter: EngineAdapter) -> EngineProbe:
            if adapter.spec.id not in probes:
                probes[adapter.spec.id] = adapter.probe(ctx.config)
            return probes[adapter.spec.id]

        resolution = self._registry.resolve(
            ctx.config, languages, probe=probe, manifest=self._manifest
        )
        if resolution.unknown_ids:
            ctx.warn(UNKNOWN_ID_WARNING)
        for engine_id in resolution.unknown_ids:
            # A misspelt id among the disabled ones changes nothing that was asked for.
            if engine_id in ctx.config.engines.enabled:
                ctx.fail_item(engine_id, UNKNOWN_ID_WARNING)
        for engine_id, error in resolution.blocked:
            ctx.fail_item(engine_id, error.code)
        candidates: list[Candidate] = []
        if resolution.adapters:
            candidates = self._run_engines(ctx, resolution.adapters, languages, files)
        ctx.artefacts.put_part(keys.CANDIDATES_RAW, self.name, candidates)

    def _run_engines(
        self,
        ctx: RunContext,
        adapters: tuple[EngineAdapter, ...],
        languages: list[Language],
        files: list[SourceFile],
    ) -> list[Candidate]:
        sandboxes = self._sandboxes(ctx.config)
        scratch = Path(tempfile.mkdtemp(prefix="ck-engine-view-"))
        work_dir = (
            ctx.state_dir / "engines" / ctx.scan_id
            if ctx.state_dir is not None
            else scratch / "run"
        )
        try:
            views = _views(ctx, adapters, scratch, files)
            silenced = {
                engine
                for view in sorted(set(views.values()))
                for engine in obeyed_silencers(
                    view, [a.spec for a in adapters if views[a.spec.id] == view]
                )
            }
            runs = run_all(
                adapters,
                ctx,
                languages=languages,
                files=files,
                view=views,
                work_dir=work_dir,
                sandboxes=sandboxes,
                manifest=self._manifest,
            )
        finally:
            remove_view(scratch)
        reviewed = _reviewed(ctx, files)
        found: list[Candidate] = []
        for done, run in enumerate(runs, start=1):
            _log.info(
                "engine_run",
                engine=run.engine,
                status=run.status,
                cached=run.cached,
                seconds=round(run.duration_seconds, 3),
            )
            _tell(ctx, run, silenced=run.engine in silenced)
            if run.status != "skipped" and (run.status != "ok" or run.error_code):
                ctx.fail_item(run.engine, run.error_code or CODE_ERROR)
            # An engine also sees files that only help it to understand the reviewed ones.
            found.extend(c for c in run.candidates if reviewed(c.primary_location.path))
            ctx.emit_progress(done, len(runs), "engines")
        for note in sandboxes.notes:
            ctx.warn(note)
        return found


def _tell(ctx: RunContext, run: EngineRun, *, silenced: bool) -> None:
    """Keep what an engine did not look at with the scan, as a notice.

    An event holds a code and no sentence, so a note cannot be a warning event.
    """
    said = [run.note] if run.note else []
    if any(_degraded(candidate) for candidate in run.candidates):
        said.append(
            f"{run.engine} could not load the module graph and reported from the syntax tree "
            "only, so its coverage of this code is reduced."
        )
    if silenced and run.status == "ok":
        said.append(
            f"The code tells {run.engine} to leave out results, and {run.engine} obeys that. What "
            "it left out is not in this scan."
        )
    if said and ctx.state_dir is not None:
        add_notices(ctx.state_dir, ctx.scan_id, [engine_notice(run.engine, " ".join(said))])


def _exclusions(ctx: RunContext, *, build_inputs: bool = False) -> Exclusions:
    project = globs_root(ctx.source_root, ctx.project_root, ctx.state_dir)
    return Exclusions(ctx.config, ctx.source_root, project, build_inputs=build_inputs)


def _views(
    ctx: RunContext, adapters: Sequence[EngineAdapter], scratch: Path, files: Sequence[SourceFile]
) -> dict[str, Path]:
    """The read-only copy of the source for each engine id, one copy per kind of engine.

    A file that discovery read is never hidden: in a change scan it reads files that only the
    ignore rules of the change itself would hide.
    """
    views: dict[str, Path] = {}
    shown = {file.path for file in files}
    shown |= {parent.as_posix() for path in shown for parent in PurePosixPath(path).parents}
    for build_inputs in (False, True):
        group = [a for a in adapters if a.spec.sees_build_inputs is build_inputs]
        if not group:
            continue
        into = scratch / ("with-build-inputs" if build_inputs else "source")
        into.mkdir()
        view = materialise_readonly(
            ctx.source_root,
            into=into,
            leave_out=ctx.own_output,
            own_reports=ctx.own_reports,
            excluded=_hides(_exclusions(ctx, build_inputs=build_inputs), shown),
        )
        neutralise_silencers(view, [adapter.spec for adapter in group])
        for adapter in group:
            hidden = neutralise_repo_config(view, adapter.spec)
            if hidden:
                _log.info("engine_config_hidden", engine=adapter.spec.id, count=len(hidden))
            views[adapter.spec.id] = view
    return views


def _hides(rules: Exclusions, shown: set[str]) -> Callable[[str, bool], bool]:
    return lambda path, is_dir: path not in shown and rules.hides(path, is_dir)


def _reviewed(ctx: RunContext, files: Sequence[SourceFile]) -> Callable[[str], bool]:
    """Whether a finding in a file belongs to this scan.

    A file discovery excluded does not. A scan narrowed to a diff or a sub-project reviews the
    files it kept and no others; every other scan also keeps a finding in a file it could not read
    itself, such as one above the size limit.
    """
    rules = _exclusions(ctx)
    key = keys.INGEST_COVERAGE
    record = ctx.artefacts.get_json(key) if ctx.artefacts.has(key) else None
    narrowed = isinstance(record, dict) and any(record.get(name) for name in _NARROWED)
    kept = {file.path for file in files}
    return lambda path: path in kept or (not narrowed and rules.admits(path))


def _degraded(candidate: Candidate) -> bool:
    return any(key == "engine.degraded" for key, _ in candidate.properties)


def _by_value(language: Language) -> str:
    return language.value
