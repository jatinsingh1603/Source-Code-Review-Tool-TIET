"""``IngestStage``: the first pipeline stage, from scan target to ``files`` and ``languages``.

Owning epic: E06.

The stage resolves the target through :func:`~codekavach.ingest.sources.selection.select_source`,
walks it with :func:`~codekavach.ingest.discovery.discover` and publishes two artefacts: ``files``
(a ``list[SourceFile]``, so ``len()`` of the stored JSON is the file count and the cache digest has
file granularity) and ``languages`` (distinct, sorted by enum value, so a change in file order
does not change it). ``UNKNOWN`` is not listed in ``languages``: it names no grammar to load.

Category ``INGEST`` fails with ``ABORT_SCAN``: without files there is nothing to scan, and
carrying on would produce an empty, reassuring report. The orchestrator publishes
``StageStarted`` and ``StageFinished``; this stage adds ``StageProgress`` events, which carry
counts only (never a path, because the event bus feeds terminals, logs and the server stream).

**Sources that own their root** (git, archive, standard input) are materialised into
``<state>/work/<scan-id>`` (mode ``0700``), which is registered on ``ctx.scan_root`` so that every
later stage reads files from it (``ctx.source_root``) and the runner removes it when the scan ends
(unless ``--keep-state``). **Narrowing** (``--subproject``, ``--diff-since``) is applied after
``discover``; a third artefact, ``ingest.coverage``, records what was left out and why. A base that
cannot be resolved scans everything and warns (``diff_base_unresolved``); a requested sub-project
that matches nothing fails the stage, because an empty scan reads as a clean one.

**The revision.** ``scan.inventory`` carries the totals of the scanned files and the commit, branch
and dirty flag of the repository they came from; the runner copies them into the ``Scan`` record
(ADR-0007). A local target asks ``git status``, also when it is a directory below the repository
root; a clone is clean by construction; an archive and standard input have no revision, even if an
archive holds a ``.git`` directory, because nothing shows that its files belong to that commit.
"""

import tempfile
import time
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from functools import partial
from pathlib import Path
from typing import Final

from codekavach.config.models.ingest import DEFAULT_REPORT_DIR
from codekavach.core.models import Language
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.stage import StageCategory
from codekavach.core.store.layout import StateLayout
from codekavach.core.store.written import is_written_report
from codekavach.ingest.diff import DiffResult, resolve_diff
from codekavach.ingest.discovery import DiscoveryReport, build_inventory, discover
from codekavach.ingest.filters import globs_root
from codekavach.ingest.gitmeta import (
    GitMetadata,
    find_repository,
    read_git_metadata,
    unfetched_submodules,
)
from codekavach.ingest.langdetect import unsupported_language
from codekavach.ingest.limits import IngestLimits, effective_ingest
from codekavach.ingest.models import SourceFile
from codekavach.ingest.options import IngestOptions
from codekavach.ingest.sources.base import Source
from codekavach.ingest.sources.git import GitSource
from codekavach.ingest.sources.selection import select_source
from codekavach.ingest.sources.workdir import remove_tree
from codekavach.ingest.subprojects import detect_subprojects, select_subprojects

PROGRESS_MIN_SECONDS: Final = 0.25
PROGRESS_MIN_FILES: Final = 500
SOURCE_DIR: Final = "source"
SHEBANG_BYTES: Final = 256


class ProgressThrottle:
    """Allows an event when both the time and the file-count spacing have passed."""

    def __init__(
        self,
        *,
        min_seconds: float = PROGRESS_MIN_SECONDS,
        min_items: int = PROGRESS_MIN_FILES,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._min_seconds = min_seconds
        self._min_items = min_items
        self._clock = clock
        self._last_time = clock()
        self._last_items = 0

    def ready(self, items: int) -> bool:
        """True (and the window restarts) when an event may be sent for ``items`` handled."""
        now = self._clock()
        if now - self._last_time < self._min_seconds or items - self._last_items < self._min_items:
            return False
        self._last_time = now
        self._last_items = items
        return True


def _target_of(ctx: RunContext) -> tuple[str, IngestOptions]:
    value = ctx.artefacts.get_json(keys.TARGET)
    target = value.get("target") if isinstance(value, dict) else None
    if not isinstance(target, str):
        raise ValueError("the scan.target artefact has no target")
    options = value.get("options") if isinstance(value, dict) else None
    return target, IngestOptions.from_mapping(options)


@contextmanager
def _scratch(ctx: RunContext) -> Iterator[Path]:
    """Where a source may copy a single-file target: the scan's state directory, else a temp dir."""
    if ctx.state_dir is not None:
        yield StateLayout(ctx.state_dir).scan_dir(ctx.scan_id) / SOURCE_DIR
        return
    with tempfile.TemporaryDirectory(prefix="codekavach-ingest-") as name:
        yield Path(name)


def _working_root(ctx: RunContext) -> tuple[Path, Path]:
    """``(root, removable)``: a fresh private directory for a source that owns its root."""
    if ctx.state_dir is not None:
        into = StateLayout(ctx.state_dir).work_dir(ctx.scan_id)
        remove_tree(into)  # a resumed scan starts from nothing
        into.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        return into, into
    holder = Path(tempfile.mkdtemp(prefix="codekavach-work-"))
    return holder / "tree", holder


def _narrow(
    ctx: RunContext,
    root: Path,
    files: list[SourceFile],
    options: IngestOptions,
    report: DiscoveryReport,
) -> list[SourceFile]:
    """Apply ``--subproject`` then ``--diff-since``, recording what each left out."""
    report.subprojects = tuple((s.path, s.kind) for s in detect_subprojects(root, files))
    kept = files
    if options.subprojects:
        kept = select_subprojects(files, options.subprojects)
        report.subproject_excluded = len(files) - len(kept)
    if options.diff_since is not None:
        if options.diff_paths is not None:  # compared by the caller, who still had both sides
            diff: DiffResult | None = DiffResult(
                base=options.diff_since, changed=frozenset(options.diff_paths), deleted=frozenset()
            )
        else:
            diff = resolve_diff(root, options.diff_since, files, state_dir=ctx.state_dir)
        if diff is None:
            report.diff_unresolved = True
            ctx.warn("diff_base_unresolved")
        else:
            before = len(kept)
            kept = [f for f in kept if f.path in diff.changed]
            report.diff_base = options.diff_since
            report.diff_excluded = before - len(kept)
            if options.include_deleted:
                report.diff_deleted = len(diff.deleted)
    return kept


def _materialise(ctx: RunContext, source: Source, target: str, limits: IngestLimits) -> Path:
    """Materialise ``target`` into a working root that ``ctx.scan_root`` removes at scan end."""
    into, removable = _working_root(ctx)
    ctx.scan_root.set(into, cleanup=lambda: remove_tree(removable))
    return source.materialise(target, limits=limits, into=into)


def _read_from_target(ctx: RunContext, target: str) -> None:
    """Make later stages read a local directory target, not the project root above it.

    ``scan sub/dir`` inside a project whose configuration lives higher up discovers the files of
    ``sub/dir`` only, so the engines' read-only view and the parsers must start there too.
    """
    path = Path(target)
    if path.is_dir() and path.resolve() != ctx.project_root.resolve():
        ctx.scan_root.set(path.resolve())


def _revision(
    ctx: RunContext, source: Source, target: str, root: Path, known_dirty: bool | None
) -> GitMetadata:
    """The commit, branch and dirty flag of the scanned files; all ``None`` where unknown."""
    if isinstance(source, GitSource):
        cloned = read_git_metadata(root)
        return cloned.model_copy(update={"dirty": None if cloned.commit is None else False})
    if source.owns_root:
        return GitMetadata()
    path = Path(target)
    repository = find_repository(path if path.is_dir() else path.parent, ctx.project_root)
    if repository is None:
        return GitMetadata()
    if known_dirty is not None:
        return read_git_metadata(repository).model_copy(update={"dirty": known_dirty})
    written = ctx.own_reports
    reports = [path for path in written if is_written_report(path, written)]
    # The default directory is an ingest exclude, so no scan reads what lies in it.
    reports.append(ctx.project_root / DEFAULT_REPORT_DIR)
    return read_git_metadata(repository, check_dirty=True, exclude=reports)


def _inventory(files: list[SourceFile], revision: GitMetadata) -> dict[str, object]:
    """The ``scan.inventory`` record: totals and revision, with no path and no remote."""
    totals = build_inventory(files)
    return {
        "git_commit": revision.commit,
        "git_branch": revision.branch,
        "git_dirty": revision.dirty,
        "file_count": totals.total_files,
        "line_count": totals.total_lines,
        "bytes": totals.total_bytes,
        "by_language": {language.value: lines for language, lines in totals.languages},
    }


class IngestStage:
    """Discovers, filters and classifies the files of the scan target."""

    name = "ingest"
    version = "3"
    requires = frozenset({keys.TARGET})
    provides = frozenset({keys.FILES, keys.LANGUAGES, keys.INGEST_COVERAGE, keys.INVENTORY})
    category = StageCategory.INGEST

    def run(self, ctx: RunContext) -> None:
        """Write ``files`` and ``languages`` for the target in the ``scan.target`` artefact."""
        target, options = _target_of(ctx)
        source = select_source(target, options)
        limits = IngestLimits.from_settings(effective_ingest(ctx.config))
        throttle = ProgressThrottle()

        def checkpoint(done: int, total: int) -> None:
            ctx.check_cancelled()
            if throttle.ready(done):
                ctx.emit_progress(done, total, "files")

        report = DiscoveryReport()
        find = partial(
            discover,
            settings=ctx.config,
            on_candidate=checkpoint,
            report=report,
            own_output=ctx.own_output,
            own_reports=ctx.own_reports,
        )
        if source.owns_root:
            root = _materialise(ctx, source, target, limits)
            files = find(root, project_root=globs_root(root, ctx.project_root, ctx.state_dir))
        else:
            with _scratch(ctx) as into:
                root = source.materialise(target, limits=limits, into=into)
                files = find(root, project_root=globs_root(root, ctx.project_root, ctx.state_dir))
            _read_from_target(ctx, target)
        report.submodules_not_scanned = unfetched_submodules(root)
        if report.submodules_not_scanned:
            ctx.warn("submodules_not_scanned")
        files = _narrow(ctx, root, files, options, report)
        report.unsupported = dict(
            Counter(
                name
                for file in files
                if file.language is Language.UNKNOWN
                and (name := _unsupported(root, file.path)) is not None
            )
        )

        languages = sorted({f.language for f in files} - {Language.UNKNOWN}, key=_by_value)
        ctx.emit_progress(len(files), len(files), "files")
        if not files:
            ctx.warn("no_files_found")
        revision = _revision(ctx, source, target, root, options.dirty)
        ctx.artefacts.put(keys.FILES, files)
        ctx.artefacts.put(keys.LANGUAGES, languages)
        ctx.artefacts.put(keys.INGEST_COVERAGE, report.as_record())
        ctx.artefacts.put(keys.INVENTORY, _inventory(files, revision))


def _unsupported(root: Path, path: str) -> str | None:
    """The language of ``path`` when no analysis covers it; a bare name is read for ``#!``."""
    if "." in path.rsplit("/", 1)[-1]:
        return unsupported_language(path)
    try:
        with (root / path).open("rb") as handle:
            return unsupported_language(path, handle.read(SHEBANG_BYTES))
    except OSError:
        return None


def _by_value(language: Language) -> str:
    return language.value
