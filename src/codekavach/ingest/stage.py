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
(unless ``--keep-state``). **Narrowing** (``--subproject``, ``--diff-files-only``) is applied after
``discover``; a third artefact, ``ingest.coverage``, records what was left out and why. A requested
sub-project that matches nothing fails the stage, because an empty scan reads as a clean one.
A target that is one file is read where it lies, and nothing beside it is.

**A change** (``--diff-since``) is described in ``ingest.change_set``: the base and the changed
lines. The whole tree stays in ``files``, because a change can break code it does not touch; only
``--diff-files-only`` leaves the unchanged files out. A base that cannot be resolved warns
(``diff_base_unresolved``) and every finding then counts as one of the change.

**The revision.** ``scan.inventory`` carries the totals of the scanned files and the commit, branch
and dirty flag of the repository they came from; the runner copies them into the ``Scan`` record
(ADR-0007). A local target asks ``git status``, also when it is a directory below the repository
root; a clone is clean by construction; an archive and standard input have no revision, even if an
archive holds a ``.git`` directory, because nothing shows that its files belong to that commit.
"""

import tempfile
import time
from collections import Counter
from collections.abc import Callable, Sequence
from functools import partial
from pathlib import Path
from typing import Final

from codekavach.config.models.ingest import DEFAULT_REPORT_DIR
from codekavach.core.models import ChangeSet, Language
from codekavach.core.notices import changed_left_out_notice, ignore_rules_notice
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.stage import StageCategory
from codekavach.core.store.layout import StateLayout
from codekavach.core.store.usage import add_notices
from codekavach.core.store.written import is_written_report
from codekavach.ingest.base_tree import BaseTreeError, base_names, export_base
from codekavach.ingest.diff import change_set
from codekavach.ingest.discovery import DiscoveryReport, build_inventory, discover
from codekavach.ingest.filters import CODEKAVACH_IGNORE_FILE, GITIGNORE_FILE, globs_root
from codekavach.ingest.gitmeta import (
    GitMetadata,
    find_repository,
    read_git_metadata,
    unfetched_submodules,
)
from codekavach.ingest.langdetect import is_source_name, unsupported_language
from codekavach.ingest.limits import IngestLimits, effective_ingest
from codekavach.ingest.models import SourceFile
from codekavach.ingest.options import IngestOptions
from codekavach.ingest.sources.base import Source
from codekavach.ingest.sources.git import GitSource
from codekavach.ingest.sources.local import LocalPathSource
from codekavach.ingest.sources.selection import select_source
from codekavach.ingest.sources.workdir import remove_tree
from codekavach.ingest.subprojects import detect_subprojects, select_subprojects

PROGRESS_MIN_SECONDS: Final = 0.25
PROGRESS_MIN_FILES: Final = 500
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


def _working_root(ctx: RunContext) -> tuple[Path, Path]:
    """``(root, removable)``: a fresh private directory for a source that owns its root."""
    if ctx.state_dir is not None:
        into = StateLayout(ctx.state_dir).work_dir(ctx.scan_id)
        remove_tree(into)  # a resumed scan starts from nothing
        into.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        return into, into
    holder = Path(tempfile.mkdtemp(prefix="codekavach-work-"))
    return holder / "tree", holder


def _hidden_by_change(
    ctx: RunContext,
    root: Path,
    files: Sequence[SourceFile],
    change: ChangeSet,
    *,
    find: Callable[..., list[SourceFile]],
    report: DiscoveryReport,
) -> list[SourceFile]:
    """The files that only the ignore rules of the change itself keep out of the scan.

    A pull request that adds a file and a rule that ignores it would otherwise pass unread. A file
    neither the base nor the change holds (new build output that is ignored now) stays out.
    """
    named = (*change.by_path(), *change.deleted, *(f.previous_path or "" for f in change.files))
    if not any(_is_ignore_file(path) for path in named):
        return []
    limits = IngestLimits.from_settings(effective_ingest(ctx.config))
    known = set(change.by_path())
    with tempfile.TemporaryDirectory(prefix="codekavach-ignore-") as scratch:
        if change.kind == "commit" and change.commit is not None:
            rules = Path(scratch) / "rules"
            try:
                known |= base_names(root, change.commit, limits)
                export_base(root, change.commit, rules, limits=limits, wanted=_is_ignore_file)
            except BaseTreeError as error:
                ctx.warn(error.code)
                rules.mkdir(parents=True, exist_ok=True)  # no rule at all hides nothing
        elif change.kind == "tree" and change.tree is not None:
            rules = Path(change.tree)
            known |= {path for path in named if (rules / path).is_file()}
        else:
            return []
        seen, again = {file.path for file in files}, DiscoveryReport()
        found = [
            file
            for file in find(root, report=again, ignore_root=rules)
            if file.path not in seen
            and (file.path in known or (change.tree and (rules / file.path).is_file()))
        ]
    report.unread |= again.unread
    report.closed |= again.closed
    if found and ctx.state_dir is not None:
        add_notices(ctx.state_dir, ctx.scan_id, [ignore_rules_notice(len(found))])
    return found


def _is_ignore_file(path: str) -> bool:
    return path == CODEKAVACH_IGNORE_FILE or path.rsplit("/", 1)[-1] == GITIGNORE_FILE


def _narrow(
    ctx: RunContext,
    root: Path,
    files: list[SourceFile],
    options: IngestOptions,
    report: DiscoveryReport,
    *,
    find: Callable[..., list[SourceFile]],
) -> tuple[list[SourceFile], ChangeSet]:
    """Apply ``--subproject`` and ``--diff-files-only``, recording what each left out."""
    change = ChangeSet()
    if options.diff_since is not None:
        # What the caller compared, or what this stage finds while it still has both sides.
        change = options.diff_change or change_set(
            root, options.diff_since, files, state_dir=ctx.state_dir
        )
        if more := _hidden_by_change(ctx, root, files, change, find=find, report=report):
            files = sorted([*files, *more], key=lambda f: f.path.encode("utf-8"))
    report.subprojects = tuple((s.path, s.kind) for s in detect_subprojects(root, files))
    kept = files
    if options.subprojects:
        kept = select_subprojects(files, options.subprojects)
        report.subproject_excluded = len(files) - len(kept)
    if options.diff_since is None:
        return kept, change
    if not change.resolved:
        report.diff_unresolved = True
        ctx.warn("diff_base_unresolved")
        return kept, change.model_copy(update={"unread": tuple(sorted(report.unread))})
    report.diff_base = options.diff_since
    # A file that an earlier scan read and this one cannot is missing here, as a deleted one is.
    unread = report.unread.intersection([*change.by_path(), *change.deleted])
    unread |= {p for p in change.by_path() if is_source_name(p) and report.in_closed_directory(p)}
    change = change.model_copy(update={"unread": tuple(sorted(unread))})
    left_out = {p for p in change.by_path() if is_source_name(p)} - unread - {f.path for f in files}
    if left_out and ctx.state_dir is not None:
        add_notices(ctx.state_dir, ctx.scan_id, [changed_left_out_notice(len(left_out))])
    if options.include_deleted:
        report.diff_deleted = len(change.deleted)
    if options.diff_files_only or change.kind == "files":
        before, paths = len(kept), change.by_path()
        kept = [f for f in kept if f.path in paths]
        report.diff_excluded = before - len(kept)
        change = change.model_copy(update={"files_only": True})
    return kept, change


def _materialise(ctx: RunContext, source: Source, target: str, limits: IngestLimits) -> Path:
    """Materialise ``target`` into a working root that ``ctx.scan_root`` removes at scan end."""
    into, removable = _working_root(ctx)
    ctx.scan_root.set(into, cleanup=lambda: remove_tree(removable))
    return source.materialise(target, limits=limits, into=into)


def _read_from_target(ctx: RunContext, target: str) -> None:
    """Make later stages read a local directory target, not the project root above it.

    ``scan sub/dir`` inside a project whose configuration lives higher up discovers the files of
    ``sub/dir`` only, so the engines' read-only view and the parsers must start there too. A
    single file is read from the directory that holds it.
    """
    path = Path(target).resolve()
    directory = path if path.is_dir() else path.parent
    if directory != ctx.project_root.resolve():
        ctx.scan_root.set(directory)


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
    version = "4"
    requires = frozenset({keys.TARGET})
    provides = frozenset(
        {keys.FILES, keys.LANGUAGES, keys.INGEST_COVERAGE, keys.CHANGE_SET, keys.INVENTORY}
    )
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
            root = source.materialise(target, limits=limits, into=Path())
            only = LocalPathSource.only(target)
            report.single_file = only is not None
            find = partial(find, only=only)
            files = find(root, project_root=globs_root(root, ctx.project_root, ctx.state_dir))
            _read_from_target(ctx, target)
        report.submodules_not_scanned = unfetched_submodules(root)
        if report.submodules_not_scanned:
            ctx.warn("submodules_not_scanned")
        project = globs_root(root, ctx.project_root, ctx.state_dir)
        files, change = _narrow(
            ctx, root, files, options, report, find=partial(find, project_root=project)
        )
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
        ctx.artefacts.put(keys.CHANGE_SET, change)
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
