"""``AnalyseBaseStage``: what the analysers find in the base of a change (ADR-0028).

Owning epic: E13 (extended by E21).

The base is exported into a private directory below the state directory and read by the
deterministic stages of the same scan (:mod:`codekavach.core.pipeline.second_tree`). What stays of
it is the identity of each result and the text of the suppressions and baseline files; the
directory is removed at the end, also after a failure. Nothing of the base is sliced, mapped, sent
or written to the ledger, because no privacy or model stage runs on it.

The stage waits for the analysers of the scan: their results per file are then in the item memo, so
the files the change did not touch are not analysed again. When they found nothing there is nothing
to compare and the base is not read.

**Honest gaps.** A base that cannot be read, an analyser that failed on it and an engine that did
not run on it are recorded, and every finding they leave open counts as one of the change. The
stage degrades for the same reason: if it fails, no finding is called old.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from codekavach import __version__
from codekavach.analysis.aggregate.change import SourceText, base_candidates
from codekavach.analysis.aggregate.rule_files import (
    RuleFiles,
    reviews_project,
    scanned_directory,
)
from codekavach.analysis.aggregate.suppress import SourceLines, inline_marker, read_rule_text
from codekavach.analysis.secrets.stage import searches_history
from codekavach.config.snapshot import settings_fingerprint
from codekavach.core.models import (
    AggregateDecisions,
    BaseAnalysis,
    Candidate,
    ChangeSet,
    Scan,
)
from codekavach.core.notices import base_incomplete_notice, base_unknown_notice
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.items import ENGINE_STAGE
from codekavach.core.pipeline.second_tree import SecondTree
from codekavach.core.pipeline.stage import FailurePolicy, StageCategory
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.base import ArtefactError, ArtefactStore
from codekavach.core.store.layout import StateLayout, StateLayoutError
from codekavach.core.store.usage import add_notices
from codekavach.ingest.base_tree import BaseTreeError, export_base
from codekavach.ingest.gitmeta import run_read_only
from codekavach.ingest.limits import IngestLimits, effective_ingest
from codekavach.ingest.sources.workdir import private_directory, remove_tree

HISTORY_TIMEOUT_SECONDS = 60.0


class AnalyseBaseStage:
    """Runs the deterministic analysers on the base of a change scan."""

    name = "analyse-base"
    version = "1"
    requires = frozenset({keys.CHANGE_SET})
    optional_requires = frozenset({keys.CANDIDATES_RAW})
    provides = frozenset({keys.BASE_ANALYSIS})
    category = StageCategory.ANALYSE
    failure_policy = FailurePolicy.DEGRADE
    cacheable = False

    def run(self, ctx: RunContext) -> None:
        """Publish ``analysis.base``."""
        change = ctx.artefacts.get(keys.CHANGE_SET, ChangeSet)
        result = BaseAnalysis()
        if change.asked:
            result = self._analyse(ctx, change)
            _tell(ctx, change, result)
        ctx.artefacts.put(keys.BASE_ANALYSIS, result)

    def _analyse(self, ctx: RunContext, change: ChangeSet) -> BaseAnalysis:
        if not change.resolved:
            return BaseAnalysis(reason="base_not_found")
        if not _found_anything(ctx.artefacts):
            return BaseAnalysis(compared=not change.files_only)
        if change.kind == "files" or ctx.state_dir is None:
            return BaseAnalysis(reason="base_not_available")
        return _from_scan(ctx, change) if change.kind == "scan" else self._read(ctx, change)

    def _read(self, ctx: RunContext, change: ChangeSet) -> BaseAnalysis:
        """Run the analysers on the exported base, or read its rule files only."""
        try:
            with _exported(ctx, change) as (project, target, files, state):
                known = _rule_texts(files, project, ctx, change)
                if change.files_only:
                    return known.model_copy(update={"reason": "files_only"})
                if ctx.analyse_tree is None:
                    return known.model_copy(update={"reason": "base_not_available"})
                second = ctx.analyse_tree(ctx, project_root=project, target=target, state_dir=state)
                return _reduced(second, known, _commits(ctx, change))
        except BaseTreeError as error:
            return BaseAnalysis(reason=error.code)


def _tell(ctx: RunContext, change: ChangeSet, result: BaseAnalysis) -> None:
    """Keep with the scan what the comparison leaves open."""
    if ctx.state_dir is None or change.files_only:
        return
    unknown = (*result.unknown_engines, *result.unknown_stages)
    if not result.compared:
        ctx.warn("base_not_compared")
        notices = [base_unknown_notice(result.reason or "")]
    elif unknown:
        ctx.warn("base_incomplete")
        notices = [base_incomplete_notice(unknown)]
    else:
        return
    add_notices(ctx.state_dir, ctx.scan_id, notices)


def _found_anything(store: ArtefactStore) -> bool:
    return store.has(keys.CANDIDATES_RAW) and any(
        store.get_parts(keys.CANDIDATES_RAW, Candidate).values()
    )


@contextmanager
def _exported(ctx: RunContext, change: ChangeSet) -> Iterator[tuple[Path, Path, RuleFiles, Path]]:
    """``(project root, scanned directory, rule files, state directory)`` of the base.

    The layout below the project root is kept, so that ``scan.exclude`` and the fingerprints of a
    sub-directory scan mean the same in both trees.
    """
    assert ctx.state_dir is not None  # noqa: S101 - the caller checked
    files, directory = RuleFiles.of(ctx), scanned_directory(ctx)
    work = StateLayout(ctx.state_dir).base_dir(ctx.scan_id)
    remove_tree(work)
    try:
        state = private_directory(work / "state")
        if change.kind == "tree" and change.tree is not None:
            target = Path(change.tree)
            if not target.is_dir():
                raise BaseTreeError("base_not_readable")
            yield target, target, files, state
            return
        tree = private_directory(work / "tree")
        limits = IngestLimits.from_settings(effective_ingest(ctx.config))
        target = private_directory(tree / directory) if directory else tree
        commit = change.commit or ""
        if change.files_only:
            names = {files.in_project(files.suppressions), files.in_project(files.baseline)}
            if not directory:
                export_base(
                    Path(ctx.source_root), commit, tree, limits=limits, wanted=names.__contains__
                )
        else:
            export_base(
                Path(ctx.source_root),
                commit,
                target,
                limits=limits,
                checkpoint=ctx.check_cancelled,
            )
        yield tree, target, files, state
    finally:
        remove_tree(work)


def _rule_texts(
    files: RuleFiles, project: Path, ctx: RunContext, change: ChangeSet
) -> BaseAnalysis:
    """What the suppressions and the baseline file say in the base."""
    if not reviews_project(ctx):
        return BaseAnalysis(rule_files="outside")  # a clone; the files are the operator's
    names = {
        "suppressions": files.in_project(files.suppressions),
        "baseline": files.in_project(files.baseline),
    }
    if change.kind == "commit" and scanned_directory(ctx):
        limits = IngestLimits.from_settings(effective_ingest(ctx.config))
        wanted = {name for name in names.values() if name is not None}
        try:
            export_base(
                Path(ctx.project_root),
                change.commit or "",
                project,
                limits=limits,
                wanted=wanted.__contains__,
            )
        except BaseTreeError:
            # The scanned directory is a repository of its own, and the change cannot reach them.
            return BaseAnalysis(rule_files="outside")
    texts = {
        kind: None if name is None else read_rule_text(project / name)[0]
        for kind, name in names.items()
    }
    return BaseAnalysis(
        rule_files="compared", suppressions=texts["suppressions"], baseline=texts["baseline"]
    )


def _reduced(second: SecondTree, known: BaseAnalysis, commits: tuple[str, ...]) -> BaseAnalysis:
    """The results of the second tree as ``analysis.base``."""
    parts: dict[str, list[Candidate]] = {}
    if second.artefacts.has(keys.CANDIDATES_RAW):
        parts = second.artefacts.get_parts(keys.CANDIDATES_RAW, Candidate)
    lines = SourceLines(second.root)

    def silenced(candidate: Candidate) -> bool:
        text = lines(candidate.primary_location.path)
        return bool(text) and inline_marker(text, candidate) is not None

    return known.model_copy(
        update={
            "compared": True,
            "candidates": base_candidates(
                (c for name in sorted(parts) for c in parts[name]),
                SourceText(second.root),
                silenced,
            ),
            "unknown_stages": tuple(sorted(set(second.analysers) - set(parts))),
            "unknown_engines": tuple(
                sorted({f.item_id for f in second.failures if f.stage == ENGINE_STAGE})
            ),
            "commits": commits,
        }
    )


def _commits(ctx: RunContext, change: ChangeSet) -> tuple[str, ...]:
    """The commits of the base that the search of the history covers, as it names them."""
    if change.commit is None or not searches_history(ctx.config):
        return ()
    listed = run_read_only(
        Path(ctx.source_root),
        "rev-list",
        f"-n{ctx.config.secrets.history_max_commits}",
        change.commit,
        timeout=HISTORY_TIMEOUT_SECONDS,
    )
    if listed is None or listed.returncode != 0:
        return ()
    return tuple(line[:12] for line in listed.stdout.decode("ascii", "replace").split())


def _from_scan(ctx: RunContext, change: ChangeSet) -> BaseAnalysis:
    """What the records of the earlier scan ``change.base`` say; its source is gone."""
    if ctx.state_dir is None:
        return BaseAnalysis(reason="base_not_available")
    try:
        store = OnDiskArtefactStore.open_existing(StateLayout(ctx.state_dir), change.base or "")
        scan = store.get(keys.SCAN_RECORD, Scan)
        parts = store.get_parts(keys.CANDIDATES_RAW, Candidate)
        failures = store.get_json(keys.ITEM_FAILURES) if store.has(keys.ITEM_FAILURES) else []
        decided = (
            store.get(keys.DECISIONS, AggregateDecisions) if store.has(keys.DECISIONS) else None
        )
    except (ArtefactError, StateLayoutError, OSError, ValueError):
        return BaseAnalysis(reason="base_not_readable")
    inline = {
        str(item.candidate_id)
        for item in (decided.decisions if decided else ())
        if item.decision.source == "inline" and item.decision.in_effect
    }
    unchanged = decided is not None and decided.rule_digests == RuleFiles.of(ctx).digests()
    commits = {
        value
        for candidates in parts.values()
        for candidate in candidates
        for name, value in candidate.properties
        if name == "secret.commit"
    }
    return BaseAnalysis(
        compared=True,
        same_tool=(
            scan.config_hash == settings_fingerprint(ctx.config)
            and scan.codekavach_version == __version__
            and scan.subdirectory == (scanned_directory(ctx) or None)
        ),
        candidates=base_candidates(
            (c for name in sorted(parts) for c in parts[name]), None, lambda c: str(c.id) in inline
        ),
        unknown_engines=tuple(
            str(item.get("item_id"))
            for item in (failures if isinstance(failures, list) else ())
            if isinstance(item, dict) and item.get("stage") == ENGINE_STAGE
        ),
        commits=tuple(sorted(commits)),
        rule_files=("unchanged" if unchanged else "unknown" if reviews_project(ctx) else "outside"),
    )


__all__ = ["AnalyseBaseStage"]
