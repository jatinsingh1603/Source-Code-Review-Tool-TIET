"""Summaries of unchanged code are reused, and a change below a caller invalidates it (E17-03)."""

from pathlib import Path

from codekavach.analysis.taint.cache import catalogue_digest
from codekavach.analysis.taint.interproc import (
    SummaryCache,
    compute_summaries,
)
from codekavach.analysis.taint.summary import FunctionSummary
from codekavach.core.pipeline.memo import DiskItemMemo
from codekavach.core.store.layout import StateLayout
from tests.unit.analysis.taint.test_interproc import REPO, SETTINGS, _project

FILES = {path: f"key-of-{path}" for path in REPO}


def _run(
    tmp_path: Path, files: dict[str, str]
) -> tuple[dict[tuple[str, str], FunctionSummary], int, int]:
    index, _, bindings = _project(REPO)
    memo = DiskItemMemo(StateLayout(tmp_path / "state"))
    summaries = compute_summaries(
        index,
        lambda path: bindings[path],
        SETTINGS,
        cache=SummaryCache(memo, files, catalogue_digest(())),
    )
    stats = memo.stats()
    return summaries, stats.hits, stats.misses


def test_a_warm_run_reads_every_component_back(tmp_path: Path) -> None:
    cold, hits, misses = _run(tmp_path, FILES)
    assert hits == 0 and misses == len(cold)
    warm, hits, misses = _run(tmp_path, FILES)
    assert misses == 0 and hits == len(warm)
    assert warm == cold


def test_a_changed_file_recomputes_it_and_its_callers_only(tmp_path: Path) -> None:
    cold, _, _ = _run(tmp_path, FILES)
    changed = {**FILES, "svc/views.py": "other-content"}
    _, hits, misses = _run(tmp_path, changed)
    assert misses == sum(1 for path, _ in cold if path == "svc/views.py")
    assert hits == len(cold) - misses
    _, hits, misses = _run(tmp_path, {**FILES, "svc/repo.py": "other-content"})
    callers = {"show", "safe"}
    recomputed = [k for k in cold if k[0] == "svc/repo.py" or k[1] in callers]
    assert misses == len(recomputed)
