"""``AggregateStage``: from ``candidates.raw`` to ``candidates`` (E13-01, ruling O-6).

Owning epic: E13. MVP; extended by E21, which adds engine correlation, baselines and suppressions on
top of this contract.

The minimal aggregate the pipeline needs so that the ``candidates.raw`` to ``candidates`` transition
resolves: exact-fingerprint deduplication and a stable order, nothing else. Parts are read in
part-name order and the first candidate with a fingerprint wins, so the result does not depend on
which analyser finished first. The order is ``(path, start_line, rule_id)``; the payload order, the
ledger sequence and the report's finding order all inherit it, which is what makes a second run of
the same scan comparable with the first. Category ``AGGREGATE`` aborts the scan on failure, because
nothing downstream can run without ``candidates``.
"""

import contextlib
import json
import os
from collections.abc import Iterable, Mapping
from pathlib import Path

from codekavach.analysis.aggregate import baseline as baseline_file
from codekavach.analysis.aggregate import suppress
from codekavach.analysis.aggregate.correlate import correlate
from codekavach.analysis.aggregate.delta import compute_delta
from codekavach.config.paths import subdirectory_of
from codekavach.core.models import Candidate
from codekavach.core.models.errors import FingerprintInputError
from codekavach.core.models.fingerprint import rebase
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.stage import StageCategory
from codekavach.core.store.layout import atomic_write_bytes
from codekavach.ingest.filters import globs_root


def aggregate(candidates: Iterable[Candidate]) -> list[Candidate]:
    """``candidates`` without repeated fingerprints, ordered by path, start line and rule id."""
    unique: dict[str, Candidate] = {}
    for candidate in candidates:
        unique.setdefault(candidate.fingerprint, candidate)
    return sorted(
        unique.values(),
        key=lambda c: (c.primary_location.path, c.primary_location.start_line, c.rule_id),
    )


def scanned_directory(ctx: RunContext) -> str:
    """The scanned directory as a path from the project root; empty for the root itself.

    Also empty for a clone, an unpacked archive and standard input: their files are not the
    project's.
    """
    root, project = Path(ctx.source_root), Path(ctx.project_root)
    if globs_root(root, project, ctx.state_dir) is None:
        return ""
    return subdirectory_of(root, project) or ""


def from_project_root(candidate: Candidate, directory: str) -> Candidate:
    """``candidate`` with its fingerprint computed for its path from the project root.

    A candidate whose fingerprint does not follow from its basis (an engine plugin made its own)
    keeps it, and then has no basis.
    """
    basis = candidate.fingerprint_basis
    if basis is None:
        return candidate
    if basis.fingerprint(candidate.engine, candidate.rule_id) != candidate.fingerprint:
        return candidate.model_copy(update={"fingerprint_basis": None})
    if not directory:
        return candidate
    try:
        fingerprint, moved = rebase(basis, candidate.engine, candidate.rule_id, directory)
    except FingerprintInputError:  # a directory name no repository path can hold
        return candidate.model_copy(update={"fingerprint_basis": None})
    return candidate.model_copy(update={"fingerprint": fingerprint, "fingerprint_basis": moved})


def _in_directory(entry: Mapping[str, str], directory: str) -> bool:
    """Whether a baseline entry lies in the scanned directory, so that its absence means fixed."""
    return not directory or entry.get("path", "").startswith(f"{directory}/")


class AggregateStage:
    """Deduplicates and orders the raw candidates of every analyser.

    Never served from the stage cache: it reads the baseline, the suppressions file and the
    environment, which are no declared inputs. A cached result would ignore a baseline created or
    a suppression withdrawn since the last scan.
    """

    name = "aggregate"
    version = "2"
    requires = frozenset({keys.CANDIDATES_RAW})
    provides = frozenset({keys.CANDIDATES})
    category = StageCategory.AGGREGATE
    cacheable = False

    def run(self, ctx: RunContext) -> None:
        """Publish ``candidates``.

        Beyond deduplication: engines that agree are correlated into one candidate, suppressions
        (inline and ``.codekavach/suppressions.yaml``, both needing a justification) are applied,
        candidates already in the baseline (``.codekavach/baseline.json`` or
        ``CODEKAVACH_BASELINE``) are dropped as known, and what was dropped is written with its
        justification to ``aggregate-<scan id>.json`` in the scan's state directory. Set
        ``CODEKAVACH_BASELINE_UPDATE=1`` to record the current candidates as the new baseline.
        """
        parts = ctx.artefacts.get_parts(keys.CANDIDATES_RAW, Candidate)
        directory = scanned_directory(ctx)
        merged = [
            from_project_root(candidate, directory)
            for candidate in aggregate(c for name in sorted(parts) for c in parts[name])
        ]
        raw_count = len(merged)
        merged = sorted(
            correlate(merged),
            key=lambda c: (c.primary_location.path, c.primary_location.start_line, c.rule_id),
        )
        correlated = raw_count - len(merged)
        root = Path(ctx.project_root)
        rules = suppress.load_file_rules(root / ctx.config.aggregate.suppressions_file)
        merged, applied, unjustified = suppress.apply_suppressions(merged, ctx.source_root, rules)
        baseline_path = Path(
            os.environ.get("CODEKAVACH_BASELINE") or root / ctx.config.aggregate.baseline_file
        )
        known = baseline_file.load_baseline(baseline_path)
        entries = {c.fingerprint: baseline_file.known_as(c, known, directory) for c in merged}
        # An entry counts under its own fingerprint, which an older version may have written, and
        # only when this scan read its directory: elsewhere its absence says nothing.
        matched = {entry for entry in entries.values() if entry is not None}
        within = {fp for fp, e in known.items() if fp in matched or _in_directory(e, directory)}
        delta = (
            compute_delta(within, (entry or fp for fp, entry in entries.items())) if known else None
        )
        if os.environ.get("CODEKAVACH_BASELINE_UPDATE") == "1":
            baseline_file.write_baseline(baseline_path, merged)
        elif known:
            merged = [c for c in merged if entries[c.fingerprint] is None]
        ctx.artefacts.put(keys.CANDIDATES, merged)
        if ctx.state_dir is not None:
            report = {
                "correlated": correlated,
                "suppressed": [s.__dict__ for s in applied],
                "unjustified_markers": [{"path": p, "line": n} for p, n in unjustified],
                "baseline": str(baseline_path) if known else None,
                "delta": delta.as_dict() if delta else None,
                "fixed": list(delta.fixed) if delta else [],
            }
            with contextlib.suppress(OSError):
                atomic_write_bytes(
                    Path(ctx.state_dir) / f"aggregate-{ctx.scan_id}.json",
                    json.dumps(report, indent=2).encode("utf-8"),
                )
