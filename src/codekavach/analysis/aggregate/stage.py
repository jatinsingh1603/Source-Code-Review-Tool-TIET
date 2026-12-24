"""``AggregateStage``: from ``candidates.raw`` to ``candidates`` (E13-01, ruling O-6).

Owning epic: E13. MVP; extended by E21, which adds engine correlation, baselines and suppressions on
top of this contract.

Exact fingerprints are deduplicated, engines that agree are correlated, and the order is stable. No
candidate is left out because of a suppression or the baseline: ``aggregate.decisions`` says so
instead (ADR-0029). Parts are read in
part-name order and the first candidate with a fingerprint wins, so the result does not depend on
which analyser finished first. The order is ``(path, start_line, rule_id)``; the payload order, the
ledger sequence and the report's finding order all inherit it, which is what makes a second run of
the same scan comparable with the first. Category ``AGGREGATE`` aborts the scan on failure, because
nothing downstream can run without ``candidates``.
"""

import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from codekavach.analysis.aggregate import baseline as baseline_file
from codekavach.analysis.aggregate import suppress
from codekavach.analysis.aggregate.change import (
    SourceText,
    classify,
    silenced_keys,
    was_silenced,
)
from codekavach.analysis.aggregate.correlate import correlate
from codekavach.analysis.aggregate.delta import compute_delta
from codekavach.analysis.aggregate.rule_files import UPDATE_ENV, RuleFiles, scanned_directory
from codekavach.analysis.decisions import without_undeclared
from codekavach.config.models.aggregate import AggregateSettings
from codekavach.core.models import (
    AggregateDecisions,
    BaseAnalysis,
    Candidate,
    ChangeSet,
    FindingDecision,
)
from codekavach.core.models.change import CandidateDecision, strongest
from codekavach.core.models.errors import FingerprintInputError
from codekavach.core.models.fingerprint import rebase
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.stage import StageCategory


def aggregate(candidates: Iterable[Candidate]) -> list[Candidate]:
    """``candidates`` without repeated fingerprints, ordered by path, start line and rule id."""
    unique: dict[str, Candidate] = {}
    for candidate in candidates:
        first = unique.setdefault(candidate.fingerprint, candidate)
        kept = first if first is candidate else without_undeclared(first, candidate)
        change = strongest((first.change, candidate.change))
        if change is not first.change:
            kept = kept.model_copy(update={"change": change})
        unique[candidate.fingerprint] = kept
    return sorted(
        unique.values(),
        key=lambda c: (c.primary_location.path, c.primary_location.start_line, c.rule_id),
    )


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


@dataclass(frozen=True, slots=True)
class _Base:
    """The change under review and what is known of its base."""

    change: ChangeSet
    analysis: BaseAnalysis

    @classmethod
    def of(cls, ctx: RunContext) -> "_Base":
        store = ctx.artefacts
        has_change, has_base = store.has(keys.CHANGE_SET), store.has(keys.BASE_ANALYSIS)
        return cls(
            store.get(keys.CHANGE_SET, ChangeSet) if has_change else ChangeSet(),
            store.get(keys.BASE_ANALYSIS, BaseAnalysis) if has_base else BaseAnalysis(),
        )

    @property
    def rules_open(self) -> bool:
        """Whether the change may have written the rule files itself."""
        return self.change.asked and self.analysis.rule_files not in {"unchanged", "outside"}

    def why_open(self) -> str:
        """What to say of an entry that the base does not have."""
        known = self.analysis.rule_files == "compared"
        return suppress.PROPOSED if known else suppress.UNKNOWN_BASE


class AggregateStage:
    """Deduplicates and orders the raw candidates, and says which of them count and why.

    Never served from the stage cache: it reads the baseline, the suppressions file and the
    environment, which are no declared inputs. A cached result would ignore a baseline created or
    a suppression withdrawn since the last scan.
    """

    name = "aggregate"
    version = "3"
    requires = frozenset({keys.CANDIDATES_RAW})
    optional_requires = frozenset({keys.CHANGE_SET, keys.BASE_ANALYSIS})
    provides = frozenset({keys.CANDIDATES, keys.DECISIONS})
    category = StageCategory.AGGREGATE
    cacheable = False

    def run(self, ctx: RunContext) -> None:
        """Publish ``candidates`` and ``aggregate.decisions``.

        Every candidate stays. One that a suppression or the baseline names has a decision that
        says so, and the gate, the review and the reports follow it. In a change scan each
        candidate also says whether the change introduced it, and an entry that the change itself
        adds is only proposed. ``CODEKAVACH_BASELINE_UPDATE=1`` records the current candidates as
        the new baseline.
        """
        parts = ctx.artefacts.get_parts(keys.CANDIDATES_RAW, Candidate)
        directory = scanned_directory(ctx)
        base = _Base.of(ctx)
        states = classify(parts, base.change, base.analysis, SourceText(Path(ctx.source_root)))
        found = [
            candidate.model_copy(update={"change": states.get(str(candidate.id))})
            for name in sorted(parts)
            for candidate in parts[name]
        ]
        # Decided on the paths of the scanned directory, which are those of the base as well.
        silenced = silenced_keys(base.analysis)
        old_markers = {
            candidate.fingerprint
            for candidate in found
            if base.change.asked and was_silenced(candidate, base.change, base.analysis, silenced)
        }
        unique = aggregate(found)
        old = {str(c.id) for c in unique if c.fingerprint in old_markers}
        rebased = [from_project_root(candidate, directory) for candidate in unique]
        merged = sorted(
            correlate(rebased),
            key=lambda c: (c.primary_location.path, c.primary_location.start_line, c.rule_id),
        )
        decided = _decisions(ctx, merged, base, old)
        ctx.artefacts.put(keys.CANDIDATES, merged)
        ctx.artefacts.put(
            keys.DECISIONS, decided.model_copy(update={"correlated": len(rebased) - len(merged)})
        )
        proposed = sum(1 for item in decided.decisions if item.decision.state == "proposed")
        if decided.problems:
            ctx.warn("suppressions_not_used")
        if proposed:
            ctx.warn("change_adds_suppressions")


def _decisions(
    ctx: RunContext, merged: list[Candidate], base: _Base, old_markers: set[str]
) -> AggregateDecisions:
    """What the suppressions and the baseline say about ``merged``."""
    files, settings = RuleFiles.of(ctx), ctx.config.aggregate
    name = files.shown(files.suppressions)
    rules = suppress.load_rules(files.suppressions)
    before = {rule.key for rule in suppress.parse_rules(base.analysis.suppressions).rules}
    why = base.why_open()

    def rule_withheld(rule: suppress.FileRule) -> str | None:
        return why if base.rules_open and rule.key not in before else None

    def marker_withheld(candidate: Candidate, _marker: suppress.Marker) -> str | None:
        withheld = base.change.asked and str(candidate.id) not in old_markers
        return (
            (suppress.PROPOSED if base.change.resolved else suppress.UNKNOWN_BASE)
            if (withheld)
            else None
        )

    decided, unjustified = suppress.decide(
        merged,
        Path(ctx.source_root),
        rules.rules,
        rules_name=name,
        settings=settings,
        rule_withheld=rule_withheld,
        marker_withheld=marker_withheld,
    )
    problems = rules.problems(name)
    known, problem = _known(files)
    if problem is not None:
        problems.append(problem)
    directory = scanned_directory(ctx)
    entries = {str(c.id): baseline_file.known_as(c, known, directory) for c in merged}
    # An entry counts under its own fingerprint, which an older version may have written, and
    # only when this scan read its directory: elsewhere its absence says nothing.
    matched = {entry for entry in entries.values() if entry is not None}
    within = {fp for fp, e in known.items() if fp in matched or _in_directory(e, directory)}
    delta = (
        compute_delta(within, (entries[str(c.id)] or c.fingerprint for c in merged))
        if known
        else None
    )
    if os.environ.get(UPDATE_ENV) == "1":
        baseline_file.write_baseline(
            files.baseline,
            [c for c in merged if not _in_effect(decided.get(str(c.id)))],
        )
    else:
        _add_known(decided, entries, files, base, settings)
    return AggregateDecisions(
        decisions=tuple(
            CandidateDecision(
                candidate_id=c.id, fingerprint=c.fingerprint, decision=decided[str(c.id)]
            )
            for c in merged
            if str(c.id) in decided
        ),
        problems=tuple(problems),
        unjustified=tuple(sorted(set(unjustified))),
        baseline_file=files.shown(files.baseline) if known else None,
        baseline_from_operator=bool(known) and files.baseline_from_operator,
        rule_digests=files.digests(),
        new=len(delta.new) if delta else 0,
        unchanged=len(delta.unchanged) if delta else 0,
        fixed=tuple(delta.fixed) if delta else (),
    )


def _known(files: RuleFiles) -> tuple[dict[str, dict[str, str]], str | None]:
    """The entries of the baseline, and a sentence when the file cannot be used."""
    text, problem = suppress.read_rule_text(files.baseline)
    if text is None and problem is None:
        if files.baseline_from_operator and os.environ.get(UPDATE_ENV) != "1":
            return {}, f"The baseline {files.shown(files.baseline)} does not exist."
        return {}, None
    try:
        if text is not None:
            return baseline_file.parse_baseline(text), None
    except ValueError:
        problem = "is not a baseline file"
    return {}, f"The baseline {files.shown(files.baseline)} {problem}, so no finding is known."


def _in_effect(decision: FindingDecision | None) -> bool:
    return decision is not None and decision.in_effect


def _add_known(
    decided: dict[str, FindingDecision],
    entries: Mapping[str, str | None],
    files: RuleFiles,
    base: _Base,
    settings: AggregateSettings,
) -> None:
    """Add the baseline entries to ``decided``; a decision in effect wins over one that is not."""
    in_project = files.in_project(files.baseline) is not None
    try:
        before = set(baseline_file.parse_baseline(base.analysis.baseline or '{"entries": []}'))
    except ValueError:
        before = set()
    for candidate_id, entry in entries.items():
        if entry is None or _in_effect(decided.get(candidate_id)):
            continue
        reason: str | None = None
        state: Literal["known", "proposed", "refused"] = "known"
        if base.rules_open and in_project and entry not in before:
            state, reason = "proposed", base.why_open()
        elif settings.forbid_project_baseline and not files.baseline_from_operator:
            state, reason = "refused", suppress.FORBIDDEN_BASELINE
        if state == "known" or candidate_id not in decided:
            decided[candidate_id] = FindingDecision(
                state=state,
                source="operator_baseline" if files.baseline_from_operator else "baseline",
                file=files.shown(files.baseline),
                reason=reason,
            )


__all__ = ["AggregateStage", "aggregate", "from_project_root", "scanned_directory"]
