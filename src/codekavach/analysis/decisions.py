"""The approved decisions of the team, as a scan uses them (ADR-0047).

Owning epic: E32 (decisions) with E17 (sanitisers and guards of the project).

``gate.decisions_file`` names a file the server exported. The server writes it for its own scans;
on the command line the operator names it, because an untrusted project may not. A file that cannot
be read, or that the change under review could have written, gives no decision: every finding then
keeps its mode, and the scan says why (``DECISIONS_NOT_USED``).

A sanitiser or guard decision names a function of the project. The taint and access-control
analyses take it as a project entry beside their catalogues. It never ends a flow or closes a
route: a person said that the function is safe and no analysis did, so the finding stays and
carries the id of the decision (``DECLARED``) for the ``rate`` stage.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from pydantic import ValidationError

from codekavach.analysis.aggregate.rule_files import scanned_directory
from codekavach.core.models import Candidate, ChangeSet
from codekavach.core.models.gate import DecisionFile, DecisionKind, TeamDecision
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext

DECLARED: Final = "decision.declared"
"""Property of a candidate: the ids of the decisions whose function every path to it goes through,
separated by commas."""
FOLLOWS: Final = frozenset({"codekavach-taint", "codekavach-authz"})
"""The analysers that know which functions stand before a finding."""
MAX_FILE_BYTES: Final = 5 * 1024 * 1024
FunctionKey = tuple[str, str]


@dataclass(frozen=True, slots=True)
class Decisions:
    """The decisions a scan may use, or the reason why it uses none."""

    items: tuple[TeamDecision, ...] = ()
    problem: str | None = None

    def functions(self, kind: DecisionKind, directory: str) -> dict[FunctionKey, frozenset[str]]:
        """The functions declared as ``kind``, by their file in the scanned ``directory``."""
        found: dict[FunctionKey, frozenset[str]] = {}
        prefix = f"{directory}/" if directory else ""
        for item in self.items:
            file = item.function_file or ""
            if item.kind != kind or not item.function or not file.startswith(prefix):
                continue
            key = (file.removeprefix(prefix), item.function)
            found[key] = found.get(key, frozenset()) | {item.id}
        return found


def read_decisions(path: Path) -> Decisions:
    """The decisions in ``path``; none, with the reason, when it is not a usable file."""
    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
    except OSError:
        return Decisions(problem="it cannot be read")
    if len(data) > MAX_FILE_BYTES:
        return Decisions(problem=f"it is larger than {MAX_FILE_BYTES // 1024 // 1024} MB")
    try:
        return Decisions(DecisionFile.model_validate_json(data).decisions)
    except (ValidationError, RecursionError):
        return Decisions(problem="it does not have the form of an export of the server")


def decisions_of(ctx: RunContext) -> Decisions:
    """The decisions the scan of ``ctx`` may use; for a stage that declares ``CHANGE_SET``."""
    path = _file_of(ctx)
    if path is None:
        return Decisions()
    if _is_change_scan(ctx) and _inside(path, Path(ctx.project_root)):
        return Decisions(
            problem="it lies in the project, where the change under review could have written it"
        )
    return read_decisions(path)


def _file_of(ctx: RunContext) -> Path | None:
    named = ctx.config.gate.decisions_file
    return None if named is None else Path(ctx.project_root) / Path(named).expanduser()


def rewritten_by_the_change(ctx: RunContext, decisions: Decisions) -> frozenset[str]:
    """Ids of the sanitisers and guards whose file the change under review touches.

    All of them when the base was not found: then nobody knows what the change is.
    """
    if not _is_change_scan(ctx):
        return frozenset()
    change = ctx.artefacts.get(keys.CHANGE_SET, ChangeSet)
    directory, files = scanned_directory(ctx), change.by_path()
    prefix = f"{directory}/" if directory else ""
    return frozenset(
        item.id
        for item in decisions.items
        if item.function_file is not None
        and (not change.resolved or item.function_file.removeprefix(prefix) in files)
    )


def _is_change_scan(ctx: RunContext) -> bool:
    """Whether the scan compares with a base, so that the project may hold what is under review."""
    store = ctx.artefacts
    return store.has(keys.CHANGE_SET) and store.get(keys.CHANGE_SET, ChangeSet).asked


def _inside(path: Path, root: Path) -> bool:
    try:
        return path.resolve().is_relative_to(root.resolve())
    except OSError:
        return True


def declared_functions(ctx: RunContext, kind: DecisionKind) -> dict[FunctionKey, frozenset[str]]:
    """The functions of the scanned files that a decision calls a sanitiser or a guard.

    Only a mark follows from it. Whether the decision may have an effect is said by
    :func:`decisions_of` in the ``rate`` stage.
    """
    path = _file_of(ctx)
    found = Decisions() if path is None else read_decisions(path)
    return found.functions(kind, scanned_directory(ctx)) if found.items else {}


def declared_property(ids: Iterable[str]) -> tuple[tuple[str, str], ...]:
    """The property that names ``ids`` on a candidate; empty without any."""
    text = ",".join(sorted(ids))
    return ((DECLARED, text),) if text else ()


def declared_on(candidate: Candidate) -> frozenset[str]:
    """The ids of the decisions named on ``candidate``."""
    text = dict(candidate.properties).get(DECLARED, "")
    return frozenset(text.split(",")) - {""}


def without_undeclared(first: Candidate, second: Candidate) -> Candidate:
    """``first`` with only the decisions both name: they report one flaw, reached in two ways."""
    both = declared_on(first) & declared_on(second)
    if both == declared_on(first):
        return first
    rest = tuple(item for item in first.properties if item[0] != DECLARED)
    return first.model_copy(update={"properties": (*rest, *declared_property(both))})


def with_folded_declarations(kept: Candidate, folded: Iterable[Candidate]) -> Candidate:
    """``kept`` with the decisions that the flows or routes folded into it name.

    Another analyser may be the one that is kept for a line. Only what the taint and the
    access-control analysis say of that same line counts, and all of them have to name a decision.
    """
    if kept.engine in FOLLOWS:
        return kept
    line = kept.primary_location.start_line
    named = [
        declared_on(candidate)
        for candidate in folded
        if candidate.engine in FOLLOWS and candidate.primary_location.start_line == line
    ]
    ids = frozenset.intersection(*named) if named else frozenset()
    if not ids:
        return kept
    return kept.model_copy(update={"properties": (*kept.properties, *declared_property(ids))})


def by_candidate(candidates: Iterable[Candidate]) -> Mapping[str, frozenset[str]]:
    """The decisions named on each candidate that names one, by its id."""
    return {str(c.id): ids for c in candidates if (ids := declared_on(c))}


__all__ = [
    "DECLARED",
    "Decisions",
    "by_candidate",
    "decisions_of",
    "declared_functions",
    "declared_on",
    "declared_property",
    "read_decisions",
    "rewritten_by_the_change",
    "with_folded_declarations",
    "without_undeclared",
]
