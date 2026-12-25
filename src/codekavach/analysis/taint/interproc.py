"""Summaries bottom-up over the project call graph (E17-03).

Owning epic: E17. The call graph is condensed into strongly connected components (iterative
Tarjan) and summaries are computed in reverse topological order, callees first. A component with a
cycle is iterated to a fixed point, at most ``taint.recursion_iterations`` times; when it does not
settle its summaries are widened (any tainted parameter taints the return value and reaches every
sink the component contains) and marked ``degraded`` with the reason, so recursion always
terminates and the auditor can see where the answer is a guess.

At most ``taint.max_summarised_functions`` functions get a summary, callees first in a fixed order.
A component that does not fit is left out whole and a call to it is an unknown callee. So is a call
to a function the size caps or the timeout skipped: a summary without relations would call it clean.

Which function a call runs, methods and their receivers included, is decided by ``project.py``; a
call it cannot settle is an unknown callee and follows ``taint.unknown_callee``.

With a memo, the summaries of a component whose code, callees, catalogues and settings are
unchanged are read back instead of computed (``cache.summary_key``).
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace

from codekavach.analysis.taint.cache import SUMMARY_NAMESPACE, SummaryBundle, summary_key
from codekavach.analysis.taint.catalogue import Binding
from codekavach.analysis.taint.ir import Call, IRFunction
from codekavach.analysis.taint.project import (
    FunctionKey,
    ProjectIndex,
    calls_of,
    receiver_name,
)
from codekavach.analysis.taint.propagate import CalleeSummary, SummaryLookup
from codekavach.analysis.taint.summary import (
    FunctionSummary,
    SinkReach,
    component_sinks,
    compute_summary,
)
from codekavach.config.models.taint import TaintSettings
from codekavach.core.log import get_logger
from codekavach.core.pipeline.memo import ItemMemo

_LOG = get_logger("codekavach.analysis.taint.interproc")


def call_graph(index: ProjectIndex) -> dict[FunctionKey, set[FunctionKey]]:
    """Resolved caller to callee edges between project functions."""
    graph: dict[FunctionKey, set[FunctionKey]] = {}
    for (path, qual), function in index.functions.items():
        targets = graph.setdefault((path, qual), set())
        for call in calls_of(function):
            found = index.targets(call, path, function).found
            targets.update(target.key for target in found if target.key in index.functions)
    return graph


def sccs(graph: dict[FunctionKey, set[FunctionKey]]) -> list[list[FunctionKey]]:
    """Strongly connected components, callees before callers (iterative Tarjan)."""
    counter = 0
    stack: list[FunctionKey] = []
    on_stack: set[FunctionKey] = set()
    number: dict[FunctionKey, int] = {}
    low: dict[FunctionKey, int] = {}
    result: list[list[FunctionKey]] = []
    for root in sorted(graph):
        if root in number:
            continue
        work: list[tuple[FunctionKey, list[FunctionKey]]] = [(root, sorted(graph[root]))]
        number[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on_stack.add(root)
        while work:
            node, pending = work[-1]
            if pending:
                nxt = pending.pop()
                if nxt not in graph:
                    continue
                if nxt not in number:
                    number[nxt] = low[nxt] = counter
                    counter += 1
                    stack.append(nxt)
                    on_stack.add(nxt)
                    work.append((nxt, sorted(graph[nxt])))
                elif nxt in on_stack:
                    low[node] = min(low[node], number[nxt])
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == number[node]:
                component: list[FunctionKey] = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    component.append(member)
                    if member == node:
                        break
                result.append(sorted(component))
    return result


def make_lookup(
    index: ProjectIndex, summaries: dict[FunctionKey, FunctionSummary], path: str
) -> SummaryLookup:
    """The callee-summary lookup for calls made in the file ``path``."""

    def lookup(call: Call, function: IRFunction) -> CalleeSummary | None:
        targets = index.targets(call, path, function)
        found = [
            CalleeSummary(
                summary,
                target.offset,
                target.receiver,
                inner=call.defines is not None
                or (target.key[0] == path and target.key[1].startswith(f"{function.qualname}.")),
                certain=target.certain,
            )
            for target in targets.found
            if (summary := summaries.get(target.key)) is not None
        ]
        if not found:
            return None
        partial = not targets.complete or len(found) < len(targets.found)
        return replace(found[0], others=tuple(found[1:]), partial=partial)

    return lookup


def _call_keys(
    index: ProjectIndex, component: list[FunctionKey], keys: Mapping[FunctionKey, str]
) -> list[str]:
    """What each call of the component runs, in call order.

    The order matters: when a package swaps which function two names stand for, the callers'
    files and the set of functions they call stay the same and only the assignment changes.
    """
    found: list[str] = []
    for path, qual in component:
        numbers = index.narrowed(path, index.functions[(path, qual)])
        found.extend(f"{qual}:number:{name}" for name in sorted(numbers))
        settled = index.settled_names(path, index.functions[(path, qual)])
        found.extend(f"{qual}:symbol:{name}" for name in sorted(settled))
        for number, call in enumerate(calls_of(index.functions[(path, qual)])):
            for target in index.targets(call, path, index.functions[(path, qual)]).found:
                place, name = target.key
                key = keys.get(target.key, "")
                sure = "" if target.certain else "?"
                found.append(f"{qual}#{number}={place}:{name}:{target.offset}:{sure}{key}")
    return found


@dataclass(frozen=True, slots=True)
class SummaryCache:
    """Where summaries are memoised and what, besides the call graph, identifies them."""

    memo: ItemMemo
    file_keys: Mapping[str, str]  # path -> the lowering key of the file
    catalogues: str  # ``cache.catalogue_digest`` of the loaded catalogues


class _UncacheableError(Exception):
    """A summary failed: the widened guess is used for this run and not memoised."""

    def __init__(self, bundle: SummaryBundle) -> None:
        super().__init__("summary failed")
        self.bundle = bundle


def compute_summaries(
    index: ProjectIndex,
    binder: Callable[[str], Binding],
    settings: TaintSettings,
    *,
    block_unknown: bool = False,
    cache: SummaryCache | None = None,
    declared: Mapping[FunctionKey, frozenset[str]] | None = None,
) -> dict[FunctionKey, FunctionSummary]:
    """Summaries of every function of ``index``, bottom-up, with bounded recursion.

    ``declared`` names the functions a team decision calls a sanitiser, with the ids of the
    decisions (``FunctionSummary.marked``).
    """
    graph = call_graph(index)
    summaries: dict[FunctionKey, FunctionSummary] = {}
    keys: dict[FunctionKey, str] = {}
    for component in sccs(graph):
        if not all(index.functions[key].is_analysed for key in component):
            continue  # skipped by a size cap: it has no calls, so it is alone in its component
        if len(summaries) + len(component) > settings.max_summarised_functions:
            continue
        recursive = len(component) > 1 or component[0] in graph[component[0]]

        def compute(
            members: list[FunctionKey] = component, cycle: bool = recursive
        ) -> SummaryBundle:
            bundle, failed = _component(
                index, binder, settings, summaries, members, cycle, block_unknown
            )
            if failed:
                raise _UncacheableError(bundle)
            return bundle

        key = ""
        if cache is not None:
            key = summary_key(
                [f"{path}:{qual}:{cache.file_keys[path]}" for path, qual in component],
                _call_keys(index, component, keys),
                cache.catalogues,
                settings,
                block_unknown=block_unknown,
            )
        try:
            if cache is None:
                bundle = compute()
            else:
                bundle = cache.memo.get_or_compute(SUMMARY_NAMESPACE, key, compute, SummaryBundle)
        except _UncacheableError as error:
            bundle = error.bundle
        for member, summary in zip(component, bundle.summaries, strict=True):
            marks = (declared or {}).get(member, frozenset())
            summaries[member] = summary.marked(marks) if marks else summary
            # The key of a caller holds this one, so a caller is read again when a mark changes.
            keys[member] = "|".join((key, *sorted(marks)))
    return summaries


def _component(  # noqa: PLR0917 - one call site
    index: ProjectIndex,
    binder: Callable[[str], Binding],
    settings: TaintSettings,
    known: dict[FunctionKey, FunctionSummary],
    component: list[FunctionKey],
    recursive: bool,
    block_unknown: bool,
) -> tuple[SummaryBundle, bool]:
    """The summaries of one component, added to ``known``, and whether any of them failed."""
    summaries = known  # the caller keeps what comes back, so there is nothing to undo
    failed = False
    settled = False

    def receiver_of(key: FunctionKey) -> str | None:
        return receiver_name(index.functions[key], index.modules[key[0]].language)

    def sinks_of(members: list[FunctionKey]) -> tuple[SinkReach, ...]:
        return component_sinks(
            (
                (index.functions[key], binder(key[0]), make_lookup(index, summaries, key[0]))
                for key in members
            ),
            [summaries[key] for key in members if key in summaries],
        )

    for _ in range(settings.recursion_iterations if recursive else 1):
        changed = False
        for key in component:
            path, qual = key
            function = index.functions[key]
            try:
                new = compute_summary(
                    function,
                    binder(path),
                    settings=settings,
                    lookup=make_lookup(index, summaries, path),
                    block_unknown=block_unknown,
                    key=f"{path}:{qual}",
                    receiver=receiver_of(key),
                )
            except Exception:  # noqa: BLE001 - one function must not lose the summaries
                _LOG.warning("taint_summary_failed")
                failed = True
                new = FunctionSummary(f"{path}:{qual}", function.params).widened(
                    "error", sinks_of([key]), receiver_of(key)
                )
            old = summaries.get(key)
            if old is None or old.signature() != new.signature():
                changed = True
            summaries[key] = new
        if not changed:
            settled = True
            break
    if recursive and not settled:
        sinks = sinks_of(component)
        for key in component:
            summaries[key] = summaries[key].widened(
                "recursion bound reached", sinks, receiver_of(key)
            )
    return SummaryBundle(summaries=tuple(summaries[key] for key in component)), failed


__all__ = [
    "FunctionKey",
    "ProjectIndex",
    "SummaryCache",
    "call_graph",
    "compute_summaries",
    "make_lookup",
    "sccs",
]
