"""Which functions of the project an entry point can reach (issue 247, discovery).

Owning epic: E17. The framework catalogues say which functions a framework calls (an HTTP handler,
a queue consumer, a scheduled task, a command), and the project index resolves the calls between
functions. Following those calls from every entry point gives the functions that outside input can
arrive at; the discovery planner of the privacy layer shows the model nothing else.

The graph is best effort: a call through a variable, a dictionary of handlers or reflection is
missed, and the function behind it counts as not reached. That is the safe direction here, because
a function that is not in the result is not sent.
"""

from collections.abc import Iterable, Mapping
from typing import Final, cast

from codekavach.analysis.taint.frameworks import ENTRY_KINDS, EntryPoints
from codekavach.analysis.taint.interproc import call_graph
from codekavach.analysis.taint.ir import MODULE_FUNCTION
from codekavach.analysis.taint.project import FunctionKey, ProjectIndex
from codekavach.core.models.discovery import EntryKind, ReachableFunction

MAX_REACHABLE: Final = 20_000  # functions kept in the artefact, the most exposed first


def reached(
    graph: Mapping[FunctionKey, Iterable[FunctionKey]], starts: Mapping[FunctionKey, str]
) -> dict[FunctionKey, tuple[str, int]]:
    """The entry kind and the number of calls for every function the ``starts`` reach.

    A function that several entry points reach counts for the most exposed kind, in the order of
    ``ENTRY_KINDS``, and for the shortest way from an entry point of that kind.
    """
    found: dict[FunctionKey, tuple[str, int]] = {}
    for kind in ENTRY_KINDS:
        level = sorted(key for key, entry in starts.items() if entry == kind and key not in found)
        distance = 0
        while level:
            found.update((key, (kind, distance)) for key in level)
            distance += 1
            level = sorted({n for key in level for n in graph.get(key, ()) if n not in found})
    return found


def reachable_functions(index: ProjectIndex, entries: EntryPoints) -> list[ReachableFunction]:
    """Every function an entry point of the project reaches, the most exposed first."""
    starts = {
        (path, name): entry.kind
        for (path, name), function in index.functions.items()
        if name != MODULE_FUNCTION and (entry := entries.of(path, function)) is not None
    }
    ordered = sorted(
        reached(call_graph(index), starts).items(),
        key=lambda item: (ENTRY_KINDS.index(item[1][0]), item[1][1], item[0]),
    )
    return [
        ReachableFunction(
            function=name,
            location=index.functions[path, name].location,
            entry=cast("EntryKind", kind),
            calls=calls,
        )
        for (path, name), (kind, calls) in ordered[:MAX_REACHABLE]
    ]


__all__ = ["MAX_REACHABLE", "reachable_functions", "reached"]
