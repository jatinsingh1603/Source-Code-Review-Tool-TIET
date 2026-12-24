"""The relations of the function summaries that the stub of a callee may state (E11, E17-03).

Owning epic: E17. A stub tells the model what a function does that the payload does not show. The
stub builder reads one function at a time; the summaries of the taint engine follow its calls. What
is passed on is ``TaintEffects``: argument numbers and a closed list of words. A relation that the
analysis is not sure of, or that comes from a summary cut short, is left out.
"""

from collections.abc import Mapping
from typing import Final

from codekavach.analysis.taint.interproc import FunctionKey, ProjectIndex, call_graph
from codekavach.analysis.taint.project import receiver_name
from codekavach.analysis.taint.summary import FunctionSummary
from codekavach.core.models.effects import FileCalls, FunctionEffects, SinkFamily, TaintEffects

SINK_FAMILIES: Final[Mapping[str, SinkFamily]] = {
    "sql": "sql",
    "nosql": "nosql",
    "shell": "subprocess",
    "code": "eval",
    "deserialise": "deserialise",
    "deserialisation": "deserialise",
    "template": "template",
    "path": "file",
    "http": "request",
    "url": "request",
    "redirect": "redirect",
    "xml": "xml",
    "html": "html",
    "js": "html",
    "ldap": "ldap",
    "xpath": "xpath",
    "header": "header",
    "log": "log",
}
"""The kinds of ``catalogue.SINK_CLASSES`` in the words of a stub. A test keeps this complete."""


def effects_of(
    index: ProjectIndex, summaries: Mapping[FunctionKey, FunctionSummary]
) -> TaintEffects:
    """The relations of every function that has one, and which file calls into which."""
    functions = []
    for key in sorted(summaries):
        found = _effects(index, key, summaries[key])
        if found is not None:
            functions.append(found)
    if not functions:
        return TaintEffects()
    calls: dict[str, set[str]] = {}
    for (path, _), targets in call_graph(index).items():
        calls.setdefault(path, set()).update(other for other, _ in targets if other != path)
    files = tuple(
        FileCalls(path=path, calls=tuple(sorted(others)))
        for path, others in sorted(calls.items())
        if others
    )
    return TaintEffects(functions=tuple(functions), files=files)


def _effects(
    index: ProjectIndex, key: FunctionKey, summary: FunctionSummary
) -> FunctionEffects | None:
    function = index.functions[key]
    if summary.degraded or not function.name.isidentifier():  # the module body, a callback
        return None
    receiver = receiver_name(function, index.modules[key[0]].language)
    skipped = 1 if function.params and function.params[0] == receiver else 0

    def argument(param: int) -> int:
        """The place of a parameter in the call; -1 for the object and for a captured variable."""
        if not 0 <= param < len(function.params):
            return -1
        return (summary.positions[param] if summary.positions else param) - skipped

    returned = {argument(param) for param in summary.param_to_return - summary.unsure_returns}
    reached = {
        (argument(reach.param), SINK_FAMILIES[reach.sink.kind])
        for reach in summary.param_to_sink
        if not reach.uncertain and reach.attribute is None and reach.sink.kind in SINK_FAMILIES
    }
    outside = any(source.certain for source in summary.sources)
    returns = tuple(sorted(number for number in returned if number >= 0))
    reaches = tuple(sorted(pair for pair in reached if pair[0] >= 0))
    if not (returns or reaches or outside):
        return None
    region = function.location.region
    return FunctionEffects(
        path=key[0],
        name=function.name,
        start_line=region.start_line,
        end_line=region.end_line,
        returns_arguments=returns,
        returns_outside_data=outside,
        reaches=reaches,
    )
