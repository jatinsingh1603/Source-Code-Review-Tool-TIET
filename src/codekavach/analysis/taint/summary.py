"""Function summaries for interprocedural taint (E17-03).

Owning epic: E17. A summary is what a caller needs to know about a callee without reading its
body again: which parameters reach its return value (``param_to_return``), which reach a sink
inside it or below it (``param_to_sink``), which source kinds it returns on its own
(``sources``), which contexts it sanitises on the way (``sanitises``) and whether the
answer is a widened guess (``degraded``). ``compute_summary`` seeds every parameter with its own
origin (``param:<index>``) and runs the ordinary propagation of ``propagate.py`` once, so a
summary is exactly as precise as the intraprocedural engine and inherits its sanitiser and
narrowing model. A widened summary (``widened``) says instead that every parameter reaches the
return value and every sink of its component. ``param_to_param`` (a callee storing one argument
into another, by writing below the parameter or through a container mutator) is read from the exit
state of the same run. A summary holds names, positions and catalogue entries, no literal and no
comment.

A method also reads and writes the object it is called on. Each attribute the method reads is
seeded with an origin of its own (``self:<attribute>``), and ``attribute_flows`` records what the
method leaves in the attributes, so a value a constructor stores is still tainted when another
method of the same object uses it.
"""

from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from itertools import islice
from typing import Any, Final

from codekavach.analysis.taint.catalogue import Binding, SinkMatch
from codekavach.analysis.taint.defuse import places_in, reads_of
from codekavach.analysis.taint.ir import Call, IRFunction
from codekavach.analysis.taint.propagate import (
    ATTRIBUTE_PREFIX,
    PARAM_PREFIX,
    Analysis,
    Budget,
    FlowWitness,
    Seed,
    SummaryLookup,
    analyse,
)
from codekavach.analysis.taint.state import Step, harmless_in_both
from codekavach.analysis.taint.strings import MARK, callee_label
from codekavach.config.models.taint import TaintSettings
from codekavach.core.models import Location

SUMMARY_VERSION: Final = "20"
MAX_REACHES: Final = 32
MAX_WIDENED_REACHES: Final = 256
"""Most parameter-to-sink relations of a widened summary: a guess names more than a measurement."""
RECEIVER: Final = -1


@dataclass(frozen=True, slots=True)
class SinkReach:
    """Parameter ``param`` reaches ``sink`` at ``location``, ``depth`` calls below the callee.

    When ``attribute`` is set it is that attribute of the receiver which reaches the sink, and
    ``param`` is ``RECEIVER``.
    """

    param: int
    sink: SinkMatch
    location: Location
    callee: str
    arg_index: int | None
    steps: tuple[Step, ...]
    uncertain: bool = False
    depth: int = 0
    symbol: str | None = None
    attribute: str | None = None
    direct: bool = False  # the sink takes only text and gets the parameter as the caller gave it
    marks: frozenset[str] = frozenset()  # team decisions about a function on the way to the sink

    @property
    def key(self) -> str:
        """Identity of the sink occurrence, used to deduplicate paths to the same sink."""
        loc = self.location
        return f"{self.sink.entry.id}@{loc.path}:{loc.start_line}:{loc.start_col}"


@dataclass(frozen=True, slots=True, order=True)
class AttributeFlow:
    """Taint a method moves into or out of the attributes of its receiver.

    Exactly one of ``param``, ``attribute`` and ``label`` (a source the method reads itself) says
    where the value comes from. ``target`` is the attribute it is stored in, or empty when an
    attribute is returned.
    """

    param: int = RECEIVER
    attribute: str = ""
    label: str = ""
    target: str = ""
    cleared: tuple[str, ...] = ()
    uncertain: bool = False


@dataclass(frozen=True, slots=True, order=True)
class SourceReturn:
    """Outside data of kind ``label`` that a function reads itself and returns."""

    label: str
    cleared: tuple[str, ...] = ()
    certain: bool = True


@dataclass(frozen=True, slots=True)
class FunctionSummary:
    """What a call to ``symbol`` does with taint."""

    symbol: str
    params: tuple[str, ...] = ()
    version: str = SUMMARY_VERSION
    param_to_return: frozenset[int] = frozenset()
    unsure_returns: frozenset[int] = frozenset()  # those that went through an unknown function
    param_to_sink: tuple[SinkReach, ...] = ()
    sources: tuple[SourceReturn, ...] = ()
    param_to_param: frozenset[tuple[int, int]] = frozenset()
    sanitises: tuple[tuple[int, str], ...] = ()
    attribute_flows: tuple[AttributeFlow, ...] = ()
    rest: int | None = None  # the position of a ``*args`` parameter
    keywords: int | None = None  # the index of a ``**kwargs`` parameter
    positions: tuple[int, ...] = ()  # the argument each parameter reads, when not its own index
    members: tuple[str | None, ...] = ()  # and the member of it (see ``IRParam``)
    captured: tuple[str, ...] = ()  # variables of the enclosing function, indexed after ``params``
    degraded: bool = False
    reason: str | None = None
    blocked_calls: int = 0  # calls whose result ``taint.unknown_callee = block`` made clean

    def marked(self, decisions: Iterable[str]) -> "FunctionSummary":
        """The summary of a function a team decision declared a sanitiser.

        What it returns stays tainted, because a person said that it is harmless and no analysis
        did. The mark travels with the value, so that the finding can say so.
        """
        marks = {(i, f"{MARK}{name}") for i in self.param_to_return for name in decisions}
        return replace(self, sanitises=tuple(sorted({*self.sanitises, *marks})))

    def signature(self) -> tuple[object, ...]:
        """The parts a fixed-point iteration compares: relations, not the chains inside them."""
        return (
            self.param_to_return,
            self.unsure_returns,
            tuple(
                sorted(
                    (r.param, r.attribute or "", r.key, *sorted(r.marks))
                    for r in self.param_to_sink
                )
            ),
            self.sources,
            self.param_to_param,
            self.sanitises,
            self.attribute_flows,
            self.degraded,
        )

    @property
    def source_to_return(self) -> frozenset[str]:
        """The kinds of outside data the function returns on its own."""
        return frozenset(item.label for item in self.sources)

    def bound_by(self, position: int) -> list[tuple[int, str | None]]:
        """The parameters the argument at ``position`` gives a value, each with the member taken."""
        if not self.positions:
            return [(position, None)]
        found = zip(self.positions, self.members, strict=True)
        return [(i, member) for i, (at, member) in enumerate(found) if at == position]

    def position_of(self, index: int) -> int:
        """The argument the parameter ``index`` takes its value from."""
        return self.positions[index] if self.positions else index

    def widened(
        self, reason: str, sinks: Sequence[SinkReach] = (), receiver: str | None = None
    ) -> "FunctionSummary":
        """Any tainted parameter taints the return value and reaches every one of ``sinks``.

        ``sinks`` are the sinks of the component (``component_sinks``). A relation the propagation
        measured is kept as it is; an added one is uncertain. The object a method is called on
        (``receiver``) is not an argument, so it is not one of the parameters.
        """
        names = (*self.params, *self.captured)
        every = frozenset(range(len(names)))
        kept = {(r.param, r.key) for r in self.param_to_sink if r.attribute is None}
        added = (
            replace(sink, param=index, attribute=None, uncertain=True)
            for sink in sinks
            for index, name in enumerate(names)
            if name != receiver and (index, sink.key) not in kept
        )
        room = max(0, MAX_WIDENED_REACHES - len(self.param_to_sink))
        return replace(
            self,
            param_to_return=every,
            param_to_sink=(*self.param_to_sink, *islice(added, room)),
            degraded=True,
            reason=reason,
        )


def _param_of(origin: str) -> int | None:
    """The parameter index of a seeded origin (``param:2@4:0``)."""
    if not origin.startswith(PARAM_PREFIX):
        return None
    index = origin[len(PARAM_PREFIX) : origin.index("@")]
    return int(index) if index.isdigit() else None


def _attribute_of(origin: str) -> str | None:
    """The receiver attribute of a seeded origin (``self:path@4:0``)."""
    if not origin.startswith(ATTRIBUTE_PREFIX):
        return None
    return origin[len(ATTRIBUTE_PREFIX) : origin.rindex("@")]


def _attributes_read(
    function: IRFunction, receiver: str, lookup: SummaryLookup | None
) -> list[str]:
    """The attributes of ``receiver`` the function or a method it calls on it reads, sorted."""
    found: set[str] = set()
    for block in function.blocks:
        for stmt in block.stmts:
            for place in reads_of(stmt):
                if place.base == receiver and place.steps and place.steps[0].startswith("."):
                    found.add(place.steps[0][1:])
            callee = lookup(stmt, function) if lookup and isinstance(stmt, Call) else None
            for one in (callee, *callee.others) if callee is not None else ():
                if one.receiver is None or one.receiver.base != receiver or one.receiver.steps:
                    continue
                # self.other(): it reads attributes of the same object
                summary = one.summary
                found.update(reach.attribute for reach in summary.param_to_sink if reach.attribute)
                found.update(flow.attribute for flow in summary.attribute_flows if flow.attribute)
    return sorted(found)


def _attribute_flows(analysis: Analysis, receiver: str) -> tuple[AttributeFlow, ...]:
    """What the function leaves in the attributes of ``receiver`` and returns from them."""
    found: set[AttributeFlow] = set()
    for origin, fact in analysis.returns.items():
        attribute = _attribute_of(origin)
        if attribute is not None:
            found.add(
                AttributeFlow(
                    attribute=attribute,
                    cleared=tuple(sorted(fact.cleared)),
                    uncertain=fact.uncertain,
                )
            )
    for place, facts in analysis.exit_state.entries.values():
        if place.base != receiver or not place.steps or not place.steps[0].startswith("."):
            continue
        target = place.steps[0][1:]
        for origin, fact in facts.items():
            attribute, param = _attribute_of(origin), _param_of(origin)
            if attribute == target:
                continue
            seeded = attribute is not None or param is not None
            for label in ("",) if seeded else sorted(fact.labels):
                found.add(
                    AttributeFlow(
                        param=RECEIVER if param is None else param,
                        attribute=attribute or "",
                        label=label,
                        target=target,
                        cleared=tuple(sorted(fact.cleared)),
                        uncertain=fact.uncertain,
                    )
                )
    return tuple(sorted(found))[:MAX_REACHES]


def _restamp(steps: tuple[Step, ...], symbol: str) -> tuple[Step, ...]:
    return tuple(replace(step, symbol=step.symbol or symbol) for step in steps)


def component_sinks(
    members: Iterable[tuple[IRFunction, Binding, SummaryLookup | None]],
    summaries: Iterable[FunctionSummary] = (),
) -> tuple[SinkReach, ...]:
    """Every sink the functions of one component contain, once each, in source order.

    The sinks are read from the calls themselves, so one that no propagation reached is included.
    ``summaries`` are what is known of the members: they add the sinks of the functions called
    below the component. A call that passes only literals cannot carry taint and is left out, and
    so is a method name that merely looks like a sink when the call runs a project function.
    """
    found: dict[str, SinkReach] = {}
    for function, binding, lookup in members:
        for call in (s for block in function.blocks for s in block.stmts if isinstance(s, Call)):
            if not any(places_in(value) for value in (*call.args, *(v for _, v in call.kwargs))):
                continue
            sinks = binding.sinks_for(call)
            if any(not s.exact for s in sinks) and lookup and lookup(call, function) is not None:
                sinks = tuple(s for s in sinks if s.exact)
            for sink in sinks:
                reach = SinkReach(
                    param=RECEIVER,
                    sink=sink,
                    location=call.location,
                    callee=callee_label(call.callee.text)[:200],
                    arg_index=sink.arg,
                    steps=(),
                    uncertain=True,
                    symbol=function.qualname,
                )
                found.setdefault(reach.key, reach)
    for summary in summaries:
        for reach in summary.param_to_sink:
            found.setdefault(reach.key, reach)
    return tuple(found[key] for key in sorted(found))


def _reach_of(flow: FlowWitness, function: IRFunction) -> SinkReach | None:
    param = _param_of(flow.origin)
    attribute = _attribute_of(flow.origin)
    if param is None and attribute is None:
        return None
    return SinkReach(
        param=RECEIVER if param is None else param,
        attribute=attribute,
        sink=flow.sink,
        location=flow.sink_location,
        callee=flow.sink_callee,
        arg_index=flow.arg_index,
        steps=_restamp(flow.steps[1:], function.qualname),  # the first step is the seed
        uncertain=flow.uncertain,
        depth=flow.depth,
        symbol=flow.sink_symbol or function.qualname,
        direct=flow.direct,
        marks=flow.marks,
    )


def _returned(analysis: Analysis) -> dict[str, Any]:
    """The fields of the summary that say what the function returns."""
    to_return: set[int] = set()
    unsure: set[int] = set()
    sources: dict[str, SourceReturn] = {}
    sanitises: set[tuple[int, str]] = set()
    for origin, fact in analysis.returns.items():
        index = _param_of(origin)
        if index is not None:
            to_return.add(index)
            unsure |= {index} if fact.uncertain else set()
            sanitises.update((index, ctx) for ctx in fact.cleared)
        elif _attribute_of(origin) is None:
            for label in fact.labels - {"param"}:
                known = sources.get(label, SourceReturn(label, tuple(sorted(fact.cleared)), False))
                sources[label] = SourceReturn(
                    label,
                    tuple(sorted(harmless_in_both(fact.cleared, frozenset(known.cleared)))),
                    known.certain or not fact.uncertain,
                )
    return {
        "param_to_return": frozenset(to_return),
        "unsure_returns": frozenset(unsure),
        "sources": tuple(sources[label] for label in sorted(sources)),
        "sanitises": tuple(sorted(sanitises)),
    }


def compute_summary(
    function: IRFunction,
    binding: Binding,
    *,
    settings: TaintSettings,
    lookup: SummaryLookup | None,
    block_unknown: bool = False,
    key: str | None = None,
    receiver: str | None = None,
) -> FunctionSummary:
    """The summary of ``function``, from one propagation with every parameter seeded.

    ``receiver`` is the name a method uses for its object (``self``, ``this``).
    """
    symbol = key or function.qualname
    if not function.is_analysed:
        blank = FunctionSummary(symbol, function.params, captured=function.captured)
        return blank.widened("function skipped", (), receiver)
    seeds: dict[str, Seed] = {
        name: Seed(f"{PARAM_PREFIX}{index}", "param", f"parameter {name}")
        for index, name in enumerate((*function.params, *function.captured))
        if name != receiver
    }
    if receiver is not None:
        seeds |= {
            f"{receiver}.{name}": Seed(f"{ATTRIBUTE_PREFIX}{name}", "param", "attribute")
            for name in _attributes_read(function, receiver, lookup)
        }
    analysis = analyse(
        function,
        binding,
        budget=Budget.of(settings.timeout_seconds),
        settings=settings,
        seeds=seeds,
        lookup=lookup,
        block_unknown=block_unknown,
    )
    best: dict[tuple[int, str, str], SinkReach] = {}
    for flow in analysis.flows:
        reach = _reach_of(flow, function)
        if reach is None:
            continue
        slot = (reach.param, reach.attribute or "", reach.key)
        known = best.get(slot)
        if known is not None:  # another way to the sink may leave out the function decided on
            reach = replace(reach, marks=reach.marks & known.marks)
        if known is None or len(reach.steps) < len(known.steps):
            best[slot] = reach
        else:
            best[slot] = replace(known, marks=reach.marks)
    reaches = tuple(sorted(best.values(), key=lambda r: (r.param, r.attribute or "", r.key)))[
        :MAX_REACHES
    ]
    stores: set[tuple[int, int]] = set()
    for stored, facts in analysis.exit_state.entries.values():
        target = function.params.index(stored.base) if stored.base in function.params else -1
        if target < 0 or not stored.steps or stored.base == receiver:
            continue  # only a write below a parameter is visible to the caller
        for origin in facts:
            source = _param_of(origin)
            if source is not None and source != target:
                stores.add((source, target))
    plain = all(p.member is None and p.position == i for i, p in enumerate(function.signature))
    return FunctionSummary(
        symbol=symbol,
        positions=() if plain else tuple(p.position for p in function.signature),
        members=() if plain else tuple(p.member for p in function.signature),
        params=function.params,
        captured=function.captured,
        param_to_sink=reaches,
        param_to_param=frozenset(stores),
        **_returned(analysis),
        attribute_flows=() if receiver is None else _attribute_flows(analysis, receiver),
        rest=next((p.position for p in function.signature if p.rest), None),
        keywords=next((i for i, p in enumerate(function.signature) if p.keywords), None),
        blocked_calls=len(analysis.blocked),
    )
