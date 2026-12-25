"""Intraprocedural taint propagation over a lowered function (E17-02).

Owning epic: E17. ``propagate`` walks the blocks of a function in reverse post-order, applies a
transfer function per statement and, for a function with loops, repeats the walk up to
``taint.loop_iterations`` more times or until nothing changes. A final pass over the settled
in-states records the flows, so a flow is reported once, with the facts of the fixed point.

Transfer functions:

* ``Assign`` copies the facts of the right-hand side to the target place. String operations,
  arithmetic and collections carry the taint of their operands; a comparison does not.
* ``Call``: a source call makes its result tainted with the source's kind; a sanitiser clears the
  contexts it declares to cover (and records a ``sanitiser`` step either way); a narrowing
  conversion clears ``sql`` and ``shell``; string and container-read methods carry taint certainly;
  any other callee with a tainted argument returns ``Unknown`` (E17-03 replaces that with
  summaries). A sink with a tainted argument at its argument index records a flow.
* ``Branch`` does not refine taint (version 1.0 has no path conditions): it records the line of
  the guard on every fact it tests, which the slicer can include and the reviewer can judge.

Evaluation is lazy in the sense that matters: nothing is computed for a place no source taints.
The flows are raw client data (invariant I2): they hold locations and symbols and are read only by
``path.py`` and the stage.
"""

import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, Final, NamedTuple

from codekavach.analysis.rules.pack import Catalogue, CatalogueEntry
from codekavach.analysis.taint.catalogue import QUERY_KINDS, UNKNOWN_SOURCE, Binding, SinkMatch
from codekavach.analysis.taint.cfg import build_cfg
from codekavach.analysis.taint.defuse import places_in
from codekavach.analysis.taint.escapes import escaped
from codekavach.analysis.taint.ir import (
    ANY_INDEX,
    MAX_SHAPE,
    Assign,
    Branch,
    Call,
    Const,
    Expr,
    Goto,
    IRBlock,
    IRFunction,
    Op,
    Place,
    Raise,
    Return,
    Stmt,
    Unknown,
)
from codekavach.analysis.taint.querytext import (
    NO_TEXT,
    endings,
    followed,
    joined,
    quoted_behind,
    texts_of,
)
from codekavach.analysis.taint.state import (
    NOT_READ,
    Fact,
    Facts,
    Step,
    Tainted,
    TaintState,
    comes_from,
    harmless_in_both,
    merge,
    with_cleared,
    with_step,
)
from codekavach.analysis.taint.strings import (
    ANY_CONTEXT,
    BRACES,
    CLOSED_PREFIX,
    ELEMENT_READS,
    ESCAPED_QUOTES,
    FILE_CONTENT_CLEARS,
    FIXED_HOST,
    KNOWN_HOST,
    MARK,
    RESOLVED_PATH,
    SAME_SITE,
    SAME_TEXT,
    SEPARATORS,
    TEXT_CLEARS,
    TEXT_OPERATIONS,
    TEXT_STYLES,
    callee_label,
    last_segment,
    method_label,
    operation_of,
    places_of,
)
from codekavach.analysis.taint.vocabulary import NUMBER
from codekavach.config.models.taint import TaintSettings
from codekavach.core.models import Location, TaintRole

if TYPE_CHECKING:
    from codekavach.analysis.taint.summary import FunctionSummary, SinkReach

CLOCK_EVERY: Final = 64
MAX_DEPTH: Final = 5  # the default of taint.max_depth
UNPACKED: Final = frozenset({"*", "**", "..."})
"""Operators of an argument whose elements become several arguments."""
PARAM_PREFIX: Final = "param:"
ATTRIBUTE_PREFIX: Final = "self:"


class Seed(NamedTuple):
    """Taint a parameter holds at entry. The origin ``key`` is completed with the location."""

    key: str
    label: str
    note: str
    clears: frozenset[str] = frozenset()  # contexts the framework's conversion makes harmless
    whole: bool = False  # the request object, of which a source entry may name a part


class RequestObject(NamedTuple):
    """A parameter that is the request object: what the sources call it, what the server fills.

    ``member`` is set when the parameter is one member of it, as in ``({ query }) => ...``.
    """

    name: str
    skip: frozenset[str] = frozenset()
    member: str = ""

    def place(self, read: Place) -> Place:
        """What ``read``, a place below the parameter, is called in the source entries."""
        inner = tuple(f".{name}" for name in self.member.split(".") if name)
        steps = (*inner, *read.steps)
        return read.model_copy(update={"base": self.name, "steps": steps})


@dataclass(frozen=True, slots=True)
class CalleeSummary:
    """The summary of the function a call runs and how the call's arguments map to it."""

    summary: "FunctionSummary"
    offset: int = 0  # the parameter the first positional argument binds
    receiver: Place | None = None  # the caller's place for the object the callee works on
    inner: bool = False  # written inside the calling function, so it sees its variables
    certain: bool = True  # false for a method of a subclass that may be the one that runs
    others: "tuple[CalleeSummary, ...]" = ()  # the same call when the object is of a subclass
    partial: bool = False  # the call can also run a function that has no summary


SummaryLookup = Callable[[Call, IRFunction], CalleeSummary | None]


class BudgetExceededError(Exception):
    """The time budget of one function ran out."""


@dataclass(slots=True)
class Budget:
    """A wall-clock allowance for one function."""

    deadline: float
    _ticks: int = 0

    @classmethod
    def of(cls, seconds: float) -> "Budget":
        """A budget of ``seconds`` starting now."""
        return cls(time.monotonic() + seconds)

    def check(self) -> None:
        """Raise ``BudgetExceededError`` when the allowance is spent (the clock is read rarely)."""
        self._ticks += 1
        if self._ticks % CLOCK_EVERY == 0 and time.monotonic() > self.deadline:
            raise BudgetExceededError


@dataclass(frozen=True, slots=True)
class FlowWitness:
    """One source-to-sink flow: the chain of steps before the sink, and the sink itself."""

    origin: str
    label: str
    source_id: str
    steps: tuple[Step, ...]
    sink: SinkMatch
    sink_location: Location
    sink_callee: str
    arg_index: int | None
    uncertain: bool
    guards: tuple[int, ...] = ()
    covered: frozenset[str] = frozenset()
    depth: int = 0
    sink_symbol: str | None = None
    entry: tuple[str, int] | None = None  # the kind and line of the entry point it starts in
    direct: bool = False  # the sink takes only text and gets a parameter of the function as it is
    marks: frozenset[str] = frozenset()  # the team decisions about a function it went through

    @property
    def sort_key(self) -> tuple[int, int, str]:
        """Shortest first, then by position, then by origin: the deterministic trimming order."""
        return (len(self.steps), self.sink_location.start_line, self.origin)


@dataclass(slots=True)
class _Run:
    function: IRFunction
    binding: Binding
    settings: TaintSettings
    budget: Budget
    flows: list[FlowWitness] = field(default_factory=list)
    seen: set[tuple[str, str, int | str]] = field(default_factory=set)
    seeds: Mapping[str, Seed] = field(default_factory=dict)
    lookup: SummaryLookup | None = None
    returns: Facts = field(default_factory=dict)
    block_unknown: bool = False
    blocked: set[tuple[int, int]] = field(default_factory=set)
    max_depth: int = MAX_DEPTH
    validators: dict[str, tuple[Place, ...]] = field(default_factory=dict)
    whole_requests: set[str] = field(default_factory=set)
    objects: Mapping[str, RequestObject] = field(default_factory=dict)
    library: Mapping[str, str] = field(default_factory=dict)
    narrowed: frozenset[str] = frozenset()
    vouched: dict[int, tuple[Place, ...]] = field(default_factory=dict)
    same: dict[str, Place] = field(default_factory=dict)
    """The value each place holds unchanged but for its case and the spaces around it."""
    addresses: dict[str, Place] = field(default_factory=dict)
    """The text each parsed address was made of."""
    begins: dict[str, tuple[Place, bool]] = field(default_factory=dict)
    """What each test of a directory looks at, and whether it needs no path without ``..``."""
    relatives: dict[str, Place] = field(default_factory=dict)
    """The path whose way from a directory each value holds."""
    leaves: dict[str, Place] = field(default_factory=dict)
    """The path each test finds outside of a directory."""
    common: dict[str, tuple[Place, tuple[Expr, ...]]] = field(default_factory=dict)
    """The path in what several paths have in common, and the directories next to it."""
    files: dict[str, Place] = field(default_factory=dict)
    """The value each path is another form of."""
    inside: dict[int, tuple[tuple[Place, bool], ...]] = field(default_factory=dict)
    """The paths a test before a block found to be in a directory."""
    texts: bool = False
    """Whether the state keeps how the text of each variable ends (``querytext``)."""
    escapes: bool = False
    """Whether a value whose quotes were escaped was put in a text."""
    builders: dict[str, Place] = field(default_factory=dict)
    """The object each step of ``text.Append(a).Append(b)`` adds to."""


def propagate(
    function: IRFunction,
    catalogues: tuple[Catalogue, ...] | list[Catalogue],
    *,
    budget: Budget,
    settings: TaintSettings | None = None,
    aliases: tuple[tuple[str, str], ...] = (),
    language: str = "python",
) -> list[FlowWitness]:
    """Every source-to-sink flow of ``function``, in a deterministic order.

    Raises ``BudgetExceededError`` when ``budget`` runs out; the caller reports the function as a
    ``taint_timeout`` item failure and goes on.
    """
    binding = Binding(catalogues, aliases, language)
    return propagate_bound(function, binding, budget=budget, settings=settings)


def propagate_bound(
    function: IRFunction,
    binding: Binding,
    *,
    budget: Budget,
    settings: TaintSettings | None = None,
    observe: Callable[[dict[int, TaintState]], None] | None = None,
    seeds: Mapping[str, Seed] | None = None,
    objects: Mapping[str, RequestObject] | None = None,
    lookup: SummaryLookup | None = None,
    block_unknown: bool = False,
    blocked: set[tuple[int, int]] | None = None,
) -> list[FlowWitness]:
    """``propagate`` with the catalogues already bound (the stage binds once per file).

    ``observe`` receives the settled state after each block (the explain dump uses it).
    ``seeds`` taints the named parameters at entry, ``objects`` says which hold the request object
    and ``lookup`` supplies callee summaries.
    ``blocked`` collects the call sites where ``block_unknown`` dropped a tainted value.
    """
    analysis = analyse(
        function,
        binding,
        budget=budget,
        settings=settings,
        observe=observe,
        seeds=seeds,
        objects=objects,
        lookup=lookup,
        block_unknown=block_unknown,
    )
    if blocked is not None:
        blocked.update(analysis.blocked)
    return analysis.flows


@dataclass(slots=True)
class Analysis:
    """The flows of one function and the facts of the values it returns."""

    flows: list[FlowWitness]
    returns: Facts
    exit_state: TaintState = field(default_factory=TaintState)
    blocked: frozenset[tuple[int, int]] = frozenset()
    """Where a tainted value was dropped because ``taint.unknown_callee`` is ``block``."""


def analyse(
    function: IRFunction,
    binding: Binding,
    *,
    budget: Budget,
    settings: TaintSettings | None = None,
    observe: Callable[[dict[int, TaintState]], None] | None = None,
    seeds: Mapping[str, Seed] | None = None,
    objects: Mapping[str, RequestObject] | None = None,
    lookup: SummaryLookup | None = None,
    block_unknown: bool = False,
) -> Analysis:
    """Propagate through ``function``; the building block of summaries and of the stage."""
    if not function.blocks:
        return Analysis([], {}, TaintState())

    def started(*, texts: bool) -> _Run:
        run = _Run(function, binding, settings or TaintSettings(), budget, texts=texts)
        run.max_depth = run.settings.max_depth
        run.seeds = seeds or {}
        run.objects = objects or {}
        run.lookup = lookup
        run.block_unknown = block_unknown
        run.library = dict(function.library_types)
        run.narrowed = binding.narrowed(function) if binding.narrowed is not None else frozenset()
        return run

    run = started(texts=False)
    states = _solve(run)
    if run.escapes:  # what stands before an escaped value matters, which few functions have
        run = started(texts=True)
        states = _solve(run)
    if observe is not None:
        observe(states)
    flows = sorted(run.flows, key=lambda flow: (flow.sink_location.start_line, flow.sort_key))
    exit_state = TaintState()
    for settled in states.values():
        exit_state = exit_state.join(settled)
    return Analysis(flows, run.returns, exit_state, frozenset(run.blocked))


def _initial_state(run: _Run) -> TaintState:
    """The entry state: every seeded place holds one fact with its own origin.

    A seed is named by a parameter or by one attribute of it (``self.path``).
    """
    state = TaintState()
    location = run.function.location
    for name, seed in run.seeds.items():
        origin = f"{seed.key}@{location.start_line}:{location.start_col}"
        if seed.whole:
            run.whole_requests.add(origin)
        step = Step(
            TaintRole.SOURCE,
            location.model_copy(update={"symbol": run.function.qualname}),
            seed.note[:120],
            symbol=run.function.qualname,
        )
        fact = Fact(value=Tainted(frozenset({seed.label})), chain=(step,), cleared=seed.clears)
        base, dot, attribute = name.partition(".")
        place = Place(base=base, steps=(f".{attribute}",) if dot else ())
        state.write(place, {origin: fact})
    return state


def _solve(run: _Run) -> dict[int, TaintState]:
    cfg = build_cfg(run.function)
    blocks = {block.id: block for block in run.function.blocks}
    passes = 1 + (run.settings.loop_iterations if cfg.back_edges else 0)
    out: dict[int, TaintState] = {}
    ins: dict[int, TaintState] = {}
    initial = _initial_state(run) if run.seeds else None
    entry = cfg.order[0] if cfg.order else None
    for _ in range(passes):
        changed = False
        for block_id in cfg.order:
            run.budget.check()
            state = _incoming(cfg.predecessors[block_id], out)
            if initial is not None and block_id == entry:
                state = state.join(initial)
            _vouch(run, block_id, cfg.predecessors[block_id], state)
            ins[block_id] = state.copy()
            for stmt in blocks[block_id].stmts:
                _transfer(run, stmt, state, record=False)
            if out.get(block_id) != state:
                out[block_id] = state
                changed = True
        if not changed:
            break
    for block_id in cfg.order:
        state = _incoming(cfg.predecessors[block_id], out)
        if initial is not None and block_id == entry:
            state = state.join(initial)
        _vouch(run, block_id, cfg.predecessors[block_id], state)
        for stmt in blocks[block_id].stmts:
            _transfer(run, stmt, state, record=True)
    return out


def _incoming(predecessors: tuple[int, ...], out: dict[int, TaintState]) -> TaintState:
    state: TaintState | None = None
    for pred in predecessors:
        if pred in out:
            state = out[pred].copy() if state is None else state.join(out[pred])
    return state if state is not None else TaintState()


# --- transfer functions ----------------------------------------------------------------------


def _transfer(run: _Run, stmt: Stmt, state: TaintState, *, record: bool) -> None:
    run.budget.check()
    if isinstance(stmt, Assign):
        _assign(run, stmt, state)
    elif isinstance(stmt, Call) and run.texts:
        made = _text_made(run, stmt, last_segment(stmt.callee.text), state)
        _call(run, stmt, state, record=record)
        _note_made(run, stmt, made, state)
    elif isinstance(stmt, Call):
        _call(run, stmt, state, record=record)
    elif isinstance(stmt, Branch):
        _guard(run, stmt, state)
    elif isinstance(stmt, Unknown):
        _unknown(run, stmt, state)
    elif isinstance(stmt, Return) and record and stmt.value is not None:
        location = stmt.location or run.function.location
        run.returns = merge(run.returns, _eval(run, stmt.value, location, state))


def _assign(run: _Run, stmt: Assign, state: TaintState) -> None:
    """Store the value; an object literal is stored member by member."""
    _note_taken(run, stmt.target, stmt.value if isinstance(stmt.value, Place) else None)
    step = Step(TaintRole.PROPAGATOR, stmt.location, _note(stmt.value))
    texts = endings(texts_of(stmt.value, state)) if run.texts else None
    pairs = _members_of(stmt.value, ())
    if pairs is None:
        facts = _eval(run, stmt.value, stmt.location, state)
        state.write(stmt.target, with_step(facts, step) if facts else facts)
        if texts is not None:
            state.note_text(stmt.target, texts)
        return
    evaluated = [(names, _eval(run, value, stmt.location, state)) for names, value in pairs]
    state.write(stmt.target, {})
    for names, facts in evaluated:
        place = stmt.target
        for name in names:
            place = place.extend(f".{name}", run.settings.max_access_path)
        state.add(place, with_step(facts, step) if facts else facts)


def _members_of(value: Expr, prefix: tuple[str, ...]) -> list[tuple[tuple[str, ...], Expr]] | None:
    """The values of an object literal by member path; ``None`` for any other expression."""
    if not isinstance(value, Op) or value.operator != "object":
        return None
    found: list[tuple[tuple[str, ...], Expr]] = []
    for operand in value.operands:
        key = _pair_key(operand)
        if key is None or not _is_name(key) or not isinstance(operand, Op):
            found.append((prefix, operand))
            continue
        inner = operand.operands[1]
        nested = _members_of(inner, (*prefix, key))
        found.extend(nested if nested is not None else [((*prefix, key), inner)])
    return found


def _is_name(key: str) -> bool:
    """Whether an object key is written as a member name (``$eq`` is one in JavaScript)."""
    return key.replace("$", "_").isidentifier()


def _pair_key(value: Expr) -> str | None:
    """The literal key of one ``key: value`` of an object literal."""
    if not isinstance(value, Op) or value.operator != "pair" or len(value.operands) != 2:
        return None
    key = value.operands[0]
    return key.shape if isinstance(key, Const) and key.kind == "str" else None


def _note(value: Expr) -> str:
    """The operation name of an assignment's right-hand side: no literal, no variable value."""
    if isinstance(value, Op):
        return operation_of(value) or "compute"
    return "assign"


def _guard(run: _Run, stmt: Branch, state: TaintState) -> None:
    line = stmt.location.start_line if stmt.location is not None else 0
    if line <= 0:
        return
    origins: set[str] = set()
    for place in places_in(stmt.condition):
        origins.update(state.read(place))
    if origins:
        state.guard(origins, line)
        _note_inside(run, stmt, state)
        decided = _note_vouched(run, stmt)
        if not decided and _bails_out(run, stmt):  # a form of test whose outcome is not read
            _accept(run, _listed(run, stmt.condition), state)


def _note_vouched(run: _Run, stmt: Branch) -> bool:
    """``if value in ALLOWED:`` vouches for the value in the arm that runs when it is listed."""
    found = False
    for target, holds in ((stmt.then_block, True), (stmt.else_block, False)):
        tests = _holding(stmt.condition, holds=holds)
        places = tuple(place for test in tests for place in _listed(run, test))
        if places:
            run.vouched[target] = places
            found = True
    return found


def _vouch(run: _Run, block_id: int, before: tuple[int, ...], state: TaintState) -> None:
    """Take what the test before this block says about its values, if nothing else leads here."""
    if len(before) != 1:
        return
    if block_id in run.vouched:
        _accept(run, run.vouched[block_id], state)
    for place, always in run.inside.get(block_id, ()):
        _accept_path(run, place, state, always=always)


def _note_inside(run: _Run, stmt: Branch, state: TaintState) -> None:
    """``if p.startsWith(root)`` says where a path leads in the arm that runs when it does."""
    for target, holds in ((stmt.then_block, True), (stmt.else_block, False)):
        found = _inside(run, stmt.condition, state, holds=holds)
        if found:
            run.inside[target] = tuple(found.values())


def _inside(  # noqa: PLR0911 - one return per form of condition
    run: _Run, condition: Expr, state: TaintState, *, holds: bool
) -> dict[str, tuple[Place, bool]]:
    """The paths that are in a directory when ``condition`` is true, or false for not ``holds``.

    With each goes whether it is, too, when a ``..`` may be left in it. ``a and b`` says when it is
    true what either says, and when it is false what both say.
    """
    if isinstance(condition, Op):
        if condition.operator in {"not", "!"} and condition.operands:
            return _inside(run, condition.operands[0], state, holds=not holds)
        if condition.operator in {"and", "&&", "or", "||"} and condition.operands:
            parts = [_inside(run, part, state, holds=holds) for part in condition.operands]
            if (condition.operator in {"and", "&&"}) == holds:
                return {name: looked for part in parts for name, looked in part.items()}
            first, *others = parts
            return {
                name: (place, always and all(other[name][1] for other in others))
                for name, (place, always) in first.items()
                if all(name in other for other in others)
            }
        looked = _compared(run, condition, state, holds=holds)
        return {} if looked is None else {looked[0].text: looked}
    if not isinstance(condition, Place):
        return {}
    if holds:
        started = run.begins.get(condition.text)
        return {} if started is None else {started[0].text: started}
    outside = run.leaves.get(condition.text)
    return {} if outside is None else {outside.text: (outside, True)}


def _compared(  # noqa: PLR0911 - one return per form of comparison
    run: _Run, test: Op, state: TaintState, *, holds: bool
) -> tuple[Place, bool] | None:
    """What a comparison that succeeds, or fails for not ``holds``, says about a path."""
    wanted = {"in", "==", "===", "is"} if holds else {"not in", "!=", "!==", "is not"}
    if test.operator not in wanted or len(test.operands) != 2:
        return None
    left, right = test.operands
    if test.operator in {"in", "not in"}:  # ``root in path.parents``
        held = right.steps[-1][1:] if isinstance(right, Place) and right.steps else ""
        if held not in run.binding.words.parents or not isinstance(right, Place):
            return None
        if isinstance(left, Place) and state.read(left):
            return None
        return Place(base=right.base, steps=right.steps[:-1]), False
    for one, other in ((left, right), (right, left)):
        if not isinstance(one, Place):
            continue
        if one.text in run.common and other in run.common[one.text][1]:
            return run.common[one.text][0], False  # ``commonpath([root, path]) == root``
        exact = len(test.operator) == 3 or not run.binding.typed
        if exact and isinstance(other, Const) and other.kind == "int":
            return run.begins.get(one.text)  # ``strpos($path, $root) === 0``
        if isinstance(other, Place) and state.read(one) and not state.read(other):
            return one, True  # the directory itself, next to ``startsWith(root + sep)``
    return None


def _checked(run: _Run, call: Call, method: str, args: list[Facts], state: TaintState) -> None:
    """``path.relative_to(root)`` raises for a path outside, so what follows it is inside."""
    if method not in run.binding.words.raising or call.receiver is None:
        return
    blocks = {block.id: block for block in run.function.blocks}
    block = blocks.get(call.handler) if call.handler is not None else None
    while block is not None and len(block.stmts) == 1 and isinstance(block.stmts[0], Goto):
        block = blocks.get(block.stmts[0].target)  # the only ``except`` clause
    if len(args) == 1 and not args[0] and (block is None or _rejects(block)):
        _accept_path(run, call.receiver, state, always=False)


def _accept_path(run: _Run, place: Place, state: TaintState, *, always: bool) -> None:
    """Take a path that was found to be in a directory as harmless in a file name.

    Only a path without ``..`` stays where it begins: ``/data/../etc`` begins with ``/data/`` too.
    """
    facts = state.read(place)
    if not always and any(RESOLVED_PATH not in fact.cleared for fact in facts.values()):
        return
    contexts = frozenset({"path"})
    state.accept(place, contexts)
    seen = {place.text}
    while (earlier := run.files.get(place.text)) is not None and earlier.text not in seen:
        seen.add(earlier.text)
        if comes_from(facts, state.read(earlier)):
            state.accept(earlier, contexts)
        place = earlier


def _accept(run: _Run, tested: tuple[Place, ...], state: TaintState) -> None:
    """Take values that were found in a list as harmless, with the values they were taken from."""
    for place in tested:
        facts = state.read(place)
        state.accept(place, frozenset({ANY_CONTEXT}))
        for earlier, contexts in _taken_from(run, place):
            held = state.read(earlier)
            if comes_from(facts, held):
                state.accept(earlier, contexts)


def _taken_from(run: _Run, place: Place) -> Iterator[tuple[Place, frozenset[str]]]:
    """The values ``place`` was read from: ``x`` of ``x.strip()``, and the address of a host.

    A host that is on a list says where a request goes, and nothing else about the address.
    """
    contexts = frozenset({ANY_CONTEXT})
    seen = {place.text}
    while True:
        earlier = run.same.get(place.text)
        if earlier is None and place.steps and place.steps[-1][1:] in run.binding.words.hosts:
            contexts = frozenset({KNOWN_HOST})
            earlier = Place(base=place.base, steps=place.steps[:-1])
            while earlier.text in run.same and earlier.text not in run.addresses:
                earlier = run.same[earlier.text]
                if earlier.text in seen:
                    return
                seen.add(earlier.text)
            if earlier.text not in run.addresses:
                return
            yield earlier, contexts
            earlier = run.addresses[earlier.text]
        if earlier is None or earlier.text in seen:
            return
        seen.add(earlier.text)
        yield earlier, contexts
        place = earlier


def _holding(condition: Expr, *, holds: bool) -> list[Expr]:
    """The tests that surely succeeded when ``condition`` is true, or is false for not ``holds``.

    ``a and b`` says both when it is true, and ``not a or b`` says ``a`` when it is false.
    """
    if not isinstance(condition, Op):
        return [condition] if holds else []
    if condition.operator in {"not", "!"} and condition.operands:
        return _holding(condition.operands[0], holds=not holds)
    if condition.operator in ({"and", "&&"} if holds else {"or", "||"}):
        return [test for part in condition.operands for test in _holding(part, holds=holds)]
    wanted = {"in", "==", "===", "is"} if holds else {"not in", "!=", "!==", "is not"}
    return [condition] if condition.style == "compare" and condition.operator in wanted else []


def _listed(run: _Run, condition: Expr) -> tuple[Place, ...]:
    """The values the allow-list tests of an expression look at (``x in ALLOWED``)."""
    found: list[Place] = []
    for place in places_in(condition):
        found.extend(run.validators.get(place.text, ()))
    for node in _compares(condition):
        if any(isinstance(o, Place) and o.base.isupper() for o in node.operands):
            found.extend(o for o in node.operands if isinstance(o, Place) and not o.base.isupper())
    return tuple(found)


def _compares(expr: Expr) -> list[Op]:
    if not isinstance(expr, Op):
        return []
    here = [expr] if expr.style == "compare" else []
    return here + [node for operand in expr.operands for node in _compares(operand)]


def _bails_out(run: _Run, stmt: Branch) -> bool:
    """Whether one arm of the branch only raises or returns a constant (a rejection)."""
    blocks = {block.id: block for block in run.function.blocks}
    arms = (blocks.get(target) for target in (stmt.then_block, stmt.else_block))
    return any(arm is not None and _rejects(arm) for arm in arms)


def _rejects(block: IRBlock) -> bool:
    """Whether a block only raises or returns a constant."""
    if not block.stmts or len(block.stmts) > 4:
        return False
    last = block.stmts[-1]
    return isinstance(last, Raise) or (
        isinstance(last, Return) and (last.value is None or _constant(last.value))
    )


def _constant(expr: Expr) -> bool:
    """Whether an expression holds nothing the program computes (``None``, ``[]``)."""
    if isinstance(expr, Op):
        return expr.style == "collection" and all(map(_constant, expr.operands))
    return isinstance(expr, Const)


def _unknown(run: _Run, stmt: Unknown, state: TaintState) -> None:
    """An unmodelled statement may define and use everything it mentions."""
    for place in stmt.mentions:
        state.forget_text(place)
    if stmt.location is None:
        return
    gathered = merge(*(state.read(place) for place in stmt.mentions)) if stmt.mentions else {}
    if not gathered:
        return
    step = Step(TaintRole.PROPAGATOR, stmt.location, "unmodelled")
    uncertain = with_step(gathered, step, uncertain=True)
    for place in stmt.mentions:
        state.write(place.model_copy(update={"truncated": True}), uncertain)


def _eval(run: _Run, expr: Expr, location: Location, state: TaintState) -> Facts:
    """The facts of an expression evaluated at ``location``."""
    if isinstance(expr, Const):
        return {}
    if isinstance(expr, Place):
        return _read(run, expr, location, state)
    if isinstance(expr, Unknown):
        gathered = merge(*(_read(run, place, location, state) for place in expr.mentions))
        if not gathered:
            return {}
        return with_step(
            gathered, Step(TaintRole.PROPAGATOR, location, "unmodelled"), uncertain=True
        )
    if operation_of(expr) is None:  # a comparison yields a boolean
        return {}
    parts = [_eval(run, operand, location, state) for operand in expr.operands]
    if expr.is_string or expr.operator == "+":
        parts = [_placed(run, facts, expr.operands[:at], state) for at, facts in enumerate(parts)]
    facts = merge(*parts)
    return _as_text(expr, facts) if facts and expr.style in TEXT_STYLES else facts


def _placed(
    run: _Run,
    facts: Facts,
    parts: Sequence[Expr],
    state: TaintState,
    before: frozenset[str] = NO_TEXT,
) -> Facts:
    """The facts of a value put behind ``parts`` of a text, which stand behind ``before``.

    Escaping the quotes of a value protects a query only if the value stands between quotes.
    """
    if not any(ESCAPED_QUOTES in fact.cleared for fact in facts.values()):
        return facts
    run.escapes = True
    quoted = quoted_behind(joined(parts, state, before))
    if quoted is None:
        return facts
    out: Facts = {}
    for origin, fact in facts.items():
        if ESCAPED_QUOTES in fact.cleared:
            safe = quoted or _cleared_as_number(fact)
            gone = {ESCAPED_QUOTES} if safe else {ESCAPED_QUOTES, "sql"}
            out[origin] = replace(fact, cleared=fact.cleared - gone)
        else:
            out[origin] = fact
    return out


def _in_place(
    run: _Run, call: Call, method: str, args: list[Facts], state: TaintState
) -> list[Facts]:
    """What a call that puts a text together is given, each value seen where it is put."""
    words = run.binding.words
    before = NO_TEXT
    if call.receiver is not None and method in words.appenders:
        before = state.text_of(_built(run, call.receiver))
    elif call.receiver is not None and words.strings.get(method) == "concat":
        before = state.text_of(call.receiver)
    if words.strings.get(method) == "format":
        return _formatted(run, call, args, state, before)
    if words.strings.get(method) == "join" and call.receiver is not None:
        before = state.text_of(
            _built(run, call.receiver)
        )  # ``AppendJoin``: what the list is behind
        return [_placed(run, facts, (), state, before) for facts in args]
    if method in words.appenders or words.strings.get(method) == "concat":
        return [_placed(run, f, call.args[:at], state, before) for at, f in enumerate(args)]
    return args


def _formatted(
    run: _Run, call: Call, args: list[Facts], state: TaintState, start: frozenset[str]
) -> list[Facts]:
    """What ``sprintf("id = '%s'", $id)`` is given, each value seen where it is put."""
    first = _format_at(run, call)
    text = _written(call.args[first]) if first < len(call.args) else None
    if text is None or len(text) >= MAX_SHAPE:
        return args
    seen: dict[int, list[Facts]] = {}
    for before, place in places_of(text, braces=run.binding.language == "csharp"):
        at = first + place
        if at < len(args) and args[at]:
            behind = followed(start, frozenset({before}))
            seen.setdefault(at, []).append(_placed(run, args[at], (), state, behind))
    return [_least_cleared(seen[at]) if at in seen else facts for at, facts in enumerate(args)]


def _written(value: Expr) -> str | None:
    """The text of a string that is written out."""
    return value.shape if isinstance(value, Const) and value.kind == "str" else None


def _format_at(run: _Run, call: Call) -> int:
    """Which argument is the format: .NET takes a culture before it."""
    if run.binding.language != "csharp" or len(call.args) < 2 or _written(call.args[0]) is not None:
        return 0
    return 1 if BRACES.search(_written(call.args[1]) or "") is not None else 0


def _built(run: _Run, place: Place) -> Place:
    """The object ``place`` adds text to: ``text`` for the result of ``text.Append(a)``."""
    return run.builders.get(place.text, place)


def _text_made(
    run: _Run, call: Call, method: str, state: TaintState
) -> tuple[Place | None, frozenset[str]]:
    """The object a call puts text in, if it does, and the text of that object or of the result."""
    words = run.binding.words
    operation = words.strings.get(method)
    given = call.receiver if not call.args else call.args[0]
    if call.receiver is not None and method in words.appenders:
        target = _built(run, call.receiver)
        at = _format_at(run, call)
        parts = call.args[at : at + 1] if operation == "format" else call.args
        text = joined(parts, state, state.text_of(target))
        return target, followed(text, frozenset({" "})) if method.endswith("Line") else text
    if call.callee.text.removeprefix("new ") in words.text_builders:
        first = call.args[0] if call.args else None
        sized = first is None or (isinstance(first, Const) and first.kind == "int")
        return call.result, NO_TEXT if first is None or sized else texts_of(first, state)
    if operation == "format":
        at = _format_at(run, call)
        return None, joined(call.args[at : at + 1], state)
    if operation == "concat":
        before = NO_TEXT if call.receiver is None else state.text_of(call.receiver)
        return None, joined(call.args, state, before)
    if method in SAME_TEXT and given is not None and len(call.args) <= (call.receiver is None):
        return None, texts_of(given, state)
    return None, NOT_READ


def _note_made(
    run: _Run, call: Call, made: tuple[Place | None, frozenset[str]], state: TaintState
) -> None:
    """Keep what ``_text_made`` found, now that the call was made."""
    target, texts = made
    method = last_segment(call.callee.text)
    for given in call.args:
        if isinstance(given, Place) and given.text in run.builders:
            state.forget_text(_built(run, given))  # whoever is given the object may add to it
    if target is not None:
        run.builders[target.text] = target
        state.note_text(target, endings(texts))
        if call.result is not None:
            run.builders[call.result.text] = target
    elif call.receiver is not None and call.receiver.text in run.builders:
        if method not in SAME_TEXT:  # ``Insert``, ``Replace``, ``Clear``
            state.forget_text(_built(run, call.receiver))
    if call.result is not None and call.result != target:
        state.note_text(call.result, endings(texts))


def _least_cleared(places: list[Facts]) -> Facts:
    """The facts of a value that stands in several places: harmless where all of them are."""
    first, *others = places
    for other in others:
        first = {
            origin: replace(fact, cleared=harmless_in_both(fact.cleared, other[origin].cleared))
            for origin, fact in first.items()
        }
    return first


def _cleared_as_number(fact: Fact) -> bool:
    """Whether the value is a number or one of a list: harmless wherever it stands."""
    return ANY_CONTEXT in fact.cleared or NUMBER.clears <= fact.cleared


def _as_text(expr: Op, facts: Facts) -> Facts:
    """The facts of text put together from values that hold ``facts``."""
    first = expr.operands[0]
    fixed = isinstance(first, Const) and SAME_SITE.match(first.shape or "") is not None
    return with_cleared(facts, TEXT_CLEARS | {FIXED_HOST} if fixed else TEXT_CLEARS)


def _source_of(run: _Run, place: Place) -> CatalogueEntry | None:
    """The source a read of ``place`` is, whatever the handler calls the request object."""
    entry = run.binding.source_for_place(place)
    if entry is None and run.library and place.steps:
        entry = _library_source(run, place)
    known = run.objects.get(place.base)
    if known is not None and (known.member or (entry is None and known.name != place.base)):
        return run.binding.source_for_place(known.place(place))
    return entry


def _library_source(run: _Run, place: Place) -> CatalogueEntry | None:
    """The source a member of an object of a library class is, by its declared type."""
    for size in range(len(place.steps) - 1, -1, -1):
        held = run.library.get(place.base + "".join(place.steps[:size]))
        entry = run.binding.source_for_member(held, place.steps[size:]) if held else None
        if entry is not None:
            return entry
    return None


def _source_called(run: _Run, call: Call) -> CatalogueEntry | None:
    """The source ``call`` is, whatever the handler calls the request object."""
    method = last_segment(call.callee.text)
    if call.receiver is not None and run.binding.words.strings.get(method) in TEXT_OPERATIONS:
        return None  # ``req.body.name.trim()`` makes text of a source, which the receiver is
    entry = run.binding.source_for_call(call)
    known = run.objects.get(call.receiver.base) if call.receiver is not None else None
    if entry is None and known is not None and call.receiver is not None:
        text = f"{known.place(call.receiver).text}.{last_segment(call.callee.text)}"[:512]
        callee = call.callee.model_copy(update={"text": text, "symbol": None})
        entry = run.binding.source_for_call(call.model_copy(update={"callee": callee}))
    return entry


def _read(run: _Run, place: Place, location: Location, state: TaintState) -> Facts:
    facts = state.read(place)
    if place.text in run.narrowed:
        return with_cleared(facts, NUMBER.clears)
    known = run.objects.get(place.base)
    if known is not None and place.steps and place.steps[0][1:] in known.skip:
        # the server filled this member: only what the program itself stored in it counts
        return {o: f for o, f in facts.items() if o not in run.whole_requests}
    entry = _source_of(run, place)
    if entry is not None:
        # the catalogue names this exact request value: it replaces the whole-request seed
        facts = {o: f for o, f in facts.items() if o not in run.whole_requests}
        facts = merge(facts, _source_fact(entry, location, place.text))
    checked = state.checked_for(place)
    return with_cleared(facts, checked) if checked else facts


def _source_fact(entry: CatalogueEntry, location: Location, text: str) -> Facts:
    label = entry.type or UNKNOWN_SOURCE
    origin = f"{entry.id}@{location.start_line}:{location.start_col}"
    note = f"source {text}" if text else "source"
    step = Step(TaintRole.SOURCE, location, note[:120])
    return {origin: Fact(Tainted(frozenset({label})), (step,), cleared=frozenset(entry.covers))}


def _define(run: _Run, call: Call, state: TaintState, *, record: bool) -> None:
    """An inner function runs with the variables of this one, whoever calls it."""
    written = run.lookup(call, run.function) if run.lookup is not None else None
    returned: Facts = {}
    if written is not None and (written.summary.captured or call.result is not None):
        inner = call.model_copy(update={"args": ()}) if call.args else call
        returned = _apply_summary(run, inner, written, [], [], state, record=record)
    elif written is None and call.result is not None:
        given = merge(*(_eval(run, arg, call.location, state) for arg in call.args))
        step = Step(TaintRole.PROPAGATOR, call.location, "call inner function")
        returned = with_step(given, step, uncertain=True)
    if call.result is not None:
        state.write(call.result, returned)


def _any(receiver: Facts, args: list[Facts], kwargs: list[tuple[str, Facts]]) -> bool:
    """Whether anything that goes into a call is tainted."""
    return bool(receiver) or any(args) or any(facts for _, facts in kwargs)


def _call(run: _Run, call: Call, state: TaintState, *, record: bool) -> None:
    if call.defines is not None:
        _define(run, call, state, record=record)
        return
    name = call.callee.text.removeprefix("new ")
    method = last_segment(name)
    source = _source_called(run, call)
    args = [_eval(run, arg, call.location, state) for arg in call.args]
    if any(args):
        args = _in_place(run, call, method, args, state)
    kwargs = [(key, _eval(run, value, call.location, state)) for key, value in call.kwargs]
    receiver = _read(run, call.receiver, call.location, state) if call.receiver is not None else {}
    _note_validator(run, call, method, args)
    _note_text(run, call, method)
    _note_path(run, call, method, args, state)
    _checked(run, call, method, args, state)
    summary = run.lookup(call, run.function) if run.lookup is not None and source is None else None
    if source is None and summary is None and not _any(receiver, args, kwargs):
        if call.result is not None:
            state.write(call.result, {})
        return
    if record:
        _record(run, call, receiver, args, kwargs, state, resolved=summary is not None)
    result: Facts
    if source is not None:
        result = _source_fact(source, call.location, name)
    elif summary is not None:
        if call.result is not None and summary.receiver == call.result:
            state.write(call.result, {})  # a new object holds only what the constructor stores
        result = _apply_all(run, call, summary, receiver, args, kwargs, state, record=record)
        if call.result is not None and summary.receiver == call.result:
            state.add(call.result, result)
            return
    else:
        _mutate_receiver(run, call, method, args, kwargs, state)
        result = _library_call(run, call, method, receiver, args, kwargs)
    element = _element(call, method) if state.checked else None
    if element is not None and result:
        result = with_cleared(result, state.checked_for(element))
    if call.result is not None:
        state.write(call.result, result)


def _library_call(  # noqa: PLR0917 - the pieces of one call site
    run: _Run,
    call: Call,
    method: str,
    receiver: Facts,
    args: list[Facts],
    kwargs: list[tuple[str, Facts]],
) -> Facts:
    """The facts of the result of a function that is not of the project."""
    binder = run.binding.binder_for(call)
    if binder is not None:  # the driver receives these arguments apart from the query text
        covers = frozenset(binder.covers)
        args = [
            with_cleared(facts, covers) if binder.arg in {None, i} else facts
            for i, facts in enumerate(args)
        ]
        kwargs = [(key, with_cleared(facts, covers)) for key, facts in kwargs]
    result = _result(run, call, method, merge(receiver, *args, *(facts for _, facts in kwargs)))
    if not result:
        return result
    if _resolves(run, call, method):
        result = with_cleared(result, frozenset({RESOLVED_PATH}))
    elif method not in SAME_TEXT and method not in run.binding.words.same_file:
        # ``decode(resolve(name))`` can hold a new ``..``
        result = {o: replace(f, cleared=f.cleared - {RESOLVED_PATH}) for o, f in result.items()}
    if any(s.kind == "path" and (s.exact or s.entry.receiver) for s in run.binding.sinks_for(call)):
        result = with_cleared(result, FILE_CONTENT_CLEARS)  # what is in the file, not its name
    queries = {s.kind for s in run.binding.sinks_for(call) if s.exact} & QUERY_KINDS
    if queries and run.binding.typed:
        return {}  # the rows of the database, not the values that select them
    # ``execute(text(query))``: the text was reported where it became part of a query
    return with_cleared(result, frozenset({"sql"})) if "sql" in queries else result


def _note_validator(run: _Run, call: Call, method: str, args: list[Facts]) -> None:
    """Remember which value an allow-list test looks at, for the branch on its result."""
    words = run.binding.words
    if method not in words.validators or call.result is None or not call.args:
        return
    if words.not_lists and run.binding.names_one_of(call, words.not_lists):
        return
    # the list is the object, or for a function the other argument: ``slices.Contains(list, x)``
    first = words.value_first or call.receiver is not None
    tested = call.args[0 if first else -1]
    if first and not run.binding.typed and not args[0] and not isinstance(tested, Const):
        tested = call.args[-1]  # ``_.includes(list, x)``
    run.validators[call.result.text] = tuple(places_in(tested))


def _note_text(run: _Run, call: Call, method: str) -> None:
    """Remember what the result of a call is the same text as, or the parsed address of."""
    if call.result is None:
        return
    words = run.binding.words
    given = call.receiver if not call.args else call.args[0]
    one = len(call.args) == (0 if call.receiver is not None else 1) and not call.kwargs
    taken = given if one and method in SAME_TEXT and isinstance(given, Place) else None
    taken = taken or _element(call, method)
    address = None
    if call.receiver is not None and not call.args and method in words.hosts:
        taken = _member(call.receiver, method)  # ``uri.getHost()``
    elif isinstance(given, Place) and run.binding.names_one_of(call, words.addresses):
        address = given
        part = call.args[1] if words.address_part and len(call.args) > 1 else None
        if isinstance(part, Place) and part.text == words.address_part:
            taken = _member(call.result, "host")  # ``parse_url($url, PHP_URL_HOST)``
        elif part is not None:
            address = None
    _note_taken(run, call.result, taken, address)


def _resolves(run: _Run, call: Call, method: str) -> bool:
    """Whether the result of a call is a path without ``..``."""
    words = run.binding.words
    if call.receiver is not None and not call.args and method in words.path_methods:
        return True
    return run.binding.names_one_of(call, words.resolvers)


def _note_path(run: _Run, call: Call, method: str, args: list[Facts], state: TaintState) -> None:
    """Remember which path a test of a directory looks at, and which form of a path this is."""
    if call.result is None:
        return
    words = run.binding.words
    for known in (run.begins, run.files, run.relatives, run.leaves, run.common):
        known.pop(call.result.text, None)
    if _note_way(run, call, method, args, state):
        return
    if call.args and run.binding.names_one_of(call, words.local_paths):
        if isinstance(call.args[0], Place):
            run.begins[call.result.text] = (call.args[0], True)
        return
    whole = method in words.directories or run.binding.names_one_of(call, words.directories)
    if whole or method in words.prefixes or method in words.positions:
        given = [*call.args[:2], *([None] * 2)]
        facts = [*args[:2], {}, {}]
        if call.receiver is not None and not _package(call):
            given, facts = [call.receiver, *given], [{}, *facts]
        tested, start = given[0], given[1]
        if not isinstance(tested, Place) or start is None or facts[1]:
            return
        if _closed(start) or (whole and not _leads_up(start)):
            run.begins[call.result.text] = (tested, False)
        return
    origin = call.receiver if not call.args else call.args[0]
    if not isinstance(origin, Place) or len(call.args) > 1:
        return
    if _resolves(run, call, method) or (not call.args and method in words.same_file):
        run.files[call.result.text] = origin


def _note_way(run: _Run, call: Call, method: str, args: list[Facts], state: TaintState) -> bool:
    """Remember the way from a directory to a path, and a test whether it leads out of it."""
    if call.result is None or not call.args:
        return False
    words = run.binding.words
    names = [name for name in words.relatives if run.binding.names_one_of(call, {name})]
    if names and len(call.args) == 2:
        at = words.relatives[names[0]]
        path = call.args[at]
        if isinstance(path, Place) and not args[1 - at]:
            run.relatives[call.result.text] = path
        return True
    if words.common and run.binding.names_one_of(call, words.common):
        listed = call.args[0].operands if isinstance(call.args[0], Op) else ()
        tested = [o for o in listed if isinstance(o, Place) and state.read(o)]
        if len(tested) == 1:
            others = tuple(o for o in listed if o is not tested[0])
            run.common[call.result.text] = (tested[0], others)
        return True
    if method in words.prefixes or method in words.substrings:
        looked, start = call.args[0], call.args[-1]
        if call.receiver is not None and not _package(call):
            looked = call.receiver
        way = _way(run, looked)
        first = start.operands[0] if isinstance(start, Op) and start.operands else start
        if way is not None and isinstance(first, Const) and (first.shape or "").startswith(".."):
            run.leaves[call.result.text] = way
            return True
    return False


def _way(run: _Run, place: Expr) -> Place | None:
    """The path ``place`` holds the way to, through the names it was given since."""
    seen: set[str] = set()
    while isinstance(place, Place) and place.text not in seen:
        if place.text in run.relatives:
            return run.relatives[place.text]
        seen.add(place.text)
        place = run.same.get(place.text, place)
    return None


def _package(call: Call) -> bool:
    """Whether a function is called with its package before it, as in ``strings.HasPrefix``."""
    return (
        call.receiver is not None
        and len(call.args) == 2
        and (call.callee.symbol is not None and not call.callee.symbol.startswith("*."))
    )


def _leads_up(start: Expr) -> bool:
    return isinstance(start, Const) and (start.shape or "").startswith(".")


def _closed(start: Expr) -> bool:
    """Whether a text ends where the name of a directory does."""
    if isinstance(start, Const):
        text = start.shape or ""
        return CLOSED_PREFIX.fullmatch(text) is not None and any(map(str.isalnum, text))
    if not isinstance(start, Op) or (not start.is_string and start.style != "binary"):
        return False
    first, last = start.operands[0], start.operands[-1]
    if _leads_up(first) or len(start.operands) < 2:
        return False
    if isinstance(last, Place):
        return last_segment(last.text) in SEPARATORS
    return isinstance(last, Const) and (last.shape or "").endswith(("/", "\\"))


def _element(call: Call, method: str) -> Place | None:
    """The member that ``parts[0]`` or ``args.get("sort")`` reads."""
    if call.receiver is None or method not in ELEMENT_READS or len(call.args) != 1 or call.kwargs:
        return None
    if call.receiver.truncated:
        return None
    (key,) = call.args
    name = key.shape or "" if isinstance(key, Const) and key.kind in {"str", "int"} else ""
    return _member(call.receiver, name) if name.replace("_", "").isalnum() else None


def _member(place: Place, name: str) -> Place:
    return Place(base=place.base, steps=(*place.steps, f".{name}"))


def _note_taken(run: _Run, target: Place, same: Place | None, address: Place | None = None) -> None:
    for known, value in ((run.same, same), (run.addresses, address)):
        if value is None or ANY_INDEX in target.steps:
            known.pop(target.text, None)
        else:
            known[target.text] = value


def _mutate_receiver(  # noqa: PLR0917
    run: _Run,
    call: Call,
    method: str,
    args: list[Facts],
    kwargs: list[tuple[str, Facts]],
    state: TaintState,
) -> None:
    """A container mutator (``append``, ``add``...) stores its arguments in the receiver."""
    if method not in run.binding.words.mutators or call.receiver is None:
        return
    stored = merge(*args, *(facts for _, facts in kwargs))
    if not stored:
        return
    stepped = with_step(stored, Step(TaintRole.PROPAGATOR, call.location, f"store {method}"))
    state.write(call.receiver.extend(ANY_INDEX, run.settings.max_access_path), stepped)


def _sanitised(entry: CatalogueEntry, inputs: Facts, method: str, where: Location) -> Facts:
    """What a sanitiser returns: harmless in the contexts it covers, if need be between quotes."""
    covers = frozenset(entry.covers)
    note = f"sanitiser {method}"[:120]
    done = with_step(inputs, Step(TaintRole.SANITISER, where, note, covers, quotes=entry.quotes))
    if not entry.quotes:
        return done
    return {
        origin: fact
        if "sql" in inputs[origin].cleared
        else replace(fact, cleared=fact.cleared | {ESCAPED_QUOTES})
        for origin, fact in done.items()
    }


def _result(run: _Run, call: Call, method: str, inputs: Facts) -> Facts:
    """The facts of a call's result given the facts of its receiver and arguments."""
    if not inputs:
        return {}
    where = call.location
    sanitiser = run.binding.sanitiser_for(call)
    if sanitiser is not None:
        return _sanitised(sanitiser, inputs, method, where)
    symbol = call.callee.symbol
    bare = call.receiver is None and (
        symbol is None or symbol == method or symbol.startswith(("builtins.", "globalThis."))
    )
    words = run.binding.words
    narrowing = words.conversions.get(method) if bare else None
    if method in words.measures:
        narrowing = NUMBER
    if narrowing is not None:
        stepped = with_step(inputs, Step(TaintRole.PROPAGATOR, where, f"narrowing {method}"))
        return with_cleared(stepped, narrowing.clears)
    operation = words.strings.get(method)
    if operation is None and call.receiver is not None:
        operation = words.reads.get(method)
    if operation is None and run.binding.typed and _carries(run, call, method):
        operation = "read"
    if method in words.parsers:
        inputs = {o: replace(f, cleared=f.cleared - TEXT_CLEARS) for o, f in inputs.items()}
    if operation in TEXT_OPERATIONS:
        inputs = with_cleared(inputs, TEXT_CLEARS)
    if operation == "replace":
        inputs = escaped(inputs, call, run.binding.language)
    if operation is not None:
        return with_step(inputs, Step(TaintRole.PROPAGATOR, where, f"{operation} {method}"[:120]))
    if run.block_unknown:  # taint.unknown_callee = block: an unmodelled callee returns clean data
        run.blocked.add((where.start_line, where.start_col or 0))
        return {}
    return with_step(
        inputs,
        Step(TaintRole.PROPAGATOR, where, f"call {method_label(call.callee.text)}"[:120]),
        uncertain=True,
    )


def _carries(run: _Run, call: Call, method: str) -> bool:
    """Whether a library call surely returns what it is given: a getter or a listed function."""
    words = run.binding.words
    if call.receiver is not None and not call.args:
        prefix = next((p for p in words.getters if method.startswith(p)), "")
        if prefix and method[len(prefix) :][:1].isupper():
            return True
    return run.binding.names_one_of(call, words.carriers)


def _member_facts(
    run: _Run, value: Expr, member: str, location: Location, state: TaintState
) -> Facts:
    """The facts of one member of an argument, for a parameter such as ``{ name }``."""
    if member and isinstance(value, Place) and _source_of(run, value) is None:
        for name in member.split("."):
            value = value.extend(f".{name}", run.settings.max_access_path)
        return _read(run, value, location, state)
    if not member or not isinstance(value, Op) or value.operator != "object":
        return _eval(run, value, location, state)
    wanted, _, below = member.partition(".")
    found: list[Facts] = []
    for operand in value.operands:
        key = _pair_key(operand)
        if key == wanted and isinstance(operand, Op):
            found.append(_member_facts(run, operand.operands[1], below, location, state))
        elif not key:  # a computed key or a spread can be any member
            found.append(_eval(run, operand, location, state))
    return merge(*found)


def _bind_arguments(  # noqa: PLR0917 - the pieces of one call site
    run: _Run,
    call: Call,
    callee: CalleeSummary,
    args: list[Facts],
    kwargs: list[tuple[str, Facts]],
    state: TaintState,
) -> dict[int, Facts]:
    """The facts each parameter of the callee receives, by index.

    An unpacked argument (``*args``, ``**options``, ``...args``) can reach every parameter from its
    position on, and ``**kwargs`` holds the keywords that have no parameter of their own.
    """
    params, rest, keywords = callee.summary.params, callee.summary.rest, callee.summary.keywords
    bound: dict[int, Facts] = {}

    def give(index: int, facts: Facts) -> None:
        bound[index] = merge(bound[index], facts) if index in bound else facts

    named = {key for key, _ in kwargs}
    for position, (value, facts) in enumerate(zip(call.args, args, strict=True), callee.offset):
        if isinstance(value, Op) and value.style == "collection" and value.operator in UNPACKED:
            start = callee.offset if value.operator == "**" else position
            for index in range(start, len(params)):
                if facts and params[index] not in named:
                    give(index, facts)
            continue
        where = position if rest is None else min(position, rest)
        for index, member in callee.summary.bound_by(where):
            if facts and member:
                give(index, _member_facts(run, value, member, call.location, state))
            else:
                give(index, facts)
    for key, facts in kwargs:
        if key in params:
            bound[params.index(key)] = facts
        elif keywords is not None:
            give(keywords, facts)
    if callee.inner:
        for index, name in enumerate(callee.summary.captured, len(params)):
            give(index, _captured(run, name, call.location, state))
    return bound


def _captured(run: _Run, name: str, location: Location, state: TaintState) -> Facts:
    """The facts of a variable that an inner function uses."""
    facts = _read(run, Place(base=name), location, state)
    known = run.objects.get(name)
    if known is not None and known.name == name and not known.member:
        # the source entries find what the inner function reads of the request by this name
        return {o: f for o, f in facts.items() if o not in run.whole_requests}
    return facts


def _apply_all(  # noqa: PLR0917 - the pieces of one call site
    run: _Run,
    call: Call,
    callee: CalleeSummary,
    receiver: Facts,
    args: list[Facts],
    kwargs: list[tuple[str, Facts]],
    state: TaintState,
    *,
    record: bool,
) -> Facts:
    """The result facts of a call that may run ``callee`` or what a subclass has in its place."""
    results = [
        _apply_summary(run, call, one, args, kwargs, state, record=record)
        for one in (callee, *callee.others)
    ]
    if callee.partial:
        inputs = merge(receiver, *args, *(facts for _, facts in kwargs))
        results.append(_result(run, call, last_segment(call.callee.text), inputs))
    return merge(*results)


def _apply_summary(  # noqa: PLR0917
    run: _Run,
    call: Call,
    callee: CalleeSummary,
    args: list[Facts],
    kwargs: list[tuple[str, Facts]],
    state: TaintState,
    *,
    record: bool,
) -> Facts:
    """The result facts of a call to a function with a summary, and the flows it reaches."""
    summary = callee.summary
    by_index = _bind_arguments(run, call, callee, args, kwargs, state)
    label = method_label(call.callee.text)
    note = (f"call {label}" if call.defines is None else f"used in inner function {label}")[:120]
    held = _attribute_facts(run, callee, state)
    if record:
        for reach in summary.param_to_sink:
            where = f"{call.location.start_line}:{call.location.start_col}"
            if reach.attribute is None:
                facts, entered = by_index.get(reach.param, {}), f"{note} arg {reach.param}"
                direct = False
                if reach.direct and facts:
                    facts, direct = _text_argument(run, call, callee, reach.param, facts, state)
                if reach.param >= len(summary.params):
                    entered = note if call.defines is not None else f"{note} from around it"
                    where = "inner"  # the same value: where it is written and where it is called
            else:
                facts, entered = held.get(reach.attribute, {}), f"{note} via its object"
                direct = False
            if facts and reach.depth + 1 <= run.max_depth:
                _record_reach(run, call, facts, reach, entered, where, callee.certain, direct)
    result: Facts = {}
    for index in sorted(summary.param_to_return):
        facts = by_index.get(index, {})
        if not facts:
            continue
        stepped = with_step(
            facts,
            Step(TaintRole.PROPAGATOR, call.location, note),
            uncertain=summary.degraded or index in summary.unsure_returns or not callee.certain,
        )
        cleared = frozenset(ctx for i, ctx in summary.sanitises if i == index)
        result = merge(result, with_cleared(stepped, cleared) if cleared else stepped)
    for source in summary.sources:
        sure = source.certain and callee.certain
        found = _summary_source(call, source.label, source.cleared, certain=sure)
        result = merge(result, found)
    _apply_param_to_param(run, call, callee, by_index, state, note)
    return merge(result, _apply_attributes(run, call, callee, by_index, held, state, note))


def _summary_source(
    call: Call, label: str, cleared: tuple[str, ...] = (), *, certain: bool = True
) -> Facts:
    """Taint a callee reads from a source of its own, and the contexts it made it harmless for."""
    origin = f"summary.{label}@{call.location.start_line}:{call.location.start_col}"
    note = f"source via {method_label(call.callee.text)}"[:120]
    step = Step(TaintRole.SOURCE, call.location, note)
    facts = {origin: Fact(Tainted(frozenset({label})), (step,), cleared=frozenset(cleared))}
    return facts if certain else with_step(facts, step, uncertain=True)


def _record_reach(  # noqa: PLR0917 - the pieces of one flow
    run: _Run,
    call: Call,
    facts: Facts,
    reach: "SinkReach",
    entered: str,
    where: str,
    certain: bool,
    direct: bool,
) -> None:
    """Record a flow for every tainted origin that reaches a sink inside the callee, once."""
    for origin, fact in sorted(facts.items()):
        if _harmless(reach.sink, fact):
            continue
        seen_key = (origin, where, reach.key)
        if seen_key in run.seen:
            continue
        run.seen.add(seen_key)
        crossing = Step(TaintRole.PROPAGATOR, call.location, entered)
        steps = (*fact.chain, crossing, *reach.steps)
        run.flows.append(
            FlowWitness(
                origin=origin,
                label=sorted(fact.labels)[0] if fact.labels else UNKNOWN_SOURCE,
                source_id=origin.split("@", 1)[0],
                steps=steps,
                sink=reach.sink,
                sink_location=reach.location,
                sink_callee=reach.callee,
                arg_index=reach.arg_index,
                uncertain=fact.uncertain or reach.uncertain or not certain,
                guards=fact.guards,
                covered=frozenset().union(*(st.covers for st in steps)),
                depth=reach.depth + 1,
                sink_symbol=reach.symbol,
                direct=direct,
                marks=marks_of(fact.cleared) | reach.marks,
            )
        )


def _attribute_facts(run: _Run, callee: CalleeSummary, state: TaintState) -> dict[str, Facts]:
    """The facts the receiver holds in each attribute the callee reads, before the call."""
    if callee.receiver is None:
        return {}
    summary = callee.summary
    names = {reach.attribute for reach in summary.param_to_sink}
    names |= {flow.attribute for flow in summary.attribute_flows}
    limit = run.settings.max_access_path
    return {name: state.read(callee.receiver.extend(f".{name}", limit)) for name in names if name}


def _apply_attributes(  # noqa: PLR0917 - the pieces of one call site
    run: _Run,
    call: Call,
    callee: CalleeSummary,
    by_index: dict[int, Facts],
    held: dict[str, Facts],
    state: TaintState,
    note: str,
) -> Facts:
    """Store what the callee writes to its object; the facts it returns from the object."""
    returned: Facts = {}
    if callee.receiver is None:
        return returned
    for flow in callee.summary.attribute_flows:
        if flow.label:
            facts = _summary_source(call, flow.label, certain=callee.certain)
        else:
            facts = held.get(flow.attribute, {}) if flow.attribute else by_index.get(flow.param, {})
        if not facts:
            continue
        action = f"{note} stores in its object" if flow.target else f"{note} via its object"
        facts = with_cleared(
            with_step(
                facts,
                Step(TaintRole.PROPAGATOR, call.location, action),
                uncertain=flow.uncertain or callee.summary.degraded or not callee.certain,
            ),
            frozenset(flow.cleared),
        )
        if flow.target:
            place = callee.receiver.extend(f".{flow.target}", run.settings.max_access_path)
            state.add(place, facts)
        else:
            returned = merge(returned, facts)
    return returned


def _apply_param_to_param(  # noqa: PLR0917 - the pieces of one call site
    run: _Run,
    call: Call,
    callee: CalleeSummary,
    by_index: dict[int, Facts],
    state: TaintState,
    note: str,
) -> None:
    """A callee that stores one argument into another taints the argument expression's place."""
    summary = callee.summary
    for source_index, target_index in sorted(summary.param_to_param):
        facts = by_index.get(source_index, {})
        position = summary.position_of(target_index) - callee.offset
        if not facts or not 0 <= position < len(call.args):
            continue
        target = call.args[position]
        if isinstance(target, Place):
            stepped = with_step(
                facts,
                Step(TaintRole.PROPAGATOR, call.location, f"{note} stores arg {source_index}"),
                uncertain=summary.degraded or not callee.certain,
            )
            state.write(target.extend(ANY_INDEX, run.settings.max_access_path), stepped)


def marks_of(cleared: frozenset[str]) -> frozenset[str]:
    """The ids of the team decisions whose function every way of the value went through."""
    return frozenset(c.removeprefix(MARK) for c in cleared if c.startswith(MARK))


def _harmless(sink: SinkMatch, fact: Fact) -> bool:
    """Whether what happened to a value on its way makes it harmless in ``sink``.

    No conversion of text suits a sink without a context, which runs its argument as code, but a
    number and a value of an allow-list are harmless there too.
    """
    cleared = fact.cleared
    if ANY_CONTEXT in cleared or (sink.kind == "redirect" and FIXED_HOST in cleared):
        return True
    if sink.kind in {"redirect", "http"} and KNOWN_HOST in cleared:
        return True
    return sink.context in cleared if sink.context is not None else NUMBER.clears <= cleared


def _record(  # noqa: PLR0917 - the pieces of one call site
    run: _Run,
    call: Call,
    receiver: Facts,
    args: list[Facts],
    kwargs: list[tuple[str, Facts]],
    state: TaintState,
    *,
    resolved: bool,
) -> None:
    for sink in run.binding.sinks_for(call):
        if resolved and not sink.exact:
            continue  # a function of the project is judged by its own body, not by its method name
        if sink.entry.unless and _made_harmless(call, sink.entry):
            continue
        inputs = (
            [(-1, receiver)]
            if sink.entry.receiver
            else _sink_inputs(run, call, sink, args, kwargs, state)
        )
        for index, facts in inputs:
            for origin, fact in sorted(facts.items()):
                if _harmless(sink, fact):
                    continue
                where = f"{call.location.start_line}:{call.location.start_col}"
                key = (origin, where, f"{sink.kind}:{index}")
                if key in run.seen:
                    continue
                run.seen.add(key)
                flow = _flow(origin, fact, sink, call, index)
                passed = (
                    sink.entry.text_only and index >= 0 and _is_parameter(run, call.args[index])
                )
                run.flows.append(replace(flow, direct=True) if passed else flow)


def _made_harmless(call: Call, entry: CatalogueEntry) -> bool:
    """Whether an argument such as ``Loader=yaml.SafeLoader`` makes the call harmless."""
    given = {**{str(at): value for at, value in enumerate(call.args)}, **dict(call.kwargs)}
    for name, values in entry.unless.items():
        value = given.get(name)
        written = value.shape if isinstance(value, Const) else getattr(value, "text", None)
        if written is not None and last_segment(written) in values:
            return True
    return False


def _sink_inputs(  # noqa: PLR0917 - the pieces of one call site
    run: _Run,
    call: Call,
    sink: SinkMatch,
    args: list[Facts],
    kwargs: list[tuple[str, Facts]],
    state: TaintState,
) -> list[tuple[int, Facts]]:
    """The facts of the dangerous part of a sink call, by argument index (-1 for a keyword)."""
    entry = sink.entry
    named = [(-1, facts) for key, facts in kwargs if key in entry.kwargs]
    if sink.arg is None:
        if entry.kwargs:
            return named
        return [*enumerate(args), *((-1, facts) for _, facts in kwargs)]
    if sink.arg >= len(args):
        return named
    facts = args[sink.arg]
    if facts and entry.text_only:
        facts = _text_of(run, call.args[sink.arg], call.location, state)
    elif facts and (entry.keys or entry.skip_keys):
        facts = _part_of(run, call.args[sink.arg], entry, call.location, state)
    return [(sink.arg, facts), *named]


def _is_parameter(run: _Run, value: Expr) -> bool:
    return isinstance(value, Place) and not value.steps and value.base in run.function.params


def _text_of(run: _Run, value: Expr, location: Location, state: TaintState) -> Facts:
    """The facts of ``value`` when only text in it counts: no member of an object does."""
    if isinstance(value, Op) and value.operator == "object":
        return {}
    if isinstance(value, Op) and value.style in {"bool", "collection"}:  # either side, or each one
        return merge(*(_text_of(run, item, location, state) for item in value.operands))
    if not isinstance(value, Place) or _source_of(run, value) is not None:
        return _eval(run, value, location, state)
    return state.read_whole(value)


def _text_argument(  # noqa: PLR0917 - the pieces of one call site
    run: _Run, call: Call, callee: CalleeSummary, index: int, facts: Facts, state: TaintState
) -> tuple[Facts, bool]:
    """What parameter ``index`` gets as text, and whether that is a parameter of the caller."""
    for position, value in enumerate(call.args, callee.offset):
        if isinstance(value, Op) and value.operator in UNPACKED:
            break  # which argument it is cannot be told
        if (index, None) in callee.summary.bound_by(position):
            return _text_of(run, value, call.location, state), _is_parameter(run, value)
    return facts, False


def _part_of(
    run: _Run, value: Expr, entry: CatalogueEntry, location: Location, state: TaintState
) -> Facts:
    """The facts of the members of an object argument that ``entry`` says are dangerous."""
    if isinstance(value, Op) and value.operator in {"array", "list"}:
        return merge(*(_part_of(run, item, entry, location, state) for item in value.operands))
    if isinstance(value, Op) and value.operator in {"object", "dictionary"}:
        found: list[Facts] = []
        for operand in value.operands:
            key = _pair_key(operand)
            if key is None or not isinstance(operand, Op):
                found.append(_part_of(run, operand, entry, location, state))
            elif key in entry.text_keys:
                found.append(_as_code(_eval(run, operand.operands[1], location, state)))
            elif key not in entry.skip_keys and (not entry.keys or key in entry.keys):
                nested = operand.operands[1]
                inner = entry.model_copy(update={"keys": ()})
                found.append(_part_of(run, nested, inner, location, state))
        return merge(*found)
    if not isinstance(value, Place) or _source_of(run, value) is not None:
        return _eval(run, value, location, state)
    if entry.keys:
        limit = run.settings.max_access_path
        wanted = [
            place.extend(f".{key}", limit)
            for place in (value, value.extend(ANY_INDEX, limit))
            for key in entry.keys
        ]
        return merge(*(state.read_without(p, frozenset(entry.skip_keys)) for p in wanted))
    facts = state.read_without(value, frozenset((*entry.skip_keys, *entry.text_keys)))
    return merge(facts, _as_code(state.read_below(value, frozenset(entry.text_keys))))


def _as_code(facts: Facts) -> Facts:
    """Facts of a value the database runs as a script: that it is text does not make it safe."""
    return {
        origin: fact if "js" in fact.cleared else replace(fact, cleared=fact.cleared - TEXT_CLEARS)
        for origin, fact in facts.items()
    }


def _flow(origin: str, fact: Fact, sink: SinkMatch, call: Call, index: int) -> FlowWitness:
    covered: frozenset[str] = frozenset()
    for step in fact.chain:
        covered |= step.covers
    label = sorted(fact.labels)[0] if fact.labels else UNKNOWN_SOURCE
    return FlowWitness(
        origin=origin,
        label=label,
        source_id=origin.split("@", 1)[0],
        steps=fact.chain,
        sink=sink,
        sink_location=call.location,
        sink_callee=callee_label(call.callee.text)[:200],
        arg_index=None if index < 0 else index,
        uncertain=fact.uncertain,
        guards=fact.guards,
        covered=covered,
        marks=marks_of(fact.cleared),
    )
