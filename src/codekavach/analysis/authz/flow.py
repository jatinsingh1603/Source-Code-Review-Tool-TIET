"""What each function does with an identifier, a record and the caller, as a summary (E17).

Owning epic: E17. ``Flows`` reads the lowered statements of a function once and says:

* which *lookups* it makes, and which values select the record;
* which values it *compares* with one another where that decides something: a branch, a value it
  returns, or a call that refuses by itself;
* what it returns and what it writes into the request object.

Values are described by labels relative to the function: a member of a parameter, a variable of
the function around it, a record one of its lookups gave, the caller. A call of another function
of the project puts the caller's labels in place of the callee's, so each function is read once
however many routes lead to it, and the work grows with the size of the project.

The reading is in source order and does not follow branches: an assignment replaces what a name
held. A comparison in an ``assert`` or in the condition of a Python comprehension does not count.
"""

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Final

from codekavach.analysis.authz import words
from codekavach.analysis.authz.asked import reached
from codekavach.analysis.authz.selects import selecting
from codekavach.analysis.authz.values import Values, lets_strangers_pass, library_name
from codekavach.analysis.taint.catalogue import Binding
from codekavach.analysis.taint.ir import (
    ANY_INDEX,
    Assign,
    Branch,
    Call,
    Const,
    Expr,
    Goto,
    IRFunction,
    Loop,
    Op,
    Place,
    Return,
    Unknown,
)
from codekavach.analysis.taint.project import FunctionKey, ProjectIndex, receiver_name
from codekavach.core.models import Location

Steps = tuple[str, ...]
Site = tuple[tuple[str, int, int], ...]
MAX_LABELS: Final = 48  # most labels kept for one value
MAX_STEPS: Final = 4  # longest member path kept of a parameter
MAX_DEPTH: Final = 40  # deepest chain of calls summarised
RECORD_SINKS: Final = frozenset({"sql", "nosql"})
HASHING: Final = ("createHash", "createHmac", "hashlib", "hmac")


@dataclass(frozen=True, slots=True)
class Label:
    """Where a value comes from, seen from inside one function.

    ``kind`` is ``param`` or ``outer`` (a parameter, or a variable of the function around it, with
    the members taken from it in ``steps``), ``symbol`` (something imported), ``caller``, ``role``
    (a member of the caller that says what it may do), ``record`` (the result of the lookup at
    ``site``) or ``compared`` (the outcome of a comparison of ``parts``).
    """

    kind: str
    name: str = ""
    steps: Steps = ()
    site: Site = ()
    parts: "frozenset[Label]" = frozenset()


Labels = frozenset[Label]
NOTHING: Final[Labels] = frozenset()
CALLER: Final = Label("caller")
ROLE: Final = Label("role")


@dataclass(frozen=True, slots=True)
class Lookup:
    """One reach for a record: where, by which call and which values select it."""

    site: Site
    location: Location
    callee: str
    keys: Labels


@dataclass(slots=True)
class FunctionFlow:
    """The summary of one function."""

    returns: Labels = NOTHING
    lookups: list[Lookup] = field(default_factory=list)
    checks: list[Labels] = field(default_factory=list)
    writes: list[tuple[Label, Labels]] = field(default_factory=list)


def flat(labels: Iterable[Label]) -> Labels:
    """The labels with the outcome of a comparison replaced by what was compared."""
    found: set[Label] = set()
    for label in labels:
        found |= label.parts if label.kind == "compared" else {label}
    return frozenset(found)


def compared(labels: Iterable[Label]) -> Labels:
    """The outcome of comparing ``labels``."""
    parts = flat(labels)
    return frozenset({Label("compared", parts=parts)}) if parts else NOTHING


def member(labels: Labels, step: str) -> Labels:
    """What the member ``step`` of a value with ``labels`` holds."""
    found: set[Label] = set()
    for label in labels:
        if label.kind in {"param", "outer", "symbol"} and len(label.steps) < MAX_STEPS:
            found.add(Label(label.kind, label.name, (*label.steps, step)))
        else:
            found.add(label)
            if label.kind == "caller" and words.names_a_role(step):
                found.add(ROLE)
    return frozenset(found)


def _members(labels: Labels, names: Steps) -> Labels:
    for name in names:
        labels = member(labels, name)
    return labels


class Flows:
    """The summaries of the functions of one project, made on demand."""

    def __init__(
        self,
        values: Values,
        binding: Callable[[str], Binding],
        is_principal: Callable[[str, str], bool],
        proves_the_caller: Callable[[str, str], bool],
    ) -> None:
        """How the names of a file are read, each given with the path of the file.

        ``is_principal`` says whether a resolved name is where the caller is kept, and
        ``proves_the_caller`` whether a function such as ``jwt.verify`` answers with who it is.
        """
        self.values = values
        self.index: ProjectIndex = values.index
        self.binding = binding
        self.is_principal = is_principal
        self.proves_the_caller = proves_the_caller
        self._known: dict[FunctionKey, FunctionFlow] = {}
        self._depth = 0

    def of(self, key: FunctionKey) -> FunctionFlow:
        """The summary of ``key``; empty for a function that is being summarised or unknown."""
        known = self._known.get(key)
        if known is not None:
            return known
        flow = self._known[key] = FunctionFlow()
        function = self.index.functions.get(key)
        if function is None or not function.is_analysed:
            return flow
        if self._depth >= MAX_DEPTH:
            del self._known[key]  # asked for on its own, the answer is complete
            return flow
        self._depth += 1
        try:
            _Reader(self, key[0], function, flow).read()
        finally:
            self._depth -= 1
        return flow


class _Reader:
    """Reads one function into its summary."""

    def __init__(self, flows: Flows, path: str, function: IRFunction, flow: FunctionFlow) -> None:
        self.flows = flows
        self.index = flows.index
        self.path = path
        self.function = function
        self.flow = flow
        self.binding = flows.binding(path)
        self.language = self.index.modules[path].language
        self.receiver = receiver_name(function, self.language)
        self.env: dict[str, Labels] = {}
        self.bound = {*function.params, *([self.receiver] if self.receiver else [])}
        self.internal = self.index.internal_names(path)
        self._pending: dict[str, None] = {}
        self._sites: set[Site] = set()

    def read(self) -> None:
        returns: set[Label] = set()
        passes = 2 if any(isinstance(s, Loop) for b in self.function.blocks for s in b.stmts) else 1
        for _ in range(passes):
            for block in self.function.blocks:
                for stmt in block.stmts:
                    if isinstance(stmt, Assign):
                        self._assign(stmt.target, self.value(stmt.value))
                    elif isinstance(stmt, Call):
                        self._call(stmt)
                    elif isinstance(stmt, Branch):
                        labels = self.value(stmt.condition)
                        if labels and self._matters(stmt):
                            self._decides(labels)
                    elif isinstance(stmt, Return) and stmt.value is not None:
                        returns |= self.value(stmt.value)
        for name in self._pending:  # a callback nobody was seen to call still runs
            self._run((self.path, name), {}, inline=True)
        self.flow.returns = self._few(returns)
        self.flow.checks = list(dict.fromkeys(self.flow.checks))

    def _matters(self, branch: Branch) -> bool:
        """Whether the two sides of a condition do anything but write a line to a log."""
        then = reached(self.function, [branch.then_block], handlers=False)
        other = reached(self.function, [branch.else_block], handlers=False)
        return any(
            not isinstance(stmt, Goto)
            and not (isinstance(stmt, Call) and words.only_logs(stmt.callee.text))
            for block in self.function.blocks
            if block.id in then ^ other
            for stmt in block.stmts
        )

    @staticmethod
    def _few(labels: Iterable[Label]) -> Labels:
        found = frozenset(labels)
        if len(found) <= MAX_LABELS:
            return found
        return frozenset(sorted(found, key=repr)[:MAX_LABELS])

    def _decides(self, labels: Labels) -> None:
        for label in labels:
            if label.kind == "compared":
                self.flow.checks.append(label.parts)
            elif label.kind != "record":
                self.flow.checks.append(frozenset({label}))

    def _assign(self, target: Place, labels: Labels) -> None:
        text = target.text
        for name in [n for n in self.env if n.startswith((f"{text}.", f"{text}["))]:
            del self.env[name]
        self.env[text] = self._few(labels)
        if not target.steps:
            return
        if target.base in self.bound:
            self.flow.writes.append((Label("param", target.base, _named(target.steps)), labels))
        elif target.base in self.function.captured:
            self.flow.writes.append((Label("outer", target.base, _named(target.steps)), labels))
        else:
            symbol = self._imported(target)
            if symbol is not None:
                self.flow.writes.append((Label("symbol", symbol), labels))

    # --- values ------------------------------------------------------------------------------

    def value(self, expr: Expr) -> Labels:
        """The labels of an expression."""
        if isinstance(expr, Place):
            return self.place(expr)
        if isinstance(expr, Const):
            if expr.name is None:
                return NOTHING
            inner = (self.path, expr.name)
            return self._translate(self.flows.of(inner).returns, {}, (), inline=True)
        if isinstance(expr, Unknown):
            return self._few(label for place in expr.mentions for label in self.place(place))
        labels = [self.value(operand) for operand in expr.operands]
        every = frozenset().union(*labels)
        if expr.style == "compare":
            return compared(every)
        if expr.operator in {"ternary_expression", "conditional_expression"}:
            for item in labels:  # the condition decides which of the two values it is
                self._decides(frozenset(label for label in item if label.kind == "compared"))
        return self._few(every)

    def place(self, place: Place) -> Labels:
        """The labels of the longest known prefix, with the members after it."""
        steps = place.steps
        for length in range(len(steps), -1, -1):
            text = place.base + "".join(steps[:length])
            known = self.env.get(text)
            if known is not None:
                return _members(known, _named(steps[length:]))
        if place.base in self.bound:
            return frozenset({Label("param", place.base, _named(steps))})
        if place.base in self.function.captured:
            return frozenset({Label("outer", place.base, _named(steps))})
        name = self._imported(place)
        if name is None:
            return NOTHING
        if self.flows.is_principal(self.path, name):
            return frozenset({CALLER, ROLE} if words.names_a_role(name) else {CALLER})
        return frozenset({Label("symbol", name)}) if steps else NOTHING

    def _imported(self, place: Place) -> str | None:
        """The library name of a place such as ``g.user``, or ``None`` for one of the project."""
        target = self.binding.aliases.get(place.base)
        if target is None or place.base in self.internal:
            return None
        return library_name(target + "".join(f".{step}" for step in _named(place.steps)))

    # --- calls -------------------------------------------------------------------------------

    def _call(self, call: Call) -> None:
        if call.defines is not None:
            self._pending.setdefault(call.defines)
            return
        found = self.index.targets(call, self.path, self.function).found
        target = found[0] if found else None
        if target is not None and target.key in self.index.functions:
            result = self._project_call(call, target.key, target.offset, target.receiver)
        else:
            result = self._library_call(call)
        if call.result is not None:
            self._assign(call.result, result)

    def _project_call(
        self, call: Call, key: FunctionKey, offset: int, receiver: Place | None
    ) -> Labels:
        callee = self.index.functions[key]
        bound: dict[str, Expr] = {}
        for at, value in enumerate(call.args):
            if at + offset < len(callee.params):
                bound[callee.params[at + offset]] = value
        bound |= {name: value for name, value in call.kwargs if name in callee.params}
        own = receiver_name(callee, self.index.modules[key[0]].language)
        if own is not None and receiver is not None:
            bound[own] = receiver
        inline = key[0] == self.path and key[1].startswith(f"{self.function.qualname}.")
        if inline:
            self._pending.pop(key[1], None)
        before = len(self.flow.lookups)
        returned = self._run(key, bound, inline=inline, call=call)
        if not any(label.kind in {"record", "compared"} for label in returned):
            # the record came back in a way the labels do not show, such as a resolved promise
            made = self.flow.lookups[before:]
            returned |= frozenset(Label("record", site=item.site) for item in made)
        if callee.name in {"__init__", "constructor"}:
            return self._few(label for value in bound.values() for label in self.value(value))
        return returned

    def _run(
        self,
        key: FunctionKey,
        bound: Mapping[str, Expr | Labels],
        *,
        inline: bool,
        call: Call | None = None,
    ) -> Labels:
        """Take over what ``key`` does, called with ``bound``; what it returns."""
        inner = self.flows.of(key)
        at: Site = () if inline or call is None else (self._where(call.location),)
        for lookup in inner.lookups:
            self._look(
                Lookup(
                    (*at, *lookup.site),
                    lookup.location if call is None or inline else call.location,
                    lookup.callee if call is None or inline else call.callee.text,
                    self._translate(lookup.keys, bound, at, inline=inline),
                )
            )
        for check in inner.checks:
            translated = self._translate(check, bound, at, inline=inline)
            if translated:
                self.flow.checks.append(translated)
        for place, labels in inner.writes:
            self._written(place, self._translate(labels, bound, at, inline=inline), bound)
        return self._translate(inner.returns, bound, at, inline=inline)

    def _written(self, place: Label, labels: Labels, bound: Mapping[str, Expr | Labels]) -> None:
        """An assignment to a member of something the function was given."""
        steps = "".join(f".{step}" for step in place.steps)
        if place.kind == "symbol":
            self.flow.writes.append((place, labels))
            return
        value = bound.get(place.name) if place.kind == "param" else Place(base=place.name)
        if isinstance(value, Place) and not value.base.startswith("$"):
            target = Place(base=value.base, steps=(*value.steps, *_steps(steps))[: MAX_STEPS + 2])
            self._assign(target, labels)

    def _translate(
        self, labels: Labels, bound: Mapping[str, Expr | Labels], at: Site, *, inline: bool
    ) -> Labels:
        """Labels of a called function as this function sees them."""
        found: set[Label] = set()
        for label in labels:
            if label.kind == "param":
                value = bound.get(label.name)
                if value is None:
                    continue
                if isinstance(value, Place):  # a member may have been given a value here
                    found |= self._member_of(value, label.steps)
                else:
                    known = value if isinstance(value, frozenset) else self._given(value, label)
                    found |= _members(known, label.steps)
            elif label.kind == "outer":
                outer = Place(base=label.name)
                found |= _members(self.place(outer), label.steps) if inline else NOTHING
            elif label.kind == "record":
                found.add(Label("record", site=(*at, *label.site)))
            elif label.kind == "compared":
                found |= compared(self._translate(label.parts, bound, at, inline=inline))
            else:
                found.add(label)
        return self._few(found)

    def _member_of(self, value: Place, names: Steps) -> Labels:
        """A member of ``value``, also one written by key: ``session.info["request"] = request``.

        The key of a written element is not kept, so the last one written stands for it.
        """
        steps = (*value.steps, *(f".{name}" for name in names))
        for length in range(len(steps), len(value.steps), -1):
            if value.base + "".join(steps[:length]) in self.env:
                break
            known = self.env.get(value.base + "".join(steps[: length - 1]) + ANY_INDEX)
            if known is not None:
                return _members(known, _named(steps[length:]))
        return self.place(Place(base=value.base, steps=steps))

    def _given(self, value: Expr, label: Label) -> Labels:
        """The part of an object literal the callee reads, or the whole value."""
        if isinstance(value, Op) and value.operator in {"object", "dictionary"} and label.steps:
            for pair in value.operands:
                key = pair.operands[0] if isinstance(pair, Op) and pair.operands else None
                if (
                    isinstance(key, Const)
                    and key.shape == label.steps[0]
                    and len(pair.operands if isinstance(pair, Op) else ()) > 1
                ):
                    assert isinstance(pair, Op)  # noqa: S101 - it has operands
                    return self.value(pair.operands[1])
        return self.value(value)

    def _library_call(self, call: Call) -> Labels:  # noqa: PLR0911 - one return per kind
        """A call whose code is not in the project: a lookup, a comparison or a plain function."""
        receiver = NOTHING if call.receiver is None else self.place(call.receiver)
        arguments = [self.value(value) for value in call.args]
        arguments += [self.value(value) for _, value in call.kwargs]
        selected = selecting(call, self.flows.values.made(self.path, self.function).get)
        given = frozenset().union(*(self.value(value) for value in selected))
        name = call.callee.text.removeprefix("new ")
        first = (words.words(name) or ("",))[0]
        key = key_of(call)
        if key is not None and receiver:
            return member(receiver, key)
        named = _attribute(call)
        if named is not None:
            return member(arguments[0], named)
        callee = call.callee.symbol
        if callee is not None and self.flows.is_principal(self.path, library_name(callee)):
            return frozenset({CALLER})
        proves = self.flows.proves_the_caller(self.path, library_name(callee or name))
        if proves and not lets_strangers_pass(call):
            return frozenset({CALLER})
        source = self.binding.source_for_call(call)
        if source is not None and not given:
            return frozenset({Label("symbol", library_name(callee or name))})
        if name == f"{self.receiver}.get_object":  # the one record a class view of Django shows
            given = frozenset({Label("param", self.receiver or "", ("kwargs",))})
            return self._record(call, "", NOTHING, given)
        if (
            first in words.ARRANGE and call.receiver is not None
        ):  # ``order_by(user.locale)`` selects no record
            return receiver
        if self._is_lookup(call, first, given):
            self._callbacks(call, NOTHING)
            return self._record(call, first, receiver, given)
        if first in words.CHAIN and any(label.kind == "record" for label in receiver):
            if CALLER in flat(given):
                self.flow.checks.append(flat(receiver | given))
            self._callbacks(call, receiver)
            return receiver
        result = receiver | given
        self._callbacks(call, receiver)
        refuses = words.means_guard(name) and CALLER in flat(result)
        if first in words.COMPARE or refuses:
            if refuses:
                self.flow.checks.append(flat(result))
            return compared(result)
        return self._few(result)

    def _is_lookup(self, call: Call, first: str, given: Labels) -> bool:
        """Whether the call reaches for a record that a value from outside selects."""
        if all(label.kind in {"caller", "role", "record"} for label in flat(given)):
            return False
        kinds = {sink.kind for sink in self.binding.sinks_for(call)}
        if kinds & RECORD_SINKS:
            return True
        if kinds or any(part in call.callee.text for part in HASHING):
            return False
        if first in words.LOOKUP:
            return (
                call.receiver is not None
                or call.callee.symbol is not None
                or len(words.words(call.callee.text)) > 1
            )
        return call.callee.text.endswith(".__getitem__")

    def _record(self, call: Call, first: str, receiver: Labels, given: Labels) -> Labels:
        """The record a lookup gives; a further step of one query is still the same record."""
        held = [label for label in receiver if label.kind == "record"]
        site = held[0].site if held and first in words.CHAIN else (self._where(call.location),)
        name = call.callee.text if len(call.callee.text) <= 200 else call.callee.text[:200]
        self._look(Lookup(site, call.location, name, flat(receiver | given)))
        record = frozenset({Label("record", site=site)})
        if first == "execute" and call.receiver is not None:  # the cursor now holds the rows
            self.env[call.receiver.text] = receiver | record
        self._callbacks(call, record)
        return record

    def _look(self, lookup: Lookup) -> None:
        if lookup.site in self._sites:
            for position, known in enumerate(self.flow.lookups):
                if known.site == lookup.site:
                    keys = known.keys | lookup.keys
                    self.flow.lookups[position] = Lookup(
                        known.site, known.location, known.callee, keys
                    )
            return
        self._sites.add(lookup.site)
        self.flow.lookups.append(lookup)

    def _callbacks(self, call: Call, given: Labels) -> None:
        """Run the inline functions a call gets: ``find(id).then((order) => ...)``."""
        for value in call.args:
            if isinstance(value, Const) and value.name is not None:
                callback = self.index.functions.get((self.path, value.name))
                if callback is None:
                    continue
                if given:
                    self._pending.pop(value.name, None)
                    bound = dict.fromkeys(callback.params, given)
                    self._run((self.path, value.name), bound, inline=True)

    @staticmethod
    def _where(location: Location) -> tuple[str, int, int]:
        return (location.path, location.start_line, location.start_col or 0)


def _named(steps: Steps) -> Steps:
    """The members of a path without its indexes: ``.rows[*].id`` is ``rows``, ``id``."""
    return tuple(step[1:] for step in steps if step != ANY_INDEX)[: MAX_STEPS + 2]


def _steps(text: str) -> Steps:
    return tuple(f".{part}" for part in text.split(".") if part)


def key_of(call: Call) -> str | None:
    """The key a call reads by name: ``body["id"]``, ``request.args.get("id")``."""
    value = call.args[0] if call.args else None
    name = call.callee.text.rpartition(".")[2]
    if name not in {"get", "__getitem__", "pop", "getlist", "header"}:
        return None
    text = value.shape if isinstance(value, Const) and value.kind == "str" else None
    return text or None


def _attribute(call: Call) -> str | None:
    """The attribute ``getattr(request.state, "user", None)`` reads."""
    if call.callee.text != "getattr" or len(call.args) < 2:
        return None
    name = call.args[1]
    return name.shape or None if isinstance(name, Const) and name.kind == "str" else None


__all__ = [
    "CALLER",
    "ROLE",
    "Flows",
    "FunctionFlow",
    "Label",
    "Labels",
    "Lookup",
    "flat",
    "key_of",
]
