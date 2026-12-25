"""Which values from outside a statement depends on, told apart from each other (issue 247).

Owning epic: E23. A query can be made of several values that the same request supplies. A test of
``args["sort"]`` protects nothing when the finding is about ``args["name"]``, so the evidence check
has to know which value is which. ``Origins`` follows the reads of a statement back through the
def-use chains to where each value enters the function:

* a parameter, a name of the module, or a call that brings a value in (``request.get_json()``);
* together with the members taken from it, so that ``data["name"]`` and ``data["sort"]`` differ,
  and ``request.args["name"]``, read twice, is one value.

An element whose key is not a literal is a value of its own at each place where it is read: nobody
knows that two of them are the same.
"""

from collections.abc import Callable, Iterable
from typing import Final, Literal, NamedTuple

from codekavach.analysis.taint.defuse import PARAM_INDEX, Definition, DefUse, Site, places_in
from codekavach.analysis.taint.ir import (
    ANY_INDEX,
    Assign,
    Call,
    Const,
    Expr,
    IRFunction,
    Op,
    Place,
    Stmt,
)
from codekavach.analysis.taint.strings import ELEMENT_READS, last_segment

MAX_STEPS: Final = 8
_LOOKS_UP: Final = frozenset({"__getitem__", "get", "Get"})

Start = tuple[str, int, int | None]
Outside = Callable[[Stmt | Place], bool]
"""Whether a statement or a name is one that brings a value in from outside."""
Cleans = Callable[[Site, Call], bool]


class Origin(NamedTuple):
    """One value: the name it enters by, the members taken from it, and where that is read."""

    name: str
    steps: tuple[str, ...]
    site: Site
    kind: Literal["outside", "parameter", "other"]

    def same(self, other: "Origin") -> bool:
        """Whether both are one value, or one is a part of the other."""
        shared = min(len(self.steps), len(other.steps))
        return self.name == other.name and self.steps[:shared] == other.steps[:shared]


class _Read(NamedTuple):
    """A place that a statement reads, and the members that are taken from it afterwards."""

    place: Place
    steps: tuple[str, ...] = ()

    def whole(self) -> Place:
        place = self.place
        return place.model_copy(update={"steps": (*place.steps, *self.steps)})


def start_of(stmt: Stmt) -> Start | None:
    """Where ``stmt`` begins, as the steps of a taint path say it."""
    place = getattr(stmt, "location", None)
    return None if place is None else (place.path, place.start_line, place.start_col)


class Origins:
    """Follows values back through one function.

    ``enters`` lists the statements at which a value comes in although nothing in this function
    says so, such as the call of a project function that reads the request.
    """

    def __init__(
        self,
        function: IRFunction,
        info: DefUse,
        *,
        outside: Outside = lambda _: False,
        enters: Iterable[Start] = (),
    ) -> None:
        self._function = function
        self._info = info
        self._stmts = {block.id: block.stmts for block in function.blocks}
        self._outside = outside
        self._enters = frozenset(enters)
        self._given = {*function.params, *function.captured}

    def of(
        self, places: Iterable[Place], site: Site, *, cleans: Cleans | None = None
    ) -> set[Origin]:
        """The values that ``places``, read at ``site``, are made of.

        With ``cleans`` a value that every way leads through a call for which it is true is left
        out: what comes out of that call is harmless.
        """
        return self._of([_Read(place) for place in places], site, cleans)

    def _of(self, reads: list[_Read], site: Site, cleans: Cleans | None = None) -> set[Origin]:
        found: set[Origin] = set()
        seen: set[tuple[_Read, Site]] = set()
        followed: set[tuple[Definition, tuple[str, ...]]] = set()  # many reads share one of them
        pending = [(read, site) for read in reads]
        while pending:
            read, where = pending.pop()
            if (read, where) in seen:
                continue
            seen.add((read, where))
            place = read.place
            known = self._info.definitions(place, where.block, where.index)
            made = [item for item in known if item.site.index != PARAM_INDEX]
            if not known or len(made) < len(known):
                found.add(self._entry(read.whole(), where))
            for item in made:
                rest = _shortened((*_rest(place, item), *read.steps))
                if (item, rest) in followed:
                    continue
                followed.add((item, rest))
                stmt = self._stmts[item.site.block][item.site.index]
                if isinstance(stmt, Call):
                    if cleans is not None and cleans(item.site, stmt):
                        continue
                    origin = self._brought(stmt, item.site, rest)
                    if origin is not None:
                        found.add(origin)
                        continue
                pending.extend((part, item.site) for part in self._sources(stmt, rest))
        return found

    def given_by(self, stmt: Stmt, site: Site) -> set[Origin]:
        """The values that the result of ``stmt`` is made of."""
        brought = self._brought(stmt, site, ()) if isinstance(stmt, Call) else None
        return {brought} if brought is not None else self._of(self._sources(stmt, ()), site)

    def _entry(self, place: Place, site: Site) -> Origin:
        """A name that is not given a value in the function before ``site``."""
        given = place.base in self._given
        kind: Literal["outside", "parameter", "other"] = "parameter" if given else "other"
        if self._outside(place):
            kind = "outside"
        if ANY_INDEX in place.steps or place.truncated:
            return Origin(f"{place.text} {site}", (), site, kind)
        return Origin(place.base, place.steps, site, kind)

    def _brought(self, call: Call, site: Site, rest: tuple[str, ...]) -> Origin | None:
        """The value a call brings in, when it is a source of its own."""
        if self._outside(call):
            if call.receiver is not None and self._outside(call.receiver) and _element(call):
                return None  # ``request.args.get("name")`` is a member of ``request.args``
            key = _keys(call)
            name = f"{call.callee.text}({key})" if key else f"{call.callee.text} {site}"
            return Origin(name, rest, site, "outside")
        if start_of(call) in self._enters and _element(call) is None:
            return Origin(f"{call.callee.text} {site}", rest, site, "outside")
        return None

    def _sources(self, stmt: Stmt, rest: tuple[str, ...]) -> list[_Read]:
        """What the value that ``stmt`` gives, or the member ``rest`` of it, is made of."""
        if isinstance(stmt, Assign):
            if isinstance(stmt.value, Place):
                return [_Read(stmt.value, rest)]
            return [_Read(place) for place in places_in(_member(stmt.value, rest))]
        if not isinstance(stmt, Call):
            return [_Read(place) for place in getattr(stmt, "mentions", ())]
        element = _element(stmt)
        if element is not None:  # and what is returned when there is no such member
            others = [*stmt.args[1:], *(value for _, value in stmt.kwargs)]
            taken = _Read(element.place, _shortened((*element.steps, *rest)))
            return [taken, *(_Read(place) for value in others for place in places_in(value))]
        given = [place for arg in stmt.args for place in places_in(arg)]
        given += [place for _, value in stmt.kwargs for place in places_in(value)]
        owner = stmt.receiver
        # ``db.format(name)`` is made of the name and not of the connection it is called on
        if owner is not None and not (given and not owner.steps and owner.base in self._given):
            given.append(owner)
        return [_Read(place) for place in given]


def _rest(place: Place, definition: Definition) -> tuple[str, ...]:
    """The members of the defined place that ``place`` reads."""
    written = definition.place.steps
    return place.steps[len(written) :] if place.steps[: len(written)] == written else ()


def _shortened(steps: tuple[str, ...]) -> tuple[str, ...]:
    """``steps``, cut where a loop would make them longer for ever."""
    return steps if len(steps) <= MAX_STEPS else (*steps[: MAX_STEPS - 1], ANY_INDEX)


def _element(call: Call) -> _Read | None:
    """The member a call reads: ``data["name"]``, ``args.get("name", "")``, ``names[i]``."""
    if call.receiver is None or not call.args:
        return None
    method, key = last_segment(call.callee.text), call.args[0]
    if method not in ELEMENT_READS:
        return None
    if isinstance(key, Const) and key.kind in {"str", "int"} and key.shape:
        return _Read(call.receiver, (f".{key.shape}",))
    return _Read(call.receiver, (ANY_INDEX,)) if method in _LOOKS_UP else None


def _keys(call: Call) -> str:
    """The literal texts a source is asked for: ``getParameter("name")`` answers the same twice."""
    if call.receiver is None or not call.args:
        return ""
    shapes = [arg.shape for arg in call.args if isinstance(arg, Const) and arg.kind == "str"]
    if len(shapes) != len(call.args) or not all(shapes):
        return ""
    return ", ".join(repr(shape) for shape in shapes)


def _member(value: Expr, steps: tuple[str, ...]) -> Expr:
    """The part of an object literal that ``steps`` reads, or all of ``value``."""
    while steps and isinstance(value, Op) and value.operator == "object":
        inner = next(
            (
                pair.operands[1]
                for pair in value.operands
                if isinstance(pair, Op)
                and pair.operator == "pair"
                and len(pair.operands) == 2
                and isinstance(pair.operands[0], Const)
                and f".{pair.operands[0].shape}" == steps[0]
            ),
            None,
        )
        if inner is None:
            break
        value, steps = inner, steps[1:]
    return value


__all__ = ["Cleans", "Origin", "Origins", "Outside", "Start", "start_of"]
