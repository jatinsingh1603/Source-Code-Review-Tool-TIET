"""The taint lattice and the per-program-point state (E17-02).

Owning epic: E17. A value is ``Untainted``, ``Tainted(labels)`` or ``Unknown``. Labels are the
source kinds of the catalogue vocabulary (``http_param``, ``cli``, ...), because a value read from
a query string and one read from a database are different risks. ``Unknown`` is what an unmodelled
call returns when an argument was tainted: it is reported as tainted but the path is marked
uncertain, so the reasoning layer and the auditor can see the engine guessed. ``Unknown`` is never
turned into ``Untainted``, which is how a real flaw would disappear.

The state maps a place to the *facts* about it, one fact per origin (the source read that
introduced the taint). A fact carries the chain of steps that carried the taint from its source,
the contexts for which a sanitiser or a narrowing conversion has cleared it and the lines of the
branches that tested it. Keeping one fact per origin lets one sink report one path per source, and
keeping the shorter chain when two paths of one origin meet makes the iteration over a loop
converge and prefers short paths, which is also the smaller payload for the slicer.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Final

from codekavach.analysis.taint.ir import ANY_INDEX, Place
from codekavach.analysis.taint.strings import ANY_CONTEXT, MARK, UNREAD
from codekavach.core.models import Location, TaintRole

MAX_ORIGINS: Final = 8
MAX_GUARDS: Final = 16
_NOTHING: Final[Mapping[str, frozenset[str]]] = MappingProxyType({})
_Texts = Mapping[str, tuple[Place, frozenset[str]]]
_NO_TEXTS: Final[_Texts] = MappingProxyType({})
NOT_READ: Final = frozenset({UNREAD})
"""What is known of a text that the code does not show."""


@dataclass(frozen=True, slots=True)
class Untainted:
    """No tainted data."""


@dataclass(frozen=True, slots=True)
class Tainted:
    """Data derived from the sources with these kinds."""

    labels: frozenset[str]


@dataclass(frozen=True, slots=True)
class Unknown:
    """Possibly tainted: an unmodelled step touched tainted data. ``labels`` are those it saw."""

    labels: frozenset[str] = frozenset()


Lattice = Untainted | Tainted | Unknown


def join(left: Lattice, right: Lattice) -> Lattice:
    """The least upper bound: union of labels; ``Unknown`` absorbs ``Tainted`` and stays Unknown."""
    if isinstance(left, Untainted):
        return right
    if isinstance(right, Untainted):
        return left
    labels = left.labels | right.labels
    if isinstance(left, Unknown) or isinstance(right, Unknown):
        return Unknown(labels)
    return Tainted(labels)


@dataclass(frozen=True, slots=True)
class Step:
    """One step of a witness chain, before it becomes a ``TaintStep``.

    ``covers`` is set on sanitiser steps: the contexts the sanitiser is adequate for. ``note``
    names an operation and a symbol, never a literal value.
    """

    role: TaintRole
    location: Location
    note: str | None = None
    covers: frozenset[str] = frozenset()
    symbol: str | None = None  # the function the step is in, when it is not the analysed one
    quotes: bool = False  # a sanitiser that is adequate between quotes only


@dataclass(frozen=True, slots=True)
class Fact:
    """Taint of one origin at one place."""

    value: Tainted | Unknown
    chain: tuple[Step, ...]
    cleared: frozenset[str] = frozenset()
    guards: tuple[int, ...] = ()

    @property
    def labels(self) -> frozenset[str]:
        """The source kinds of the value."""
        return self.value.labels

    @property
    def uncertain(self) -> bool:
        """Whether an unmodelled step was crossed."""
        return isinstance(self.value, Unknown)


Facts = dict[str, Fact]


def harmless_in_both(left: frozenset[str], right: frozenset[str]) -> frozenset[str]:
    """The contexts two values are both harmless in; ``ANY_CONTEXT`` stands for all of them."""
    if ANY_CONTEXT in left:
        return right
    return left if ANY_CONTEXT in right else left & right


def _prefer(left: Fact, right: Fact) -> Fact:
    """Merge two facts of one origin: shorter chain, weaker clearing, union of guards."""
    if left is right:  # the usual case where two branches meet that did not touch the value
        return left
    first, second = (left, right) if len(left.chain) <= len(right.chain) else (right, left)
    guards = tuple(dict.fromkeys(first.guards + second.guards))[:MAX_GUARDS]
    return Fact(
        value=join(first.value, second.value),  # type: ignore[arg-type]
        chain=first.chain,
        cleared=harmless_in_both(first.cleared, second.cleared),
        guards=guards,
    )


def _worth(fact: Fact, origin: str) -> tuple[bool, int, bool, int, str]:
    """The order in which origins are kept when there are too many.

    The note of a team decision clears nothing, so a value that has one is no less worth keeping
    than one that was cleared somewhere. It only comes after its equals without a note.
    """
    contexts = sum(not name.startswith(MARK) for name in fact.cleared)
    marked = contexts < len(fact.cleared)
    return ANY_CONTEXT in fact.cleared, contexts, marked, len(fact.chain), origin


def merge(*parts: Facts) -> Facts:
    """The facts of several values joined, by origin; at most ``MAX_ORIGINS`` of them.

    Those harmless in the fewest contexts are kept, then those with the shortest chains: a value
    that nothing checked must not make room for the ones that an allow-list let through.

    One value on its own is returned as it is: facts are replaced, never edited in place.
    """
    filled = [part for part in parts if part]
    if len(filled) == 1:
        return filled[0]
    merged: Facts = {}
    for part in filled:
        for origin, fact in part.items():
            existing = merged.get(origin)
            merged[origin] = fact if existing is None else _prefer(existing, fact)
    if len(merged) > MAX_ORIGINS:
        keep = sorted(merged, key=lambda key: _worth(merged[key], key))[:MAX_ORIGINS]
        merged = {key: merged[key] for key in sorted(keep)}
    return merged


def _same_place(left: Location, right: Location) -> bool:
    """``left == right``; most pairs are one object or differ in the line."""
    return left is right or (left.start_line == right.start_line and left == right)


def with_step(facts: Facts, step: Step, *, uncertain: bool = False) -> Facts:
    """``facts`` with ``step`` appended to every chain.

    A propagator step at the location the chain already ends at is not repeated; a sanitiser step
    is always kept. ``uncertain`` turns every value into ``Unknown``.
    """
    out: Facts = {}
    for origin, fact in facts.items():
        chain = fact.chain
        repeated = (
            step.role is not TaintRole.SANITISER
            and bool(chain)
            and _same_place(chain[-1].location, step.location)
        )
        if not repeated:
            chain = (*chain, step)
        value = Unknown(fact.labels) if uncertain else fact.value
        cleared = fact.cleared | step.covers
        out[origin] = Fact(value, chain, cleared, fact.guards)
    return out


def with_cleared(facts: Facts, contexts: frozenset[str]) -> Facts:
    """``facts`` additionally cleared for ``contexts`` (narrowing conversions)."""
    return {
        o: f if contexts <= f.cleared else Fact(f.value, f.chain, f.cleared | contexts, f.guards)
        for o, f in facts.items()
    }


def _either_text(left: _Texts, right: _Texts) -> _Texts:
    """The texts of both states; a place that only one lists holds an unread text in the other."""
    if left is right or left == right:
        return left
    found = {}
    for name in dict.fromkeys((*left, *right)):
        place = (left.get(name) or right[name])[0]
        sides = (side[name][1] if name in side else NOT_READ for side in (left, right))
        found[name] = (place, frozenset().union(*sides))
    return found


def _one_of(place: Place, stored: Place) -> bool:
    """Whether ``place`` names any element (``row[*]``) and ``stored`` may be one (``row.name``)."""
    pairs = zip(place.steps, stored.steps, strict=False)
    return all(step in {ANY_INDEX, held} for step, held in pairs)


def comes_from(facts: Facts, earlier: Facts) -> bool:
    """Whether every fact of ``earlier`` leads on to ``facts``: its value did not change since."""
    return all(
        origin in facts and facts[origin].chain[: len(fact.chain)] == fact.chain
        for origin, fact in earlier.items()
    )


def with_guard(facts: Facts, line: int) -> Facts:
    """``facts`` noting that a branch on line ``line`` tested them."""
    out: Facts = {}
    for origin, fact in facts.items():
        guards = fact.guards if line in fact.guards else (*fact.guards, line)
        out[origin] = Fact(fact.value, fact.chain, fact.cleared, guards[:MAX_GUARDS])
    return out


@dataclass(slots=True)
class TaintState:
    """Facts per place at one program point. Entries are replaced, never edited in place."""

    entries: dict[str, tuple[Place, Facts]] = field(default_factory=dict)
    checked: Mapping[str, frozenset[str]] = _NOTHING
    """Members of an object (``req.query.sort``) an allow-list test vouched for on every way here,
    and the contexts they are harmless in. The object keeps its facts, because its other members
    were not tested."""
    texts: _Texts = _NO_TEXTS
    """How the text each place holds can end (``querytext``); kept only in a function
    that puts a value whose quotes alone were escaped in a text. A place not listed is unread."""

    def copy(self) -> "TaintState":
        """A state sharing its (immutable by convention) entries."""
        return TaintState(dict(self.entries), self.checked, self.texts)

    def read(self, place: Place) -> Facts:
        """The facts of every stored place that can denote the same storage as ``place``."""
        base = place.base
        some = ANY_INDEX in place.steps
        found = [
            facts
            for stored, facts in self.entries.values()
            if stored.base == base and (stored.related(place) or (some and _one_of(place, stored)))
        ]
        return merge(*found) if found else {}

    def read_whole(self, place: Place) -> Facts:
        """The facts of the value ``place`` itself, without those only a member of it holds."""
        found = [
            facts
            for stored, facts in self.entries.values()
            if stored.related(place) and len(stored.steps) <= len(place.steps)
        ]
        return merge(*found) if found else {}

    def read_without(self, place: Place, names: frozenset[str]) -> Facts:
        """The facts of ``place`` without what it holds below a member called one of ``names``."""
        depth = len(place.steps)
        skipped = {f".{name}" for name in names}
        found = [
            facts
            for stored, facts in self.entries.values()
            if stored.related(place) and skipped.isdisjoint(stored.steps[depth:])
        ]
        return merge(*found) if found else {}

    def read_below(self, place: Place, names: frozenset[str]) -> Facts:
        """Only the facts stored below ``place`` under a member called one of ``names``."""
        depth = len(place.steps)
        wanted = {f".{name}" for name in names}
        found = [
            facts
            for stored, facts in self.entries.values()
            if stored.related(place) and not wanted.isdisjoint(stored.steps[depth:])
        ]
        return merge(*found) if found else {}

    def write(self, place: Place, facts: Facts) -> None:
        """Store ``facts`` at ``place``: a strong write replaces it and the paths below it."""
        key = place.text
        self.forget_text(place)
        if self.checked:  # a write to ``list[*]`` may be one to the element that was tested
            start = key.partition(ANY_INDEX)[0]
            self.checked = {n: c for n, c in self.checked.items() if not n.startswith(start)}
        if place.strong():
            for name in [
                name
                for name, (stored, _) in self.entries.items()
                if stored.base == place.base and stored.steps[: len(place.steps)] == place.steps
            ]:
                del self.entries[name]
            if facts:
                self.entries[key] = (place, facts)
            return
        self.add(place, facts)

    def add(self, place: Place, facts: Facts) -> None:
        """Add ``facts`` to what ``place`` holds, for a write that may not have happened."""
        if facts:
            existing = self.entries.get(place.text)
            self.entries[place.text] = (place, merge(existing[1], facts) if existing else facts)

    def text_of(self, place: Place) -> frozenset[str]:
        """How the text ``place`` holds can end."""
        known = self.texts.get(place.text)
        return NOT_READ if known is None else known[1]

    def note_text(self, place: Place, texts: frozenset[str]) -> None:
        """Remember how the text ``place`` was just given can end."""
        self.forget_text(place)
        if texts != NOT_READ and place.strong():
            self.texts = {**self.texts, place.text: (place, texts)}

    def forget_text(self, place: Place) -> None:
        """Take the texts of ``place``, and of what is above or below it, as unread."""
        base = place.base  # compared here: a long script holds the texts of many variables
        gone = {
            name
            for name, (held, _) in self.texts.items()
            if held.base == base and held.related(place)
        }
        if gone:
            self.texts = {n: t for n, t in self.texts.items() if n not in gone}

    def guard(self, origins: set[str], line: int) -> None:
        """Note on every fact of these origins that the branch on ``line`` tested them."""
        for name, (stored, facts) in list(self.entries.items()):
            if origins.isdisjoint(facts):
                continue
            tested = with_guard({o: f for o, f in facts.items() if o in origins}, line)
            self.entries[name] = (stored, {o: tested.get(o, f) for o, f in facts.items()})

    def checked_for(self, place: Place) -> frozenset[str]:
        """The contexts a test vouched for the member ``place`` is in, or for one it is part of."""
        if not self.checked:
            return frozenset()
        sizes = range(1, len(place.steps) + 1)
        names = (Place(base=place.base, steps=place.steps[:size]).text for size in sizes)
        return frozenset().union(*(self.checked.get(name, ()) for name in names))

    def accept(self, place: Place, contexts: frozenset[str]) -> None:
        """Mark a value that a test found in a list as harmless, with what was made of it.

        Not every value of the same origin is: ``form.path`` came in with ``form.kind``, and only
        one of them was tested.
        """
        if place.steps and place.strong():
            known = self.checked.get(place.text, frozenset())
            self.checked = {**self.checked, place.text: known | contexts}
        _, tested = self.entries.get(place.text, (place, {}))
        for origin, fact in tested.items():
            alone = not any(
                name != place.text and origin in facts and facts[origin].chain == fact.chain
                for name, (_, facts) in self.entries.items()
            )
            for name, (stored, facts) in list(self.entries.items()):
                found = facts.get(origin)
                if found is None:
                    continue
                if name == place.text or (alone and found.chain[: len(fact.chain)] == fact.chain):
                    cleared = replace(found, cleared=found.cleared | contexts)
                    self.entries[name] = (stored, {**facts, origin: cleared})

    def join(self, other: "TaintState") -> "TaintState":
        """The state holding the facts of both."""
        joined: dict[str, tuple[Place, Facts]] = dict(self.entries)
        for name, entry in other.entries.items():
            existing = joined.get(name)
            place, facts = entry
            if existing is entry and len(facts) <= MAX_ORIGINS:
                continue
            joined[name] = (place, merge(existing[1], facts) if existing else facts)
        checked = {
            name: harmless_in_both(contexts, other.checked[name])
            for name, contexts in self.checked.items()
            if name in other.checked
        }
        return TaintState(joined, checked, _either_text(self.texts, other.texts))

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, TaintState)
            and self.checked == other.checked
            and self.texts == other.texts
            and {name: facts for name, (_, facts) in self.entries.items()}
            == {name: facts for name, (_, facts) in other.entries.items()}
        )

    __hash__ = None  # type: ignore[assignment]
