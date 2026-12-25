"""One lowered function, seen from the place where the value becomes dangerous (issue 247).

Owning epic: E23. A sanitiser or a guard protects a call only when the program cannot get to the
call without it and when it is about the value the call receives. ``FunctionFlow`` answers both
questions from the control flow graph and the def-use chains of the taint engine:

* ``always(site)``: every way from the start of the function to the target passes ``site``;
* ``feeds(site)``: the result of ``site`` is part of what the target reads;
* ``about(site)``: ``site`` reads a value the target reads too;
* ``rejects(site)``: ``site`` decides a branch of which only one side leads to the target.

A call that ends the function (``abort(400)``, ``sys.exit()``) leads nowhere. ``about`` can also be
asked of parameters: ``value`` names those that hold the value of a function that only checks it.
``only(origin)`` is the same function seen for one of the values that a target reads: a test of
another one says nothing about it.
"""

from collections.abc import Iterable
from copy import copy
from functools import cached_property
from typing import NamedTuple

from codekavach.analysis.taint.defuse import (
    PARAM_INDEX,
    Definition,
    Site,
    analyse,
    reads_of,
)
from codekavach.analysis.taint.ir import Assign, Branch, Call, Expr, IRFunction, Place, Stmt
from codekavach.analysis.verify.guards import leaves
from codekavach.analysis.verify.origins import Origin, Origins, Outside, Start, start_of


class Gate(NamedTuple):
    """A branch only one side of which leads to the target; ``holds``: when its condition does."""

    site: Site
    branch: Branch
    holds: bool


class FunctionFlow:
    """What leads to ``targets``, the dangerous statements of one function."""

    def __init__(
        self,
        function: IRFunction,
        targets: Iterable[Site],
        *,
        value: Iterable[str] = (),
        outside: Outside = lambda _: False,
        enters: Iterable[Start] = (),
    ) -> None:
        """``outside`` and ``enters`` say where values come in from outside (``origins.py``)."""
        self.function = function
        self.targets = frozenset(targets)
        self._info = analyse(function)
        self._blocks = {block.id: block for block in function.blocks}
        self._ends = {
            block.id
            for block in function.blocks
            if any(isinstance(stmt, Call) and leaves(stmt) for stmt in block.stmts)
        }
        self._sites, self._definitions, self._free = self._backward(self.targets)
        wanted = frozenset(value)
        if wanted:
            self._definitions = {d for d in self._info.parameters if d.place.base in wanted}
            self._free = set()
        self.origins = Origins(function, self._info, outside=outside, enters=enters)
        self._only: Origin | None = None

    def only(self, origin: Origin) -> "FunctionFlow":
        """This function, with ``origin`` as the only value that anybody asks about."""
        found = copy(self)
        found._only = origin
        return found

    @cached_property
    def read(self) -> set[Origin]:
        """Every value that the targets read."""
        return {
            origin
            for site in self.targets
            for origin in self.origins.of(self._reads(site, target=True), site)
        }

    def taken_at(self, start: Start) -> set[Origin]:
        """The values that the statements which begin at ``start`` take or bring in."""
        return {
            origin
            for block in self.function.blocks
            for index, stmt in enumerate(block.stmts)
            if start_of(stmt) == start
            for origin in self.origins.given_by(stmt, Site(block.id, index))
        }

    def at(self, site: Site) -> Stmt:
        """The statement at ``site``."""
        return self._blocks[site.block].stmts[site.index]

    def _reads(self, site: Site, *, target: bool) -> list[Place]:
        """What ``site`` reads; for a target call not the object it is called on."""
        stmt = self.at(site)
        if target and isinstance(stmt, Call):
            stmt = stmt.model_copy(update={"receiver": None})
        return reads_of(stmt)

    def _backward(self, start: Iterable[Site]) -> tuple[set[Site], set[Definition], set[Place]]:
        """The sites, the definitions and the undefined names that ``start`` depends on."""
        sites: set[Site] = set()
        definitions: set[Definition] = set()
        free: set[Place] = set()
        pending = [(site, True) for site in start]
        while pending:
            site, first = pending.pop()
            if site in sites:
                continue
            sites.add(site)
            if site.index == PARAM_INDEX:
                continue
            for place in self._reads(site, target=first):
                found = self._info.definitions(place, site.block, site.index)
                if not found:
                    free.add(place)
                for definition in found:
                    definitions.add(definition)
                    pending.append((definition.site, False))
        return sites, definitions, free

    def _reaches(self, start: int, *, without: int | None = None) -> bool:
        """Whether the program can get from block ``start`` to a target, avoiding ``without``."""
        wanted = {site.block for site in self.targets}
        seen = {without} if without is not None else set()
        pending = [start]
        while pending:
            block = pending.pop()
            if block in seen:
                continue
            if block in wanted:
                return True
            seen.add(block)
            if block in self._ends:
                continue
            pending.extend(self._info.cfg.successors.get(block, ()))
        return False

    def always(self, site: Site) -> bool:
        """Whether every way to every target passes ``site`` first."""
        for target in self.targets:
            if target.block == site.block and target.index < site.index:
                return False
        others = any(target.block != site.block for target in self.targets)
        return not others or (
            self._info.cfg.order[:1] == (site.block,)
            or not self._reaches(self._info.cfg.order[0], without=site.block)
        )

    def feeds(self, site: Site) -> bool:
        """Whether the result of ``site`` is part of what a target reads."""
        return site in self._sites

    def about(self, site: Site) -> bool:
        """Whether ``site`` reads a value that a target reads too."""
        same = self.is_value if self._only is None else self._holds
        return any(same(place, site) for place in self._reads(site, target=False))

    def _holds(self, place: Place, site: Site) -> bool:
        """Whether ``place`` is made of the one value this view is about."""
        only = self._only
        return only is not None and any(
            only.same(origin) for origin in self.origins.of([place], site)
        )

    def from_outside(self, place: Place, site: Site) -> bool:
        """Whether ``place``, read at ``site``, is made of something else that a caller chose."""
        ours = self.read if self._only is None else {self._only}
        there = self.origins.of([place], site)
        return not any(one.same(other) for one in there for other in ours) and any(
            origin.kind == "outside" for origin in there
        )

    def is_value(self, place: Place, site: Site) -> bool:
        """Whether ``place``, read at ``site``, is what a target reads too."""
        if self._only is not None and not self._holds(place, site):
            return False
        found = self._info.definitions(place, site.block, site.index)
        if found:
            return bool(self._definitions.intersection(found))
        return any(place.related(other) for other in self._free)

    def reads_value(self, place: Place, site: Site) -> bool:
        """Whether ``place``, read at ``site``, is that value or was made from it."""
        if self._only is not None:
            return self._holds(place, site)
        seen: set[tuple[str, Site]] = set()
        pending = [(place, site)]
        while pending:
            item, where = pending.pop()
            if (item.text, where) in seen:
                continue
            seen.add((item.text, where))
            if self.is_value(item, where):
                return True
            for definition in self._info.definitions(item, where.block, where.index):
                if definition.site.index != PARAM_INDEX:
                    made = self._reads(definition.site, target=False)
                    pending.extend((read, definition.site) for read in made)
        return False

    def defined(self, place: Place, site: Site) -> list[tuple[Expr | Call, Site]]:
        """What ``place`` was given before ``site``; empty when one way to it is not known."""
        given: list[tuple[Expr | Call, Site]] = []
        for definition in self._info.definitions(place, site.block, site.index):
            stmt = None if definition.site.index == PARAM_INDEX else self.at(definition.site)
            if definition.place.text != place.text or not isinstance(stmt, Assign | Call):
                return []
            given.append((stmt if isinstance(stmt, Call) else stmt.value, definition.site))
        return given

    def swallowed(self, site: Site) -> bool:
        """Whether an exception raised at ``site`` is caught and the target still reached."""
        stmt = self.at(site)
        handler = stmt.handler if isinstance(stmt, Call) else None
        return handler is not None and self._reaches(handler)

    @cached_property
    def gates(self) -> list[tuple[Gate, set[Site]]]:
        """The branches of which one side only leads to the target, with what decides them."""
        found: list[tuple[Gate, set[Site]]] = []
        for block in self.function.blocks:
            for index, stmt in enumerate(block.stmts):
                site = Site(block.id, index)
                if not isinstance(stmt, Branch) or not self.always(site):
                    continue
                then, other = (
                    self._reaches(arm, without=block.id)
                    for arm in (stmt.then_block, stmt.else_block)
                )
                if then is not other:
                    found.append((Gate(site, stmt, holds=then), self._backward([site])[0]))
        return found

    def rejects(self, site: Site) -> list[Gate]:
        """The branches that ``site`` decides and that keep a value away from the target."""
        return [gate for gate, decided_by in self.gates if site in decided_by]


__all__ = ["FunctionFlow", "Gate"]
