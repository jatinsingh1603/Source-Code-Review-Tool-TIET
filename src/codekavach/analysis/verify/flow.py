"""One lowered function, seen from the place where the value becomes dangerous (issue 247).

Owning epic: E23. A sanitiser or a guard protects a call only when the program cannot get to the
call without it and when it is about the value the call receives. ``FunctionFlow`` answers both
questions from the control flow graph and the def-use chains of the taint engine:

* ``always(site)``: every way from the start of the function to the target passes ``site``;
* ``feeds(site)``: the result of ``site`` is part of what the target reads;
* ``about(site)``: ``site`` reads a value the target reads too;
* ``rejects(site)``: ``site`` decides a branch of which only one side leads to the target.
"""

from collections.abc import Iterable
from functools import cached_property

from codekavach.analysis.taint.defuse import (
    PARAM_INDEX,
    Definition,
    Site,
    analyse,
    reads_of,
)
from codekavach.analysis.taint.ir import Branch, Call, IRFunction, Place, Stmt


class FunctionFlow:
    """What leads to ``targets``, the dangerous statements of one function."""

    def __init__(self, function: IRFunction, targets: Iterable[Site]) -> None:
        self.function = function
        self.targets = frozenset(targets)
        self._info = analyse(function)
        self._blocks = {block.id: block for block in function.blocks}
        self._sites, self._definitions, self._free = self._backward(self.targets)

    def at(self, site: Site) -> Stmt:
        """The statement at ``site``."""
        return self._blocks[site.block].stmts[site.index]

    def _reads(self, site: Site, *, target: bool) -> list[Place]:
        """What ``site`` reads; for a target call not the object it is called on."""
        stmt = self.at(site)
        if target and isinstance(stmt, Call):
            stmt = stmt.model_copy(update={"receiver": None})
        return reads_of(stmt)

    def _backward(self, start: Iterable[Site]) -> tuple[set[Site], set[Definition], set[str]]:
        """The sites, the definitions and the undefined names that ``start`` depends on."""
        sites: set[Site] = set()
        definitions: set[Definition] = set()
        free: set[str] = set()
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
                    free.add(place.base)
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
        for place in self._reads(site, target=False):
            found = self._info.definitions(place, site.block, site.index)
            if self._definitions.intersection(found) or (not found and place.base in self._free):
                return True
        return False

    def swallowed(self, site: Site) -> bool:
        """Whether an exception raised at ``site`` is caught and the target still reached."""
        stmt = self.at(site)
        handler = stmt.handler if isinstance(stmt, Call) else None
        return handler is not None and self._reaches(handler)

    @cached_property
    def _gates(self) -> list[tuple[Site, set[Site]]]:
        """The branches of which one side only leads to the target, with what decides them."""
        found: list[tuple[Site, set[Site]]] = []
        for block in self.function.blocks:
            for index, stmt in enumerate(block.stmts):
                site = Site(block.id, index)
                if not isinstance(stmt, Branch) or not self.always(site):
                    continue
                arms = [
                    self._reaches(arm, without=block.id)
                    for arm in (stmt.then_block, stmt.else_block)
                ]
                if arms[0] is not arms[1]:
                    found.append((site, self._backward([site])[0]))
        return found

    def rejects(self, site: Site) -> list[Branch]:
        """The branches that ``site`` decides and that keep a value away from the target."""
        kept = [gate for gate, decided_by in self._gates if site in decided_by]
        return [stmt for gate in kept if isinstance(stmt := self.at(gate), Branch)]


__all__ = ["FunctionFlow"]
