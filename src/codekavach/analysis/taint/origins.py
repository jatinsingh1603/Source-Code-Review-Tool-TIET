"""Which library made an object, and which text is a query, in Python and JavaScript.

Owning epic: E17. These languages do not declare what a library returns, so a call such as
``db.get(text)`` names no library. For most catalogue entries the name of the method says enough
(``executescript``). ``get``, ``all`` and ``run`` do not, and a cache or a router has them too. Two
things the code itself shows settle such a call (``CatalogueEntry.needs_type``):

* *where the object was made*: ``new sqlite3.Database(path)``, ``await open({...})``, an annotation
  such as ``client: httpx.AsyncClient``. The object is followed through local names, ``this.db`` and
  ``self.session``, the functions around it, what a function of the project returns, and what other
  files export. A parameter without an annotation has no known origin;
* *what the text is*: ``handle.all("SELECT a FROM t WHERE b = " + name)`` runs a query whatever
  ``handle`` is, and ``rows.find({"name": name})`` does not look for a part of a text.

An origin is the qualified name of the library function or class that was called, without the
parentheses: ``sqlite3.verbose.Database`` for ``new (require('sqlite3').verbose().Database)()``.
What a method of such an object returns has an origin of its own (``better-sqlite3.prepare``), which
an entry does not name: the arguments of a prepared statement are bound values. A member has one
too (``pymongo.MongoClient.shop.orders``); ``pymongo.MongoClient.*`` in ``made_by`` stands for all
that is reached from such an object.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Final

from codekavach.analysis.taint.annotations import type_names
from codekavach.analysis.taint.ir import (
    MODULE_FUNCTION,
    Assign,
    Call,
    Const,
    Expr,
    IRFunction,
    Op,
    Place,
)
from codekavach.analysis.taint.project import (
    Parts,
    ProjectIndex,
    calls_of,
    names_in,
    parts_of,
    receiver_name,
)
from codekavach.analysis.taint.strings import last_segment

MAX_STEPS: Final = 64
"""Names followed for one object before its origin counts as unknown."""

_QUERY: Final = re.compile(
    r"""\s*(?:
        select\b.*\bfrom\b | insert\s+(?:or\s+\w+\s+)?into\b | replace\s+into\b
      | update\s+(?:\S+\s+set\b) | delete\s+from\b | with\s+(?:recursive\s+)?\S+\s+as\s*\(
      | copy\s*\(?\s*select\b
      | (?:create|alter|drop|truncate)\s+(?:\w+\s+){0,3}?(?:table|index|view|database|schema)\b
    )""",
    re.IGNORECASE | re.DOTALL | re.VERBOSE,
)
_VALUE: Final = "\N{WHITE SQUARE}"
"""Stands for a computed value between the constant parts of a text."""

_SAME_BEGINNING: Final = frozenset({"format", "concat", "trimEnd", "rstrip"})
"""Methods whose result begins as their object does."""

type _Seen = set[tuple[str, str, Parts]]


@dataclass(slots=True)
class _Values:
    """What one function gives to its places: calls, copied names and annotations."""

    calls: dict[str, list[Call]] = field(default_factory=dict)
    copies: dict[str, list[Expr]] = field(default_factory=dict)
    annotations: dict[str, str] = field(default_factory=dict)


@dataclass(slots=True)
class Origins:
    """Answers for the calls of the Python and JavaScript files of a project."""

    index: ProjectIndex
    _values: dict[tuple[str, str], _Values] = field(default_factory=dict)
    _functions: dict[str, dict[tuple[int, int], list[IRFunction]]] = field(default_factory=dict)
    _methods: dict[str, dict[str, list[IRFunction]]] = field(default_factory=dict)

    def of(self, call: Call) -> str | None:
        """The qualified name of what made the object ``call`` is a method of."""
        parts = None if call.receiver is None else parts_of(call.receiver)
        path = call.location.path
        if parts is None or path not in self.index.modules:
            return None
        for function in self._around(call):
            held = self._held(parts, path, function, set())
            if held is not None:
                return held.replace("()", "") if "()" in held else None
        return None

    def written_as(self, call: Call) -> frozenset[tuple[str, int]]:
        """The arguments of ``call`` that are written as a query, such as ``("sql", 0)``."""
        path = call.location.path
        if path not in self.index.modules:
            return frozenset()
        return frozenset(
            (kind, at)
            for function in self._around(call)
            for at, value in enumerate(call.args)
            if (kind := self._kind_of(value, path, function)) is not None
        )

    def _around(self, call: Call) -> list[IRFunction]:
        """The function ``call`` is written in."""
        path = call.location.path
        if path not in self._functions:
            found: dict[tuple[int, int], list[IRFunction]] = {}
            for function in self.index.modules[path].functions:
                for one in calls_of(function):
                    site = (one.location.start_line, one.location.start_col or 0)
                    known = found.setdefault(site, [])
                    if not known or known[-1] is not function:
                        known.append(function)
            self._functions[path] = found
        site = (call.location.start_line, call.location.start_col or 0)
        return self._functions[path].get(site, [])

    # --- queries -----------------------------------------------------------------------------

    def _kind_of(self, value: Expr, path: str, function: IRFunction) -> str | None:
        if not isinstance(value, Place):
            return _written_as(value)
        values = self._values_of(path, function)
        given = list(values.copies.get(value.text, ()))
        for call in values.calls.get(value.text, ()):  # ``"SELECT ... {}".format(name)``
            if call.receiver is not None and last_segment(call.callee.text) in _SAME_BEGINNING:
                given += values.copies.get(call.receiver.text, ())
        return next((kind for one in given if (kind := _written_as(one)) is not None), None)

    # --- objects -----------------------------------------------------------------------------

    def _held(self, parts: Parts, path: str, function: IRFunction, seen: _Seen) -> str | None:
        """What ``parts`` stands for in ``function``: a library name, with ``()`` for each call."""
        state = (path, function.qualname, parts)
        if state in seen or len(seen) > MAX_STEPS:
            return None
        seen.add(state)
        found = self._assigned(parts, path, function, seen)
        if found is not None:
            return found
        head = parts[0]
        language = self.index.modules[path].language
        if function.method_of is not None and head == receiver_name(function, language):
            return self._field(parts[1:], path, function.method_of, seen) if parts[1:] else None
        if function.qualname == MODULE_FUNCTION:
            return self._of_module(parts, path, seen)
        return None if head in function.params else self._from_around(parts, path, function, seen)

    def _from_around(
        self, parts: Parts, path: str, function: IRFunction, seen: _Seen
    ) -> str | None:
        """What a name stands for that ``function`` takes from the code around it."""
        owner = function.qualname.rpartition(".")[0]
        while owner:
            around = self.index.functions.get((path, owner))
            if around is not None:
                return self._held(parts, path, around, seen)
            owner = owner.rpartition(".")[0]
        body = self.index.functions.get((path, MODULE_FUNCTION))
        return None if body is None else self._held(parts, path, body, seen)

    def _assigned(self, parts: Parts, path: str, function: IRFunction, seen: _Seen) -> str | None:
        """The same, by what ``function`` itself assigns to the name or says about it."""
        values = self._values_of(path, function)
        for split in range(len(parts), 0, -1):
            prefix, rest = ".".join(parts[:split]), parts[split:]
            found = self._annotated(values.annotations.get(prefix, ""), path)
            for call in values.calls.get(prefix, ()):
                found = found or self._made(call, path, function, seen)
            for value in values.copies.get(prefix, ()):
                for names in _copied(value):
                    found = found or self._held(names, path, function, seen)
            if found is not None:
                return ".".join((found, *rest))
        return None

    def _made(self, call: Call, path: str, function: IRFunction, seen: _Seen) -> str | None:
        """What the result of ``call`` is: a library name followed by ``()``."""
        text = call.callee.text.removeprefix("new ")
        if text == "require" and call.args and isinstance(call.args[0], Const):
            name = call.args[0].shape or ""
            outside = bool(name) and self.index.js_module(name, path) is None
            return name.removeprefix("node:") if outside and name[0] not in "./" else None
        symbol = call.callee.symbol
        if symbol is not None and "(" not in symbol and not self._is_of_project(text, path):
            return f"{symbol}()"
        names = names_in(text)
        if names is not None and call.receiver is None:
            library = self._of_library(names, path)
            if library is not None and names[0] not in function.params:
                return f"{library}()"
        if call.receiver is not None:
            owner = parts_of(call.receiver)
            method = names_in(text.rpartition(".")[2])
            if owner is not None and method is not None:
                held = self._held((*owner, *method), path, function, seen)
                if held is not None:
                    return f"{held}()"
        elif names is not None:
            held = self._held(names, path, function, seen)
            if held is not None:
                return f"{held}()"
        return self._returned(call, path, function, seen)

    def _returned(self, call: Call, path: str, function: IRFunction, seen: _Seen) -> str | None:
        """What a function of the project returns that ``call`` runs."""
        entity = self.index.callee(call, path, function)
        if entity is None or entity.kind != "function":
            return None
        runs = self.index.functions.get((entity.path, entity.name))
        if runs is None:
            return None
        declared = self._annotated(runs.returns or "", entity.path)
        if declared is not None:
            return declared
        for block in runs.blocks:
            for stmt in block.stmts:
                if stmt.op != "return" or stmt.value is None:
                    continue
                for names in _copied(stmt.value):
                    held = self._held(names, entity.path, runs, seen)
                    if held is not None:
                        return held
        return None

    def _field(self, names: Parts, path: str, owner: str, seen: _Seen) -> str | None:
        """What the attribute ``names`` of an object of a class of the project holds."""
        for where, item in self.index.lineage(path, owner):
            for name, written in item.fields:
                declared = self._annotated(written, where) if name == names[0] else None
                if declared is not None:
                    return ".".join((declared, *names[1:]))
            for function in self._methods_of(where, item.name):
                own = receiver_name(function, self.index.modules[where].language)
                found = (
                    None if own is None else self._assigned((own, *names), where, function, seen)
                )
                if found is not None:
                    return found
        return None

    def _of_module(self, parts: Parts, path: str, seen: _Seen) -> str | None:
        """What a name at the top level of a file stands for: an import, or what it exports."""
        body = self.index.functions.get((path, MODULE_FUNCTION))
        for split in range(len(parts), 0, -1):
            bound = self.index.binding(".".join(parts[:split]), path)
            if bound is not None and body is not None:
                return self._held((*bound, *parts[split:]), path, body, seen)
        library = self._of_library(parts, path)
        if library is not None:
            return library
        sites = self.index.imported_values(parts[0], path)
        # ``module.exports = db`` before the ``default`` it would have as an ES module
        for where, names in sorted(sites, key=lambda site: len(site[1])):
            other = self.index.functions.get((where, MODULE_FUNCTION))
            wanted = (*names, *parts[1:])
            if other is None or not wanted:
                continue
            held = self._held(wanted, where, other, seen)
            if held is not None:
                return held
        return None

    def _of_library(self, names: Parts, path: str) -> str | None:
        """The qualified name of something the file imports from outside the project."""
        target = dict(self.index.modules[path].aliases).get(names[0])
        if target is None or self._is_of_project(names[0], path):
            return None
        return ".".join((target, *names[1:]))

    def _is_of_project(self, text: str, path: str) -> bool:
        return text.partition(".")[0] in self.index.internal_names(path)

    def _annotated(self, written: str, path: str) -> str | None:
        """The library class an annotation names, as an object of it."""
        for text in type_names(self.index.annotation(written, path)) if written else ():
            names = names_in(text)
            library = None if names is None else self._of_library(names, path)
            if library is not None:
                return f"{library}()"
        return None

    # --- what each function says -------------------------------------------------------------

    def _values_of(self, path: str, function: IRFunction) -> _Values:
        key = (path, function.qualname)
        if key not in self._values:
            self._values[key] = _read(function)
        return self._values[key]

    def _methods_of(self, path: str, owner: str) -> Iterable[IRFunction]:
        if path not in self._methods:
            found: dict[str, list[IRFunction]] = {}
            for function in self.index.modules[path].functions:
                if function.method_of is not None:
                    found.setdefault(function.method_of, []).append(function)
            self._methods[path] = found
        return self._methods[path].get(owner, ())


def _read(function: IRFunction) -> _Values:
    values = _Values(annotations=dict(function.annotations))
    values.annotations.update((p.name, p.annotation) for p in function.signature if p.annotation)
    for block in function.blocks:
        for stmt in block.stmts:
            if isinstance(stmt, Assign):
                values.copies.setdefault(stmt.target.text, []).append(stmt.value)
            elif isinstance(stmt, Call) and stmt.result is not None:
                values.calls.setdefault(stmt.result.text, []).append(stmt)
    return values


def _written_as(value: Expr) -> str | None:
    """``sql`` for the text of a query, ``nosql`` for an object, which can select documents."""
    if isinstance(value, Op) and value.operator in {"object", "dictionary"}:
        return "nosql"
    return "sql" if _QUERY.match(_text(value)) is not None else None


def _copied(value: Expr) -> list[Parts]:
    """The names a value is taken from: ``a``, and each side of ``a or b`` and ``c ? a : b``.

    ``folder / name`` of Python's ``pathlib`` is an object of the same class as ``folder``.
    """
    either = isinstance(value, Op) and (value.style == "bool" or value.operator in {"||", "??"})
    options = value.operands if isinstance(value, Op) and either else (value,)
    if isinstance(value, Op) and value.operator == "/":
        return _copied(value.operands[0])
    found = [parts_of(option) for option in options if isinstance(option, Place)]
    return [parts for parts in found if parts is not None]


def _text(value: Expr) -> str:
    """The constant parts of a text, with a mark for each value between them."""
    if isinstance(value, Const):
        return (value.shape or "") if value.kind == "str" else _VALUE
    if isinstance(value, Op) and (value.is_string or value.operator == "+"):
        return "".join(map(_text, value.operands))
    return _VALUE


__all__ = ["Origins"]
