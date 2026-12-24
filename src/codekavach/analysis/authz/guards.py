"""Which of the things in front of a handler can really turn a request away (E17).

Owning epic: E17. A candidate is a decorator, a dependency, a middleware, a permission class or a
function passed before the handler. It counts as a guard only when

* its code, or a function it calls, refuses: it answers 401 or 403, raises an error that says so,
  or looks at the session, a token or the caller and then raises, redirects or passes an error on;
* or a catalogue names it as a guard of a library (``rules/mit/catalogues/*/access-control.yaml``).

When neither holds and its name says that it is a guard, it is *unverified*. Everything else, such
as a logger or a body parser, is not a guard and is left out.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass, replace
from typing import Final

from codekavach.analysis.authz import words
from codekavach.analysis.authz.flow import ROLE, Flows, key_of
from codekavach.analysis.authz.model import Judgement, Written
from codekavach.analysis.authz.values import (
    MAX_INNER,
    is_optional,
    lets_strangers_pass,
    library_name,
    symbol_of,
)
from codekavach.analysis.rules.pack import Catalogue, CatalogueKind
from codekavach.analysis.taint.catalogue import LANGUAGE_FAMILY
from codekavach.analysis.taint.ir import (
    Assign,
    Call,
    Const,
    Expr,
    IRFunction,
    Op,
    Place,
    Raise,
    Return,
    Unknown,
)
from codekavach.analysis.taint.project import FunctionKey, names_in

REFUSALS: Final = frozenset({"401", "403"})
CLASS_GUARDS: Final = ("has_permission", "has_object_permission", "canActivate", "test_func")
"""Methods of a class whose answer lets the request pass or not."""
CLASS_RUNS: Final = (
    "__call__", "dispatch", "process_request", "process_view", "before_request", "use", "handle",
)  # fmt: skip
"""Methods a framework runs for every request before the handler."""
MAX_NESTED: Final = 40


@dataclass(frozen=True, slots=True)
class Refusal:
    """How a function can turn a request away, its own functions and callees included."""

    refuses: bool = False  # 401, 403 or an error that says so
    stops: bool = False  # raises, redirects or passes an error on, for whatever reason
    credentials: bool = False  # reads what says who is calling
    library: bool = False  # calls a guard of a library
    signature: bool = False
    role: bool = False

    def __or__(self, other: "Refusal") -> "Refusal":
        return Refusal(
            self.refuses or other.refuses,
            self.stops or other.stops,
            self.credentials or other.credentials,
            self.library or other.library,
            self.signature or other.signature,
            self.role or other.role,
        )

    @property
    def certain(self) -> bool:
        """Whether the function is a guard whatever its name is."""
        by_reading = self.stops and self.credentials
        return self.refuses or self.library or self.signature or by_reading


class LibraryGuards:
    """The guards and principals the catalogues name, by language."""

    def __init__(self, catalogues: Iterable[Catalogue]) -> None:
        self._guards: dict[str, dict[str, str]] = {}
        self._principals: dict[str, set[str]] = {}
        for catalogue in catalogues:
            for entry in catalogue.items():
                if entry.symbol is None:
                    continue
                if entry.kind is CatalogueKind.GUARD:
                    self._guards.setdefault(catalogue.language, {})[entry.symbol] = entry.type
                elif entry.kind is CatalogueKind.PRINCIPAL:
                    self._principals.setdefault(catalogue.language, set()).add(entry.symbol)

    def type_of(self, language: str, symbols: Iterable[str]) -> str | None:
        """The type of the first of ``symbols`` that is a guard."""
        known = self._guards.get(LANGUAGE_FAMILY.get(language, language), {})
        return next((known[symbol] for symbol in symbols if symbol in known), None)

    def is_principal(self, language: str, symbol: str) -> bool:
        """Whether ``symbol`` or what it is a member of is where the caller is kept."""
        known = self._principals.get(LANGUAGE_FAMILY.get(language, language), set())
        parts = symbol.split(".")
        return any(".".join(parts[:length]) in known for length in range(1, len(parts) + 1))


class Guards:
    """Judges guard candidates; every function is read once."""

    def __init__(self, flows: Flows, library: LibraryGuards) -> None:
        self.flows = flows
        self.values = flows.values
        self.index = flows.index
        self.library = library
        self._known: dict[FunctionKey, Refusal] = {}
        self._nested: dict[FunctionKey, list[FunctionKey]] | None = None

    # --- candidates --------------------------------------------------------------------------

    def judge(  # noqa: PLR0911 - one return per kind of candidate
        self, written: Written, depth: int = MAX_INNER
    ) -> Judgement | None:
        """What ``written`` is, or ``None`` when it is no guard at all."""
        if written.inline:
            key = (written.path, written.inline)
            refusal = self.refusal(key)
            if not refusal.certain:
                return None
            function = self.index.functions[key]
            return self._verified("inline function", refusal, (key,), function)
        if not written.name:
            return self._inner(written, depth)
        language = self.index.modules[written.path].language
        kind = self.library.type_of(language, symbol_of(written, self.values))
        if kind is not None and is_optional(written, self.values):
            return None  # ``jwt_required(optional=True)`` lets everybody pass
        if kind is not None:
            return Judgement(
                written.name,
                "library",
                role=kind == "role",
                signature=kind == "signature",
                open=kind == "open",
                location=written.location,
            )
        own = self._project(written, depth)
        if own is not None and own.status != "unverified":
            return own
        inner = self._inner(written, depth)
        if inner is not None and (inner.status != "unverified" or own is None):
            return inner
        if own is not None or not words.means_guard(written.name):
            return own
        return Judgement(written.name, "unverified", location=written.location)

    def _inner(self, written: Written, depth: int) -> Judgement | None:
        """The guard a wrapper holds: ``asyncHandler(auth)``, ``Depends(auth)``."""
        if depth == 0:
            return None
        found = [j for item in written.inner if (j := self.judge(item, depth - 1)) is not None]
        found.sort(key=lambda item: (item.status == "unverified", not item.role))
        return found[0] if found else None

    def _project(  # noqa: PLR0911 - one return per kind of definition
        self, written: Written, depth: int
    ) -> Judgement | None:
        """The answer for a function, class or object of the project."""
        parts = names_in(written.name)
        if parts is None:
            return None
        entity = self.index.resolve(parts, written.path, written.function)
        if entity is not None and entity.kind == "function":
            key = (entity.path, entity.name)
            function = self.index.functions[key]
            refusal = self.refusal(key)
            if refusal.certain or (refusal.stops and words.means_guard(written.name)):
                asks = written.called and (bool(written.literals) or _names_a_role(written))
                refusal = replace(refusal, role=refusal.role or asks)
                return self._verified(written.name, refusal, (key,), function)
            if self._declares_open(written.name, function):
                return Judgement(written.name, "verified", open=True)
            return self._by_name(written, function)
        if entity is not None and entity.kind in {"class", "instance"}:
            return self._class(written, (entity.path, entity.name))
        origin = self.values.origin(parts, written.path, written.function)
        if origin is None or origin.call is None or origin.rest or depth == 0:
            return None
        maker = self.index.functions[(origin.path, origin.function)]
        made_by = self.values.called(origin.call, origin.path, maker)
        if made_by.name == written.name:
            return None
        found = self.judge(made_by, depth - 1)
        return None if found is None else replace(found, name=written.name)

    def _by_name(self, written: Written, function: IRFunction | None) -> Judgement | None:
        if not words.means_guard(written.name):
            return None
        location = written.location if function is None else function.location
        return Judgement(written.name, "unverified", location=location, seen=function is not None)

    def _class(self, written: Written, key: FunctionKey) -> Judgement | None:
        """A permission class, a guard class or a middleware class of the project."""
        found: list[FunctionKey] = []
        refusal = Refusal()
        for name in (*CLASS_GUARDS, *CLASS_RUNS):
            entity = self.index.method(*key, name)
            if entity is None:
                continue
            method = (entity.path, entity.name)
            found.append(method)
            own = self.refusal(method)
            if name in CLASS_GUARDS and _can_say_no(self.index.functions[method]):
                own = replace(own, refuses=True)
            refusal |= own
        if refusal.certain or (refusal.stops and words.means_guard(written.name)):
            first = self.index.functions[found[0]]
            return self._verified(written.name, refusal, tuple(found), first)
        for where, item in self.index.lineage(*key):  # class OwnerGuard(IsAuthenticated)
            aliases = dict(self.index.modules[where].aliases)
            for base in item.bases:
                # ``AuthGuard('jwt')`` and ``Base[T]`` are named by what stands before the bracket
                head, dot, rest = re.split(r"[(\[<]", base, maxsplit=1)[0].partition(".")
                symbol = library_name(aliases.get(head, head) + dot + rest)
                kind = self.library.type_of(self.index.modules[where].language, [symbol])
                if kind is not None and not found:
                    return Judgement(written.name, "library", kind == "role", open=kind == "open")
        return self._by_name(written, self.index.functions[found[0]] if found else None)

    @staticmethod
    def _verified(
        name: str, refusal: Refusal, functions: tuple[FunctionKey, ...], function: IRFunction
    ) -> Judgement:
        return Judgement(
            name,
            "verified",
            role=refusal.role,
            signature=refusal.signature,
            functions=functions,
            location=function.location,
        )

    @staticmethod
    def _declares_open(name: str, function: IRFunction) -> bool:
        """``const Public = () => SetMetadata('isPublic', true)``."""
        named = set(words.words(name)) & {"public", "anonymous", "open", "skip", "allow"}
        return bool(named) and any(
            isinstance(stmt, Call) and stmt.callee.text.endswith("SetMetadata")
            for block in function.blocks
            for stmt in block.stmts
        )

    # --- functions ---------------------------------------------------------------------------

    def refusal(self, key: FunctionKey) -> Refusal:
        """How ``key`` can turn a request away, with the functions in it and those it calls."""
        known = self._known.get(key)
        if known is not None:
            return known
        function = self.index.functions.get(key)
        if function is None:
            return Refusal()
        self._known[key] = Refusal()  # what a function that calls itself adds
        found = self._own(key[0], function)
        if any(ROLE in check for check in self.flows.of(key).checks):
            found = replace(found, role=True)
        for inner in self._inside().get(key, ())[:MAX_NESTED]:
            found |= self.refusal(inner)
        for block in function.blocks:
            for stmt in block.stmts:
                if isinstance(stmt, Call) and stmt.defines is None:
                    target = self.index.target(stmt, key[0], function)
                    if target is not None:
                        found |= self.refusal(target.key)
        self._known[key] = found
        return found

    def _inside(self) -> dict[FunctionKey, list[FunctionKey]]:
        """The functions written directly in each function."""
        if self._nested is None:
            self._nested = {}
            for path, name in self.index.functions:
                outer = name.rpartition(".")[0]
                if outer and (path, outer) in self.index.functions:
                    self._nested.setdefault((path, outer), []).append((path, name))
        return self._nested

    def _own(self, path: str, function: IRFunction) -> Refusal:
        module = self.index.modules[path]
        refuses = stops = credentials = signature = library = False
        for block in function.blocks:
            for stmt in block.stmts:
                if isinstance(stmt, Call):
                    name = stmt.callee.text.removeprefix("new ")
                    values = (*stmt.args, *(value for _, value in stmt.kwargs))
                    symbol = stmt.callee.symbol
                    names = [library_name(symbol)] if symbol else []
                    kind = self.library.type_of(module.language, [*names, library_name(name)])
                    if kind is not None and lets_strangers_pass(stmt):
                        kind = None
                    library = library or kind in {"identity", "role"}
                    signature = signature or kind == "signature"
                    last = name.rpartition(".")[2]
                    refuses = refuses or bool(words.REFUSED.search(last))
                    refuses = refuses or any(_refuses(value) for value in values)
                    stops = stops or last in {"redirect", "abort", "sendStatus"}
                    passes_on = last == "next" and last in (function.params + function.captured)
                    stops = stops or (passes_on and bool(values))
                    read = (*values, *(() if stmt.receiver is None else (stmt.receiver,)))
                    credentials = credentials or any(_reads(value, function) for value in read)
                    key = key_of(stmt)
                    credentials = credentials or (
                        key is not None and words.carries_credentials(key)
                    )
                elif isinstance(stmt, Raise):
                    stops = True
                    value = stmt.value
                    named = value.text if isinstance(value, Place) else ""
                    refuses = refuses or bool(words.REFUSED.search(named))
                elif isinstance(stmt, Return) and stmt.value is not None:
                    refuses = refuses or _refuses(stmt.value)
                elif isinstance(stmt, Assign):
                    if "status" in "".join(stmt.target.steps).lower():
                        refuses = refuses or _refuses(stmt.value)
                    credentials = credentials or _reads(stmt.value, function)
        principals = any(
            label.kind == "caller" for check in self.flows.of((path, function.qualname)).checks
            for label in check
        )  # fmt: skip
        return Refusal(refuses, stops, credentials or principals, library, signature)


def _names_a_role(written: Written) -> bool:
    """``require(Permission.users_admin)``, ``require(ADMIN)``: a role given as a constant.

    A right that any customer may have, such as ``Permission.read``, does not say whose records
    the caller may see, so only the last word of the constant counts.
    """
    return any(
        not item.called and words.names_a_role(item.name.rpartition(".")[2])
        for item in written.inner
    )


def _refuses(value: Expr) -> bool:
    """Whether a value given to a call or returned is, or holds, the status 401 or 403."""
    if isinstance(value, Const):
        return value.kind == "int" and value.shape in REFUSALS
    if isinstance(value, Op):
        return value.style != "compare" and any(map(_refuses, value.operands))
    if isinstance(value, Place) and value.steps:
        last = value.steps[-1].upper()
        return last.endswith((".UNAUTHORIZED", ".FORBIDDEN")) or (
            "HTTP_40" in last and ("UNAUTHORIZED" in last or "FORBIDDEN" in last)
        )
    return False


def _reads(value: Expr, function: IRFunction) -> bool:
    """Whether a value names a cookie, member or parameter that says who is calling.

    A local variable proves nothing: ``user`` may be any user and ``session`` one of the database.
    """
    if isinstance(value, Op):
        return any(_reads(operand, function) for operand in value.operands)
    places = value.mentions if isinstance(value, Unknown) else (value,)
    for place in places:
        if not isinstance(place, Place):
            continue
        if place.base not in {"self", "this"} and any(map(words.carries_credentials, place.steps)):
            return True
        named = set(words.words(place.base)) if place.base in function.params else set()
        if not {"user", "session"} & named and words.carries_credentials(" ".join(named)):
            return True
    return False


def _can_say_no(function: IRFunction) -> bool:
    """Whether a method that answers yes or no ever answers anything but ``True``."""
    answers = [
        stmt.value
        for block in function.blocks
        for stmt in block.stmts
        if isinstance(stmt, Return) and not (stmt.implicit and stmt.value is None)
    ]
    raises = any(isinstance(stmt, Raise) for block in function.blocks for stmt in block.stmts)
    return raises or any(
        not (isinstance(value, Const) and value.kind == "bool" and value.shape == "true")
        for value in answers
    )


__all__ = ["Guards", "LibraryGuards", "Refusal"]
