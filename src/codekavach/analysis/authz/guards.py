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
from codekavach.analysis.authz.asked import Asked, Questions, reached
from codekavach.analysis.authz.extract import dependencies_of
from codekavach.analysis.authz.flow import ROLE, Flows, key_of
from codekavach.analysis.authz.model import ANY_METHOD, SAFE_METHODS, Judgement, Written
from codekavach.analysis.authz.values import (
    MAX_INNER,
    is_optional,
    lets_strangers_pass,
    library_name,
    symbol_of,
    texts_of,
)
from codekavach.analysis.rules.pack import Catalogue, CatalogueKind
from codekavach.analysis.taint.catalogue import LANGUAGE_FAMILY
from codekavach.analysis.taint.ir import (
    Assign,
    Branch,
    Call,
    Const,
    Expr,
    IRFunction,
    Op,
    Place,
    Raise,
    Return,
    Stmt,
    Unknown,
)
from codekavach.analysis.taint.project import FunctionKey, calls_of, names_in

CLASS_GUARDS: Final = ("has_permission", "has_object_permission", "canActivate", "test_func")
"""Methods of a class whose answer lets the request pass or not."""
ANSWERS: Final = frozenset(
    {"status", "send", "json", "end", "code", "sendStatus", "redirect", "abort", "render", "next",
     "jsonify", "make_response", "Response", "JSONResponse", "HttpResponse", "JsonResponse"}
)  # fmt: skip
"""Calls that answer the request; where an error was caught, they turn it away."""
CLASS_RUNS: Final = (
    "__call__", "dispatch", "process_request", "process_view", "before_request", "use", "handle",
)  # fmt: skip
"""Methods a framework runs for every request before the handler."""
MAX_NESTED: Final = 40


@dataclass(frozen=True, slots=True)
class Refusal:
    """How a function can turn a request away, its own functions and callees included."""

    refuses: bool = False  # 401, or an error that says who is calling is not known
    forbids: bool = False  # 403, which a wrong size or a closed shop also gives
    stops: bool = False  # raises, redirects or passes an error on, for whatever reason
    credentials: bool = False  # reads what says who is calling
    library: bool = False  # calls a guard of a library
    signature: bool = False
    role: bool = False
    rights: bool = False  # asks by name what a caller may do: ``can_edit(...)``, ``is_admin``

    def __or__(self, other: "Refusal") -> "Refusal":
        return Refusal(
            self.refuses or other.refuses,
            self.forbids or other.forbids,
            self.stops or other.stops,
            self.credentials or other.credentials,
            self.library or other.library,
            self.signature or other.signature,
            self.role or other.role,
            self.rights or other.rights,
        )

    @property
    def turns_away(self) -> bool:
        """Whether it answers 401, or 403 to somebody because of who is calling."""
        return self.refuses or (self.forbids and (self.credentials or self.rights))

    @property
    def certain(self) -> bool:
        """Whether the function is a guard whatever its name is."""
        by_reading = self.stops and self.credentials
        return self.turns_away or self.library or self.signature or by_reading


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
        self.questions = Questions(self.values)
        self._known: dict[FunctionKey, Refusal] = {}
        self._asking: set[FunctionKey] = set()  # those whose answer depends on the request
        self._scoped: dict[tuple[FunctionKey, Asked], Refusal] = {}
        self._statements: dict[tuple[FunctionKey, frozenset[int]], Refusal] = {}
        self._reach: dict[tuple[FunctionKey, frozenset[int]], tuple[FunctionKey, ...]] = {}
        self._lists: dict[tuple[str, str, str, Asked | None], Judgement | None] = {}
        self._asked: Asked | None = None
        self._added: dict[str, list[Written]] | None = None  # by ``decorate`` of Fastify
        self._nested: dict[FunctionKey, list[FunctionKey]] | None = None

    # --- candidates --------------------------------------------------------------------------

    def judge_for(self, written: Written, asked: Asked) -> Judgement | None:
        """``judge`` for the one request: a guard can leave some paths and methods alone."""
        self._asked = asked
        try:
            found = self.judge(written)
        finally:
            self._asked = None
        if found is not None and found.status == "unverified":
            always = self.judge(written)  # it does refuse, and lets this request pass
            return None if always is not None and always.status != "unverified" else found
        return found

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
            name = "inline function" if "<" in function.name else function.name
            return self._verified(name, refusal, (key,), function)
        if not written.name:
            return self._inner(written, depth)
        language = self.index.modules[written.path].language
        symbols = symbol_of(written, self.values)
        kind = self.library.type_of(language, symbols)
        reads = self._asked is not None and self._asked.method in SAFE_METHODS - {ANY_METHOD}
        if kind is not None and reads and any(name.endswith("ReadOnly") for name in symbols):
            return None  # ``IsAuthenticatedOrReadOnly`` asks nobody who only reads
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
        if words.only_limits(written.name):
            return self._inner(written, depth)
        listed = self.values.listed(written) if depth else []
        if listed:
            return self._all_of(written, listed, depth - 1)
        own = self._project(written, depth) or self._decorated(written)
        before = self._before(written, depth)
        if own is not None and own.status != "unverified":
            return own if before is None else _both(own, before)
        if before is not None and (before.status != "unverified" or own is None):
            return before
        inner = self._inner(written, depth)
        if inner is not None and (inner.status != "unverified" or own is None):
            return inner
        if own is not None or not words.means_guard(written.name):
            return own
        return Judgement(written.name, "unverified", location=written.location)

    def _before(self, written: Written, depth: int) -> Judgement | None:
        """The guard among the dependencies of a dependency, which FastAPI resolves before it."""
        parts = names_in(written.name)
        if depth == 0 or parts is None or self.index.modules[written.path].language != "python":
            return None
        entity = self.index.resolve(parts, written.path, written.function)
        if entity is not None and entity.kind == "class":
            entity = self.index.method(entity.path, entity.name, "__init__")
        if entity is None or entity.kind != "function":
            return None
        function = self.index.functions[entity.path, entity.name]
        needed = [
            w for p in function.signature for w in dependencies_of(self.index, p, entity.path)
        ]
        found = [judged for w in needed if (judged := self.judge(w, depth - 1)) is not None]
        return _merged([judged for judged in found if not judged.open])

    def _all_of(self, written: Written, listed: Iterable[Written], depth: int) -> Judgement | None:
        """The guards of a list that has a name, which all run."""
        key = (written.path, written.function.qualname, written.name, self._asked)
        if key not in self._lists:
            self._lists[key] = None  # what a list that holds itself adds
            found = (self.judge(item, depth) for item in listed)
            self._lists[key] = _merged([judged for judged in found if judged is not None])
        return self._lists[key]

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
        if not words.means_guard(written.name) or self._about_errors(written.path, function):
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
            skipped = self._left_out(method, self._asked)
            if name in CLASS_GUARDS and _can_say_no(self.index.functions[method], skipped):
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
        runs = self.index.functions[found[0]] if found else None
        if runs is not None and runs.name in CLASS_GUARDS:  # the method says what it is meant to be
            return Judgement(written.name, "unverified", location=runs.location, seen=True)
        return self._by_name(written, runs)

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

    def _decorated(self, written: Written) -> Judgement | None:
        """``fastify.authenticate``, made by ``fastify.decorate('authenticate', ...)``."""
        owner, _, name = written.name.rpartition(".")
        if not owner or self.index.modules[written.path].language == "python":
            return None
        if self._added is None:
            self._added = {}
            for path, module in self.index.modules.items():
                for function in module.functions if module.language != "python" else ():
                    for call in calls_of(function):
                        if call.callee.text.endswith(".decorate") and len(call.args) > 1:
                            for text in texts_of(call.args[0])[:1]:
                                self._added[text] = self.values.written(
                                    call.args[1], path, function
                                )
        found = _merged([j for item in self._added.get(name, ()) if (j := self.judge(item, 1))])
        return None if found is None else replace(found, name=written.name)

    # --- functions ---------------------------------------------------------------------------

    def refusal(self, key: FunctionKey) -> Refusal:
        """How ``key`` can turn a request away, with the functions in it and those it calls."""
        found = self._refusal(key, None)
        if self._asked is None or key not in self._asking:
            return found
        return self._refusal(key, self._asked)

    def _refusal(self, key: FunctionKey, asked: Asked | None) -> Refusal:
        known = self._known.get(key) if asked is None else self._scoped.get((key, asked))
        if known is not None:
            return known
        function = self.index.functions.get(key)
        if function is None or self._about_errors(key[0], function):
            return Refusal()
        if words.only_limits(function.name):
            return Refusal()
        self._keep(key, asked, Refusal())  # what a function that calls itself adds
        if self.questions.asks(key):
            self._asking.add(key)
        skipped = self._left_out(key, asked)
        found = self._own(key[0], function, skipped)
        if any(ROLE in check for check in self.flows.of(key).checks):
            found = replace(found, role=True)
        for inner in self._used(key, function, skipped):
            found |= self._refusal(inner, asked if inner in self._asking else None)
            if inner in self._asking:
                self._asking.add(key)
        self._keep(key, asked, found)
        return found

    def _used(
        self, key: FunctionKey, function: IRFunction, skipped: frozenset[int]
    ) -> tuple[FunctionKey, ...]:
        """The functions that run with ``key``: those it calls, and those in it that it uses."""
        known = self._reach.get((key, skipped))
        if known is not None:
            return known
        written = {
            stmt.defines: block.id
            for block in function.blocks
            for stmt in block.stmts
            if isinstance(stmt, Call) and stmt.defines is not None
        }
        named = _named_in(function)
        used = [  # a decorator that returns what it was given does not use the wrapper in it
            inner
            for inner in self._inside().get(key, ())[:MAX_NESTED]
            if written.get(inner[1]) not in skipped
            and (inner[1].rpartition(".")[2] in named or inner[1] in named or "<" in inner[1])
        ]
        for block in function.blocks:
            for stmt in block.stmts if block.id not in skipped else ():
                if isinstance(stmt, Call) and stmt.defines is None:
                    target = self.index.target(stmt, key[0], function)
                    used += [target.key] if target is not None else []
        found = self._reach[key, skipped] = tuple(dict.fromkeys(used))
        return found

    def _keep(self, key: FunctionKey, asked: Asked | None, found: Refusal) -> None:
        if asked is None:
            self._known[key] = found
        else:
            self._scoped[key, asked] = found

    def _left_out(self, key: FunctionKey, asked: Asked | None) -> frozenset[int]:
        """The blocks of ``key`` the request does not get to."""
        return frozenset() if asked is None else self.questions.left_out(key, asked)

    def _about_errors(self, path: str, function: IRFunction | None) -> bool:
        """``(err, req, res, next) => ...``: Express runs it when something went wrong only."""
        if function is None or self.index.modules[path].language == "python":
            return False
        return len(function.params) == 4 and function.params[1] in {"req", "request", "_req"}

    def _ignores_the_answer(self, call: Call, path: str, function: IRFunction) -> bool:
        """Whether the code goes on when a library says that the token is not valid.

        ``jwt.verify`` in a ``try`` whose handler does nothing, or with a callback, proves nothing
        by being called: what the callback or the handler does decides.
        """
        if any(isinstance(a, Const) and (path, a.name) in self.index.functions for a in call.args):
            return True
        if call.handler is None:
            return False
        only = _handlers_only(function)
        after = reached(function, [call.handler], handlers=False) & only
        return not any(
            isinstance(stmt, Raise)
            or (
                isinstance(stmt, Call) and stmt.callee.text.rpartition(".")[2] in ANSWERS - {"next"}
            )
            or (isinstance(stmt, Call) and stmt.callee.text == "next" and bool(stmt.args))
            for block in function.blocks
            if block.id in after
            for stmt in block.stmts
        )

    def _inside(self) -> dict[FunctionKey, list[FunctionKey]]:
        """The functions written directly in each function."""
        if self._nested is None:
            self._nested = {}
            for path, name in self.index.functions:
                outer = name.rpartition(".")[0]
                if outer and (path, outer) in self.index.functions:
                    self._nested.setdefault((path, outer), []).append((path, name))
        return self._nested

    def _own(self, path: str, function: IRFunction, skipped: frozenset[int]) -> Refusal:
        """What the statements of ``function`` do, without those the request does not get to."""
        known = self._statements.get(((path, function.qualname), skipped))
        if known is not None:
            return known
        found = Refusal()
        caught = _handlers_only(function)
        for block in function.blocks:
            for stmt in block.stmts if block.id not in skipped else ():
                if isinstance(stmt, Call):
                    found |= self._by_call(stmt, path, function, caught=block.id in caught)
                else:
                    found |= _by_statement(stmt, function)
        principals = any(
            label.kind == "caller" for check in self.flows.of((path, function.qualname)).checks
            for label in check
        )  # fmt: skip
        # ``req.user.isAdmin ? next() : deny()`` on its own line is lowered without its condition
        unseen = not any(isinstance(s, Branch) for block in function.blocks for s in block.stmts)
        found = replace(
            found, credentials=found.credentials or principals, rights=found.rights or unseen
        )
        self._statements[(path, function.qualname), skipped] = found
        return found

    def _by_call(self, call: Call, path: str, function: IRFunction, *, caught: bool) -> Refusal:
        """What one call says; ``caught`` when it runs only after an exception."""
        name = call.callee.text.removeprefix("new ")
        last = name.rpartition(".")[2]
        values = (*call.args, *(value for _, value in call.kwargs))
        symbol = call.callee.symbol
        names = [library_name(symbol)] if symbol else []
        language = self.index.modules[path].language
        kind = self.library.type_of(language, [*names, library_name(name)])
        if kind is not None and lets_strangers_pass(call):
            kind = None
        asks = kind in {"identity", "role"}
        passes_on = last == "next" and last in (function.params + function.captured)
        answers = passes_on or (caught and last in ANSWERS)
        key = key_of(call)
        read = (*values, *(() if call.receiver is None else (call.receiver,)))
        return Refusal(
            refuses=bool(words.UNKNOWN_CALLER.search(last))
            or any(_holds(value, "401") for value in values),
            forbids=bool(words.FORBIDDEN.search(last))
            or any(_holds(value, "403") for value in values),
            stops=last in {"redirect", "abort", "sendStatus"} or (answers and bool(values)),
            credentials=asks
            or any(_reads(value, function) for value in read)
            or _asks_the_request(call, function)  # req.isAuthenticated()
            or (key is not None and words.carries_credentials(key)),
            library=asks and not self._ignores_the_answer(call, path, function),
            signature=kind == "signature",
            rights=words.asks_for_rights(last),
        )


def _by_statement(stmt: Stmt, function: IRFunction) -> Refusal:
    """What a statement that is no call says about turning a request away."""
    if isinstance(stmt, Branch):  # if (!req.user) return next(new Error())
        reads = _reads(stmt.condition, function, sent=False)
        return Refusal(credentials=reads, rights=_names_rights(stmt.condition))
    if isinstance(stmt, Raise):
        named = stmt.value.text if isinstance(stmt.value, Place) else ""
        return Refusal(
            refuses=bool(words.UNKNOWN_CALLER.search(named)),
            forbids=bool(words.FORBIDDEN.search(named)),
            stops=True,
        )
    if isinstance(stmt, Return) and stmt.value is not None:
        chooses = isinstance(stmt.value, Op)  # req.user.isAdmin ? next() : res.status(403).end()
        return Refusal(
            refuses=_holds(stmt.value, "401"),
            forbids=_holds(stmt.value, "403"),
            credentials=chooses and _reads(stmt.value, function, sent=False),
            rights=chooses and _names_rights(stmt.value),
        )
    if isinstance(stmt, Assign):
        status = "status" in "".join(stmt.target.steps).lower()
        return Refusal(
            refuses=status and _holds(stmt.value, "401"),
            forbids=status and _holds(stmt.value, "403"),
            credentials=_reads(stmt.value, function),
        )
    return Refusal()


def _named_in(function: IRFunction) -> set[str]:
    """The variables a function uses and the inner functions it gives to somebody."""
    found: set[str] = set()
    pending: list[Expr] = []
    for stmt in (stmt for block in function.blocks for stmt in block.stmts):
        if isinstance(stmt, Call) and stmt.defines is None:
            found.add(stmt.callee.text.partition(".")[0])
            pending += [*stmt.args, *(value for _, value in stmt.kwargs)]
            pending += [] if stmt.receiver is None else [stmt.receiver]
        elif isinstance(stmt, Assign | Return | Raise) and stmt.value is not None:
            pending.append(stmt.value)
        elif isinstance(stmt, Branch):
            pending.append(stmt.condition)
    while pending:
        value = pending.pop()
        if isinstance(value, Place):
            found.add(value.base)
        elif isinstance(value, Const) and value.name is not None:
            found.add(value.name)
        elif isinstance(value, Op):
            pending += value.operands
        elif isinstance(value, Unknown):
            pending += value.mentions
    return found


def _handlers_only(function: IRFunction) -> frozenset[int]:
    """The blocks that run only after an exception was caught."""
    entry = [function.blocks[0].id] if function.blocks else []
    caught = [
        stmt.handler
        for block in function.blocks
        for stmt in block.stmts
        if isinstance(stmt, Call | Raise) and stmt.handler is not None
    ]
    if not caught:
        return frozenset()
    return reached(function, caught, handlers=True) - reached(function, entry, handlers=False)


def _merged(found: list[Judgement]) -> Judgement | None:
    """One judgement of guards that all run; a real one stands for those that prove nothing."""
    real = [judged for judged in found if judged.status != "unverified" and not judged.open]
    if not real:
        return found[0] if found else None
    merged = real[0]
    for judged in real[1:]:
        merged = _both(merged, judged)
    return merged


def _both(first: Judgement, second: Judgement) -> Judgement:
    """``first``, with what a guard that runs as well asks for."""
    if second.status == "unverified":
        return first
    return replace(
        first,
        role=first.role or second.role,
        signature=first.signature or second.signature,
        functions=tuple(dict.fromkeys((*first.functions, *second.functions))),
    )


def _names_a_role(written: Written) -> bool:
    """``require(Permission.users_admin)``, ``require(ADMIN)``: a role given as a constant.

    A right that any customer may have, such as ``Permission.read``, does not say whose records
    the caller may see, so only the last word of the constant counts.
    """
    return any(
        not item.called and words.names_a_role(item.name.rpartition(".")[2])
        for item in written.inner
    )


def _holds(value: Expr, status: str) -> bool:
    """Whether a value given to a call or returned is, or holds, the status 401 or 403."""
    if isinstance(value, Const):
        return value.kind == "int" and value.shape == status
    if isinstance(value, Op):
        return value.style != "compare" and any(_holds(item, status) for item in value.operands)
    if isinstance(value, Place) and value.steps:
        last = value.steps[-1].upper()
        name = "UNAUTHORIZED" if status == "401" else "FORBIDDEN"
        return last.endswith(f".{name}") or ("HTTP_40" in last and name in last)
    return False


def _names_rights(value: Expr) -> bool:
    """``if user.can_edit``, ``if not is_admin``: a condition on what the caller may do."""
    if isinstance(value, Op):
        return any(map(_names_rights, value.operands))
    return isinstance(value, Place) and words.asks_for_rights(value.text)


def _asks_the_request(call: Call, function: IRFunction) -> bool:
    """``req.isAuthenticated()``: a question to a parameter about who is calling."""
    asked = call.receiver is not None and call.receiver.base in function.params
    return asked and words.carries_credentials(call.callee.text)


def _reads(value: Expr, function: IRFunction, *, sent: bool = True) -> bool:
    """Whether a value names a cookie, member or parameter that says who is calling.

    A local variable proves nothing: ``user`` may be any user and ``session`` one of the database.
    Without ``sent`` a field of the body or the query does not count: a form is also checked for
    the length of its password.
    """
    if isinstance(value, Op):
        return any(_reads(operand, function, sent=sent) for operand in value.operands)
    places = value.mentions if isinstance(value, Unknown) else (value,)
    for place in places:
        if not isinstance(place, Place) or any(map(words.is_forgery_token, place.steps)):
            continue
        if not sent and not {".body", ".query", ".form", ".data", ".params"}.isdisjoint(
            place.steps
        ):
            continue
        if place.base not in {"self", "this"} and any(map(words.carries_credentials, place.steps)):
            return True
        named = set(words.words(place.base)) if place.base in function.params else set()
        if not {"user", "session"} & named and words.carries_credentials(" ".join(named)):
            return True
    return False


def _can_say_no(function: IRFunction, skipped: frozenset[int] = frozenset()) -> bool:
    """Whether a method that answers yes or no ever answers anything but ``True``."""
    answers = [
        stmt.value
        for block in function.blocks
        if block.id not in skipped
        for stmt in block.stmts
        if isinstance(stmt, Return) and not (stmt.implicit and stmt.value is None)
    ]
    raises = any(
        isinstance(stmt, Raise)
        for block in function.blocks
        if block.id not in skipped
        for stmt in block.stmts
    )
    return raises or any(
        not (isinstance(value, Const) and value.kind == "bool" and value.shape == "true")
        for value in answers
    )


__all__ = ["Guards", "LibraryGuards", "Refusal"]
