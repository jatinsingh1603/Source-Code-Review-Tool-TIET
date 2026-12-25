"""Which part of a guard runs for one route: ``if path.startswith("/admin") and not user`` (E17).

Owning epic: E17. A middleware runs for every request and often decides by itself which of them it
is about: by the path, by the method or by the name of the handler. ``Asked`` is one request as the
guard sees it. ``Questions.left_out`` follows the branches of a function with the answers this
request gives and returns the blocks that it cannot reach, so that a refusal in one of them does
not count for the route.

Every answer that is not certain is ``None`` and keeps both branches: a pattern, a list read at run
time, a path that holds a parameter where the text is compared. What cannot be reached whatever the
answers are, such as the handler of an exception, is never left out.
"""

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Final

from codekavach.analysis.authz.values import Values
from codekavach.analysis.rules.routes import PATH_PARAMETER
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
    Raise,
    Return,
)
from codekavach.analysis.taint.project import FunctionKey, parts_of

PATHS: Final = frozenset({"path", "url", "path_info", "pathname", "originalUrl", "full_path"})
WHOLE: Final = frozenset({"originalUrl"})
"""The members of a request that hold its path; Express takes the mount from the others."""
METHODS: Final = frozenset({"method"})
HANDLERS: Final = frozenset({"endpoint"})
REQUESTS: Final = frozenset({"req", "request", "ctx", "context", "r", "_req"})
SAFE: Final = ("GET", "HEAD", "OPTIONS")
MAX_DEPTH: Final = 12
MAX_TEXTS: Final = 200
STARTS: Final = frozenset({"startswith", "startsWith"})
HOLDS: Final = frozenset({"includes", "has", "__contains__"})
EVERY: Final = frozenset({"any", "some"})
SAME: Final = frozenset({"==", "===", "is"})
OTHER: Final = frozenset({"!=", "!==", "is not"})


@dataclass(frozen=True, slots=True)
class Asked:
    """One request: its method and route, what a mounted router sees of that, and its handler."""

    method: str
    text: str
    below: str = ""
    handler: str = ""


@dataclass(frozen=True, slots=True)
class _Subject:
    """What a condition asks about: the texts the value can have for this request."""

    kind: str  # path, method or handler
    texts: tuple[str, ...]


@dataclass(slots=True)
class _Reading:
    """One function read for one request, with the parameters of a callback given a value."""

    path: str
    function: IRFunction
    asked: Asked
    given: dict[str, Expr]
    outer: "_Reading | None" = None


class Questions:
    """Answers the questions of the functions of one project."""

    def __init__(self, values: Values) -> None:
        self.values = values
        self.index = values.index
        self._asks: dict[FunctionKey, bool] = {}
        self._every: dict[FunctionKey, frozenset[int]] = {}
        self._defined: dict[FunctionKey, dict[str, list[Expr | Call]]] = {}

    def asks(self, key: FunctionKey) -> bool:
        """Whether a function has a branch and names the path, the method or the handler."""
        known = self._asks.get(key)
        if known is None:
            own = [stmt for block in self.index.functions[key].blocks for stmt in block.stmts]
            inner = [(key[0], s.defines) for s in own if isinstance(s, Call) and s.defines]
            stmts = own + [
                stmt  # ``OPEN.some((p) => req.path.startsWith(p))``
                for name in inner
                if name in self.index.functions
                for block in self.index.functions[name].blocks
                for stmt in block.stmts
            ]
            known = self._asks[key] = any(isinstance(stmt, Branch) for stmt in own) and any(
                _kind(place) is not None for stmt in stmts for place in _places(stmt)
            )
        return known

    def left_out(self, key: FunctionKey, asked: Asked) -> frozenset[int]:
        """The blocks of ``key`` that no request like ``asked`` gets to."""
        if not self.asks(key):
            return frozenset()
        function = self.index.functions[key]
        reading = _Reading(key[0], function, asked, {})
        start = [block.id for block in function.blocks[:1]]

        def answer(value: Expr) -> bool | None:
            return self._answer(value, reading, MAX_DEPTH)

        every = self._every.get(key)
        if every is None:
            every = self._every[key] = reached(function, start, handlers=True)
        return every - reached(function, start, answer, handlers=True)

    # --- the answer to a condition -----------------------------------------------------------

    def _answer(  # noqa: PLR0911 - one return per kind of value
        self, value: Expr, reading: _Reading, depth: int
    ) -> bool | None:
        """Whether ``value`` is true for the request; ``None`` when that is not certain."""
        if depth == 0:
            return None
        if isinstance(value, Const):
            return value.shape == "true" if value.kind == "bool" else None
        if isinstance(value, Place):
            held = self._held(value, reading)
            if isinstance(held, Call):
                return self._called(held, reading, depth - 1)
            return None if held is None else self._answer(held, reading, depth - 1)
        if not isinstance(value, Op):
            return None
        if value.operator in {"not", "!"} and value.operands:
            answer = self._answer(value.operands[0], reading, depth - 1)
            return None if answer is None else not answer
        if value.operator in {"and", "&&", "or", "||"}:
            settles = value.operator in {"or", "||"}  # one of these is enough for the answer
            answers = [self._answer(operand, reading, depth - 1) for operand in value.operands]
            if settles in answers:
                return settles
            return None if None in answers else not settles
        if value.operator == "comprehension" and len(value.operands) == 1:
            return self._answer(value.operands[0], reading, depth - 1)
        if value.style == "compare" and len(value.operands) == 2:
            return self._compared(value.operator, *value.operands, reading)
        return None

    def _compared(self, how: str, left: Expr, right: Expr, reading: _Reading) -> bool | None:
        subject = self._subject(left, reading)
        if how in {"in", "not in"}:
            answer = None if subject is None else self._among(subject, right, reading)
            return answer if answer is None or how == "in" else not answer
        if subject is None:
            subject, right = self._subject(right, reading), left
        if subject is None or how not in SAME | OTHER:
            return None
        answer = self._among(subject, right, reading, whole=True)
        return answer if answer is None or how in SAME else not answer

    def _among(
        self, subject: _Subject, value: Expr, reading: _Reading, *, whole: bool = False
    ) -> bool | None:
        """Whether the subject is one of the texts of ``value``, or that text with ``whole``."""
        texts, complete = self._texts(value, reading)
        if whole and len(texts) != 1:
            return None
        compare = {"path": _is_path, "method": _is_method, "handler": _is_handler}[subject.kind]
        return _either(_all(compare(own, text) for own in subject.texts) for text in texts) or (
            False if complete and texts and self._no(subject, texts, compare) else None
        )

    @staticmethod
    def _no(
        subject: _Subject, texts: Iterable[str], compare: Callable[[str, str], bool | None]
    ) -> bool:
        return all(compare(own, text) is False for text in texts for own in subject.texts)

    def _called(  # noqa: PLR0911 - one return per kind of call
        self, call: Call, reading: _Reading, depth: int
    ) -> bool | None:
        """``path.startswith("/api")``, ``OPEN.includes(req.path)``, ``OPEN.some((p) => ...)``."""
        name = call.callee.text.rpartition(".")[2]
        first = call.args[0] if call.args else None
        if name in EVERY and first is not None:
            if isinstance(first, Const) and first.name is not None and call.receiver is not None:
                return self._callback((reading.path, first.name), call.receiver, reading, depth)
            return self._answer(first, reading, depth) if name == "any" else None
        if first is None or call.receiver is None:
            return None
        if name in STARTS:
            subject = self._subject(call.receiver, reading)
            if subject is None or subject.kind != "path":
                return None
            texts, complete = self._texts(first, reading)
            found = [_all(_starts(own, text) for own in subject.texts) for text in texts]
            if True in found:
                return True
            no = all(_starts(own, text) is False for text in texts for own in subject.texts)
            return False if complete and texts and no else None
        if name in HOLDS:
            subject = self._subject(first, reading)
            return None if subject is None else self._among(subject, call.receiver, reading)
        return None

    def _callback(
        self, key: FunctionKey, items: Expr, reading: _Reading, depth: int
    ) -> bool | None:
        """What an inline function answers for the items of a list: one that fits is enough."""
        function = self.index.functions.get(key)
        returned = [
            stmt.value
            for block in (function.blocks if function is not None else ())
            for stmt in block.stmts
            if isinstance(stmt, Return) and not stmt.implicit
        ]
        if function is None or not function.params or len(returned) != 1 or returned[0] is None:
            return None
        inner = _Reading(key[0], function, reading.asked, {function.params[0]: items}, reading)
        return self._answer(returned[0], inner, depth)

    # --- values ------------------------------------------------------------------------------

    def _subject(  # noqa: PLR0911 - one return per kind of question
        self, value: Expr, reading: _Reading
    ) -> _Subject | None:
        """What ``value`` holds of the request, also through local names."""
        for _ in range(MAX_DEPTH):
            if not isinstance(value, Place):
                return None
            kind = _kind(value)
            asked = reading.asked
            if kind == "method":
                return _Subject(kind, (asked.method,)) if asked.method != "ANY" else None
            if kind == "handler":
                return _Subject(kind, (asked.handler,)) if asked.handler else None
            if kind == "path" and value.steps[-1] == ".url" and reading.path.endswith(".py"):
                return None  # the whole address, with the host
            if kind == "path":
                return _Subject(kind, self._path_texts(value.steps[-1][1:], reading))
            held = self._held(value, reading)
            if held is None or isinstance(held, Call):
                return None
            value = held
        return None

    def _path_texts(self, member: str, reading: _Reading) -> tuple[str, ...]:
        """The path a middleware reads: Express cuts off what it is mounted on, others do not."""
        asked = reading.asked
        if member in WHOLE or not asked.below or reading.path.endswith(".py"):
            return (asked.text,)
        own, every = self.index.packages_of(reading.path), self.index.packages()
        if "express" in own or ("express" in every and every.isdisjoint({"koa", "fastify"})):
            return (asked.below,)
        return (asked.text, asked.below)

    def _held(self, value: Place, reading: _Reading) -> Expr | Call | None:
        """The one value a local name is given; ``None`` when there are several."""
        key = (reading.path, reading.function.qualname)
        known = self._defined.get(key)
        if known is None:
            known = self._defined[key] = {}
            for block in reading.function.blocks:
                for stmt in block.stmts:
                    if isinstance(stmt, Assign):
                        known.setdefault(stmt.target.text, []).append(stmt.value)
                    elif isinstance(stmt, Call) and stmt.result is not None:
                        known.setdefault(stmt.result.text, []).append(stmt)
        found = known.get(value.text, ())
        if len(found) == 1:
            return found[0]
        if not found and reading.outer is not None and value.base in reading.function.captured:
            return self._held(value, reading.outer)
        return None

    def _texts(  # noqa: PLR0911 - one return per kind of value
        self, value: Expr | Call, reading: _Reading
    ) -> tuple[list[str], bool]:
        """The texts ``value`` can be, and whether these are all of them."""
        if isinstance(value, Call):  # ``new Set(['/login'])``, ``frozenset({"/login"})``
            made = value.callee.text.removeprefix("new ")
            copies = made in {"Set", "set", "frozenset", "tuple", "list"} and len(value.args) == 1
            return self._texts(value.args[0], reading) if copies else ([], False)
        if isinstance(value, Const):
            return ([value.shape or ""], True) if value.kind == "str" else ([], False)
        if isinstance(value, Op) and value.style == "collection":
            each = [self._texts(o, reading) for o in value.operands[:MAX_TEXTS]]
            complete = len(value.operands) <= MAX_TEXTS and all(known for _, known in each)
            return [text for texts, _ in each for text in texts], complete
        if not isinstance(value, Place):
            return [], False
        if value.steps[-1:] == (ANY_INDEX,):  # ``p`` of ``for p in OPEN``
            return self._texts(Place(base=value.base, steps=value.steps[:-1]), reading)
        if value.base in reading.given and not value.steps and reading.outer is not None:
            return self._texts(reading.given[value.base], reading.outer)
        held = self._held(value, reading)
        if held is not None:
            return self._texts(held, reading)
        return self._elsewhere(value, reading)

    def _elsewhere(self, value: Place, reading: _Reading) -> tuple[list[str], bool]:
        """A list written outside the function, in this file or in another one."""
        parts = parts_of(value)
        if parts is None:
            return [], False
        if parts[-1] == "SAFE_METHODS":  # of the REST framework
            return list(SAFE), True
        found = self.values.literal(parts, reading.path, reading.function)
        if found is None:
            return [], False
        expr, path, function = found
        if isinstance(expr, Place):
            return [], False
        return self._texts(expr, _Reading(path, function, reading.asked, {}))


# --- single questions ----------------------------------------------------------------------------


def _kind(place: Place) -> str | None:
    """What a place says about the request, or ``None``: ``request.url.path`` is its path."""
    if not place.steps:
        return None
    last = place.steps[-1][1:]
    if last not in PATHS | METHODS | HANDLERS:
        return None
    names = {place.base, *(step[1:] for step in place.steps[:-1])}
    if names.isdisjoint(REQUESTS):
        return None
    return "path" if last in PATHS else "method" if last in METHODS else "handler"


def _places(stmt: object) -> Iterable[Place]:
    pending: list[object] = []
    if isinstance(stmt, Call):
        pending = [stmt.receiver, *stmt.args]
    elif isinstance(stmt, Assign):
        pending = [stmt.value]
    elif isinstance(stmt, Branch):
        pending = [stmt.condition]
    while pending:
        value = pending.pop()
        if isinstance(value, Place):
            yield value
        elif isinstance(value, Op):
            pending += value.operands


def _fixed(route: str) -> tuple[str, bool]:
    """The text before the first parameter of a route, and whether that is all of it."""
    first = PATH_PARAMETER.search(route)
    star = route.find("*")
    cut = min(at for at in (first.start() if first else -1, star, len(route)) if at >= 0)
    return route[:cut], cut == len(route)


def _is_path(route: str, text: str) -> bool | None:
    own, whole = _fixed(route)
    wanted = text.rstrip("/") or "/"
    if whole:
        return own == wanted
    return None if wanted.startswith(own) else False


def _starts(route: str, text: str) -> bool | None:
    own, whole = _fixed(route)
    if own.startswith(text):
        return True
    if whole and f"{own}/" != text:  # the last slash of a route is not kept
        return False
    return None if text.startswith(own) else False


def _is_method(method: str, text: str) -> bool | None:
    return method == text.upper()


def _is_handler(name: str, text: str) -> bool | None:
    """``request.endpoint == "shop.login"``: a blueprint adds its name to that of the function."""
    return name.rpartition(".")[2] == text.rpartition(".")[2]


def _all(answers: Iterable[bool | None]) -> bool | None:
    found = set(answers)
    return found.pop() if len(found) == 1 else None


def _either(answers: Iterable[bool | None]) -> bool | None:
    return True if any(answer is True for answer in answers) else None


# --- branches ------------------------------------------------------------------------------------


def reached(
    function: IRFunction,
    start: Iterable[int],
    answer: Callable[[Expr], bool | None] = lambda _: None,
    *,
    handlers: bool,
) -> frozenset[int]:
    """The blocks that can run from ``start`` on when ``answer`` settles the conditions.

    With ``handlers`` a call can also lead to the handler of the exception it raises.
    """
    blocks = {block.id: block for block in function.blocks}
    pending = list(start)
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if current in seen or current not in blocks:
            continue
        seen.add(current)
        for stmt in blocks[current].stmts:
            if isinstance(stmt, Branch):
                settled = answer(stmt.condition)
                pending += [stmt.then_block] if settled is not False else []
                pending += [stmt.else_block] if settled is not True else []
            elif isinstance(stmt, Loop):
                pending += [stmt.body_block, stmt.exit_block]
            elif isinstance(stmt, Goto):
                pending.append(stmt.target)
            elif handlers and isinstance(stmt, Call | Raise) and stmt.handler is not None:
                pending.append(stmt.handler)
    return frozenset(seen)


__all__ = ["Asked", "Questions", "reached"]
