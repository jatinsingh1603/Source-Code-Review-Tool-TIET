"""Following a value to the call that made it, across the files of the project (E17).

Owning epic: E17. ``ProjectIndex`` answers which function or class a name stands for. A router or
an application is neither: it is an object that one file creates, another imports and a third
mounts. ``Values`` follows assignments, imports, exports, ``require`` calls, fields, functions that
return what they created and a parameter that has one caller, until it reaches the call that made
the object. A value that is chosen at run time has no origin.
"""

import ast
import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from typing import Final

from codekavach.analysis.authz.model import Origin, Written
from codekavach.analysis.taint.ir import (
    MODULE_FUNCTION,
    Assign,
    Call,
    Const,
    Expr,
    IRFunction,
    Op,
    Place,
    Return,
)
from codekavach.analysis.taint.project import (
    FunctionKey,
    Parts,
    ProjectIndex,
    calls_of,
    names_in,
    parts_of,
    receiver_name,
)

MAX_HOPS: Final = 12  # most steps from a name to the call that made its value
MAX_CALLERS: Final = 8  # a parameter with more callers than this has no one origin
MAX_INNER: Final = 4  # most calls written inside one another
MAX_LISTED: Final = 32  # most guards read from one list that has a name
OPTIONAL: Final = {
    "optional": True, "auto_error": False, "credentialsRequired": False,
    "verify": False, "verify_signature": False,
}  # fmt: skip
"""Options with which a guard of a library lets a request without valid credentials pass."""
_NEW: Final = re.compile(r"\bnew\s+(?=[A-Za-z_$])")
_NAMES: Final = re.compile(r"[A-Za-z_$][\w$.]*")


@dataclass(slots=True)
class _Locals:
    """What the names of one function hold: the call that made it, or the value assigned."""

    made: dict[str, Call] = field(default_factory=dict)
    assigned: dict[str, Expr] = field(default_factory=dict)


class Values:
    """The origins of the values of one project."""

    def __init__(self, index: ProjectIndex) -> None:
        self.index = index
        self._locals: dict[FunctionKey, _Locals] = {}
        self._origins: dict[tuple[str, str, Parts], Origin | None] = {}
        self._callers: dict[FunctionKey, list[tuple[str, IRFunction]]] | None = None
        self._fields: dict[FunctionKey, list[IRFunction]] = {}
        for (path, _), function in index.functions.items():
            if function.method_of is not None:
                self._fields.setdefault((path, function.method_of), []).append(function)

    def made(self, path: str, function: IRFunction) -> dict[str, Call]:
        """The calls of ``function`` by the name that gets their result."""
        return self._of(path, function).made

    def assigned(self, path: str, function: IRFunction) -> dict[str, Expr]:
        """The value last assigned to each name of ``function``."""
        return self._of(path, function).assigned

    def _of(self, path: str, function: IRFunction) -> _Locals:
        key = (path, function.qualname)
        known = self._locals.get(key)
        if known is None:
            known = self._locals[key] = _Locals()
            for block in function.blocks:
                for stmt in block.stmts:
                    if isinstance(stmt, Call) and stmt.result is not None:
                        known.made[stmt.result.text] = stmt
                        known.assigned.pop(stmt.result.text, None)
                    elif isinstance(stmt, Assign):
                        known.assigned[stmt.target.text] = stmt.value
                        known.made.pop(stmt.target.text, None)
        return known

    # --- origins -----------------------------------------------------------------------------

    def origin(self, parts: Parts, path: str, function: IRFunction) -> Origin | None:
        """Where the value of the dotted name ``parts`` in ``function`` of ``path`` comes from."""
        return self._origin(parts, path, function, MAX_HOPS)

    def literal(
        self, parts: Parts, path: str, function: IRFunction
    ) -> tuple[Expr | Call, str, IRFunction] | None:
        """The list or text a name stands for, or the call that made it, and where it is written."""
        origin = self.origin(parts, path, function)
        home = None if origin is None else self.index.functions.get((origin.path, origin.function))
        if origin is None or home is None:
            return None
        if origin.call is not None:
            return None if origin.rest else (origin.call, origin.path, home)
        value = self.assigned(origin.path, home).get(origin.name)
        for name in origin.rest:
            value = member_of(value, name) if isinstance(value, Op) else None
        return None if value is None else (value, origin.path, home)

    def listed(self, written: Written) -> list[Written]:
        """What a name stands for that holds a list: ``const chain = [auth, admin]``."""
        parts = names_in(written.name)
        if parts is None or written.called:
            return []
        found = self.literal(parts, written.path, written.function)
        if found is None:
            return []
        value, path, function = found
        if not isinstance(value, Op) or value.style != "collection":
            return []
        return self.written(value, path, function)[:MAX_LISTED]

    def object(self, value: Place, path: str, function: IRFunction) -> Origin:
        """The object ``value`` stands for; an unknown one is told apart by its file and name."""
        parts = parts_of(value) or (value.base,)
        found = self.origin(parts, path, function)
        return found if found is not None else Origin(path, MODULE_FUNCTION, value.text)

    def _origin(self, parts: Parts, path: str, function: IRFunction, hops: int) -> Origin | None:
        key = (path, function.qualname, parts)
        if key not in self._origins:
            self._origins[key] = None  # also the answer for a name that leads back to itself
            if hops > 0:
                self._origins[key] = self._find(parts, path, function, hops - 1)
        return self._origins[key]

    def _find(  # noqa: PLR0911 - one return per place a name can get its value
        self, parts: Parts, path: str, function: IRFunction, hops: int
    ) -> Origin | None:
        known = self._of(path, function)
        for split in range(len(parts), 0, -1):
            name, rest = ".".join(parts[:split]), parts[split:]
            call = known.made.get(name)
            if call is not None:
                return self._made(call, Origin(path, function.qualname, name, rest, call), hops)
            if name in known.assigned:
                value = known.assigned[name]
                found = self._held(value, rest, path, function, hops)
                if found is None and rest and _lacks(value, rest[0]):
                    return None  # ``module.exports = { auth }`` has no ``default``
                return found or Origin(path, function.qualname, name, rest)
        own = receiver_name(function, self.index.modules[path].language)
        if function.method_of is not None and len(parts) > 1 and parts[0] == own:
            return self._field(parts, path, function)
        if parts[0] in function.params:
            return self._passed(parts, path, function, hops)
        if function.qualname == MODULE_FUNCTION:
            return self._outside(parts, path, hops)
        outer = function.qualname.rpartition(".")[0]
        while outer and (path, outer) not in self.index.functions:
            outer = outer.rpartition(".")[0]
        around = self.index.functions.get((path, outer or MODULE_FUNCTION))
        return None if around is None else self._origin(parts, path, around, hops)

    def _held(
        self, value: Expr, rest: Parts, path: str, function: IRFunction, hops: int
    ) -> Origin | None:
        if isinstance(value, Op) and value.operator in {"object", "dictionary"} and rest:
            member = member_of(value, rest[0])
            return self._held(member, rest[1:], path, function, hops) if member else None
        parts = parts_of(value) if isinstance(value, Place) else None
        return None if parts is None else self._origin((*parts, *rest), path, function, hops)

    def _made(self, call: Call, own: Origin, hops: int) -> Origin:
        """``own``, or what the call only passes on: a loaded module, a function's own object."""
        function = self.index.functions[(own.path, own.function)]
        first = call.args[0] if call.args else None
        if call.callee.text == "require" and isinstance(first, Const) and first.shape:
            for where, names in self.index.module_value(first.shape, own.path):
                found = self._at((*names, *own.rest), where, hops)
                if found is not None:
                    return found
            return own
        target = self.index.target(call, own.path, function)
        made_by = None if target is None else self.index.functions[target.key]
        if target is None or made_by is None or made_by.name in {"__init__", "constructor"}:
            return own
        for block in made_by.blocks:
            for stmt in block.stmts:
                if isinstance(stmt, Return) and stmt.value is not None:
                    found = self._held(stmt.value, own.rest, target.key[0], made_by, hops)
                    if found is not None:
                        return found
        return own

    def _at(self, parts: Parts, path: str, hops: int) -> Origin | None:
        """The origin of a name at the top level of another file."""
        body = self.index.functions.get((path, MODULE_FUNCTION))
        if body is None:
            return None
        if not parts:
            return Origin(path, MODULE_FUNCTION, "")
        found = self._origin(parts, path, body, hops)
        if found is None or "default" not in found.rest:
            return found
        # ``module.exports = router`` is also what a default import of the file gets
        return replace(found, rest=tuple(name for name in found.rest if name != "default"))

    def _outside(self, parts: Parts, path: str, hops: int) -> Origin | None:
        for split in range(len(parts), 0, -1):
            name, rest = ".".join(parts[:split]), parts[split:]
            bound = self.index.binding(name, path)
            if bound is not None:
                return self._at((*bound, *rest), path, hops)
            for where, names in self.index.imported_values(name, path):
                found = self._at((*names, *rest), where, hops)
                if found is not None:
                    return found
        return None

    def _field(self, parts: Parts, path: str, function: IRFunction) -> Origin | None:
        """``this.router``, which another method of the class creates."""
        language = self.index.modules[path].language
        for method in self._fields.get((path, function.method_of or ""), ()):
            own = receiver_name(method, language)
            name = f"{own}.{parts[1]}"
            call = self._of(path, method).made.get(name)
            if own is not None and call is not None:
                return Origin(path, method.qualname, name, parts[2:], call)
        return None

    def _passed(self, parts: Parts, path: str, function: IRFunction, hops: int) -> Origin | None:
        """A parameter is what its callers pass, when they all pass the same object."""
        own = Origin(path, function.qualname, parts[0], parts[1:])
        position = function.params.index(parts[0])
        callers = self._calls_to().get((path, function.qualname), [])
        found: set[Origin] = set()
        for where, caller in callers[: MAX_CALLERS + 1]:
            for value in self._arguments(where, caller, (path, function.qualname), position):
                passed = self._held(value, parts[1:], where, caller, hops)
                found.add(passed if passed is not None else own)
        return found.pop() if len(found) == 1 and len(callers) <= MAX_CALLERS else own

    def _arguments(
        self, path: str, caller: IRFunction, key: FunctionKey, position: int
    ) -> Iterable[Expr]:
        for call in calls_of(caller):
            target = self.index.target(call, path, caller)
            if target is not None and target.key == key:
                at = position - target.offset
                if 0 <= at < len(call.args):
                    yield call.args[at]

    def _calls_to(self) -> dict[FunctionKey, list[tuple[str, IRFunction]]]:
        if self._callers is None:
            self._callers = {}
            for (path, _), function in self.index.functions.items():
                seen: set[FunctionKey] = set()
                for call in calls_of(function):
                    target = self.index.target(call, path, function)
                    if target is not None and call.defines is None and target.key not in seen:
                        seen.add(target.key)
                        self._callers.setdefault(target.key, []).append((path, function))
        return self._callers

    # --- what is written where a guard can stand ---------------------------------------------

    def written(
        self, value: Expr, path: str, function: IRFunction, depth: int = MAX_INNER
    ) -> list[Written]:
        """The names, calls and inline functions ``value`` consists of, lists taken apart."""
        if isinstance(value, Const):
            return [Written("", path, function, inline=value.name)] if value.name else []
        if isinstance(value, Op) and value.style == "collection":
            operands = value.operands[1:] if value.operator == "pair" else value.operands
            return [item for o in operands for item in self.written(o, path, function, depth)]
        if not isinstance(value, Place) or depth == 0:
            return []
        call = self.made(path, function).get(value.text) if value.base.startswith("$") else None
        if call is None:
            return [] if value.base.startswith("$") else [Written(value.text, path, function)]
        return [self.called(call, path, function, depth)]

    def called(
        self, call: Call, path: str, function: IRFunction, depth: int = MAX_INNER
    ) -> Written:
        """A call as it is written: its name, and what is in its arguments."""
        text = call.callee.text.removeprefix("new ").strip()
        chained = call.receiver is not None and call.receiver.base.startswith("$")
        if chained:
            text = text.rpartition(".")[2]
        values: list[Expr] = [*([call.receiver] if chained and call.receiver else []), *call.args]
        values += [value for _, value in call.kwargs]
        inner = [item for v in values for item in self.written(v, path, function, depth - 1)]
        return Written(
            text,
            path,
            function,
            called=True,
            literals=tuple(item for value in call.args for item in texts_of(value)),
            inner=tuple(inner),
            exempt=tuple(t for v in call.args for t in _exempted(v)) if text == "unless" else (),
            location=call.location,
            optional=lets_strangers_pass(call),
        )


# --- what a decorator or a class attribute says ----------------------------------------------


def written_text(text: str, path: str, function: IRFunction) -> list[Written]:
    """The same for source text: ``roles_required("admin")``, ``[IsAuthenticated, IsOwner]``.

    The arguments of a TypeScript decorator read as Python expressions, too, once ``new`` is gone.
    Text that does not parse gives the names in it.
    """
    try:
        tree = ast.parse(_NEW.sub("", text).strip(), mode="eval").body
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return [Written(name, path, function) for name in _NAMES.findall(text)[:8]]
    return _from_ast(tree, path, function, MAX_INNER * 2)


def _from_ast(node: ast.expr, path: str, function: IRFunction, depth: int) -> list[Written]:
    if depth == 0:
        return []
    if isinstance(node, ast.List | ast.Tuple | ast.Set):
        return [item for n in node.elts for item in _from_ast(n, path, function, depth - 1)]
    if isinstance(node, ast.Dict):
        return [item for n in node.values for item in _from_ast(n, path, function, depth - 1)]
    if isinstance(node, ast.BinOp):  # permission_classes = [A | B], [A & B]
        sides = (node.left, node.right)
        return [item for n in sides for item in _from_ast(n, path, function, depth - 1)]
    if isinstance(node, ast.Call):
        values = [*node.args, *(keyword.value for keyword in node.keywords)]
        inner = [item for n in values for item in _from_ast(n, path, function, depth - 1)]
        literals = [n.value for n in values if isinstance(n, ast.Constant)]
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Call):
            inner = [*_from_ast(node.func.value, path, function, depth - 1), *inner]
        return [
            Written(
                _dotted(node.func),
                path,
                function,
                called=True,
                literals=tuple(str(value) for value in literals if isinstance(value, str)),
                inner=tuple(inner),
                optional=any(
                    isinstance(keyword.value, ast.Constant)
                    and OPTIONAL.get(keyword.arg or "") is keyword.value.value
                    for keyword in node.keywords
                ),
            )
        ]
    name = _dotted(node)
    return [Written(name, path, function)] if name else []


def _dotted(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        owner = _dotted(node.value)
        return f"{owner}.{node.attr}" if owner else node.attr
    return ""


def keyword_text(text: str, name: str) -> str | None:
    """The source of the keyword argument ``name`` of a call such as a decorator."""
    try:
        tree = ast.parse(text.strip(), mode="eval").body
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    for keyword in tree.keywords if isinstance(tree, ast.Call) else ():
        if keyword.arg == name:
            return ast.unparse(keyword.value)
    return None


# --- literals ----------------------------------------------------------------------------------


def member_of(value: Op, name: str) -> Expr | None:
    """The value an object literal has under ``name``."""
    for pair in value.operands:
        if isinstance(pair, Op) and pair.operator == "pair" and len(pair.operands) > 1:
            key = pair.operands[0]
            if isinstance(key, Const) and key.shape == name:
                return pair.operands[1]
    return None


def _lacks(value: Expr, name: str) -> bool:
    """Whether ``value`` is an object literal without a member ``name``."""
    literal = isinstance(value, Op) and value.operator in {"object", "dictionary"}
    return literal and isinstance(value, Op) and member_of(value, name) is None


def texts_of(value: Expr | None) -> list[str]:
    """The string literals of a value, those in a list or an object included."""
    if isinstance(value, Const):
        return [value.shape or ""] if value.kind == "str" else []
    if isinstance(value, Op) and value.style == "collection":
        operands = value.operands[1:] if value.operator == "pair" else value.operands
        return [text for operand in operands for text in texts_of(operand)]
    return []


def _exempted(value: Expr) -> list[str]:
    """``unless({ path: ['/login'] })``."""
    paths = member_of(value, "path") if isinstance(value, Op) else None
    return texts_of(paths)


def keyword(call: Call, name: str) -> Expr | None:
    """The value of the keyword argument ``name``."""
    return next((value for key, value in call.kwargs if key == name), None)


def lets_strangers_pass(call: Call) -> bool:
    """``jwt_required(optional=True)``, ``jwt.decode(t, options={"verify_signature": False})``."""
    given = list(call.kwargs)
    for value in (*call.args, *(value for _, value in call.kwargs)):
        if isinstance(value, Op) and value.operator in {"object", "dictionary"}:
            given += [(name, found) for name in OPTIONAL if (found := member_of(value, name))]
    return any(
        isinstance(value, Const)
        and value.kind == "bool"
        and name in OPTIONAL
        and value.shape == str(OPTIONAL[name]).lower()
        for name, value in given
    )


def is_optional(written: Written, values: Values) -> bool:
    """Whether ``written``, or the call that made the object it names, says so."""
    parts = names_in(written.name)
    if written.optional or parts is None:
        return written.optional
    origin = values.origin(parts, written.path, written.function)
    return origin is not None and origin.call is not None and lets_strangers_pass(origin.call)


def symbol_of(written: Written, values: Values) -> list[str]:
    """The library names ``written`` can stand for, resolved through imports and variables."""
    index, name = values.index, written.name
    head, dot, rest = name.partition(".")
    found: list[str] = []
    target = dict(index.modules[written.path].aliases).get(head)
    if target is not None and head not in index.internal_names(written.path):
        found.append(target + dot + rest)
    elif dot:  # a class named by its whole import path, as in the settings of Django
        found.append(name)
    parts = names_in(name)
    origin = None if parts is None else values.origin(parts, written.path, written.function)
    if origin is not None and origin.call is not None:
        made_by = origin.call.callee
        symbol = made_by.symbol
        if symbol is None:  # ``new OAuth2Client()`` keeps no symbol
            text = made_by.text.removeprefix("new ")
            known = dict(index.modules[origin.path].aliases).get(text.partition(".")[0])
            symbol = None if known is None else known + text[len(text.partition(".")[0]) :]
        if symbol is not None:
            found.append(".".join((symbol, *origin.rest)))
        first = origin.call.args[0] if origin.call.args else None
        if made_by.text == "require" and isinstance(first, Const) and first.shape:
            found.append(".".join((first.shape, *origin.rest)))
    return [library_name(item) for item in found]


def library_name(symbol: str) -> str:
    """A resolved name as the catalogues write it: ``@nestjs/x`` is ``nestjs.x``."""
    text = symbol.replace("()", "")
    return text if text.startswith(".") else text.removeprefix("@").replace("/", ".")


__all__ = [
    "OPTIONAL",
    "Values",
    "is_optional",
    "keyword",
    "keyword_text",
    "lets_strangers_pass",
    "library_name",
    "member_of",
    "symbol_of",
    "texts_of",
    "written_text",
]
