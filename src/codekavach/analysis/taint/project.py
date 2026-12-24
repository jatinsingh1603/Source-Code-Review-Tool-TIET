"""Finding the function a call invokes, across the files of the project (E17-03).

Owning epic: E17. ``ProjectIndex`` answers one question: which lowered function does this call
run, and what is its receiver? It reads only what the code states, because the symbol table has
no types:

* *names*: definitions of the file, local bindings, imports of every form (a relative import is
  resolved against the package of the importing file) and names a package ``__init__`` or a
  JavaScript module re-exports, followed until a definition is found;
* *receivers*: a local variable, parameter, field or module variable whose type is visible as a
  constructor call, an annotation, or what a project function is annotated to return or returns;
  ``self`` and ``this`` in a method; ``super``;
* *methods*: looked up in the class, then in its project base classes.

When the class of an object is only declared (an annotation, an injected field, ``self``), a
subclass can be in its place. The methods the project's subclasses define, and those of the classes
that implement a TypeScript interface or fit a Python ``Protocol``, are then further, uncertain
targets of the call. Of an object the code constructs in sight, the class is known.

A call that none of this settles has no target and is an unknown callee for the propagation. Not
followed: values stored in containers, an object that fits a TypeScript interface without naming
it, members of an object a function builds and returns, and names computed at run time. A variable
that is given objects of two classes counts as the first of them. An inner function or callback
sees the variables of the function around it as they are where it is written and where it is called
by its name; what it assigns to them is not seen outside.

A module name matches a file on whole path segments only: ``app.svc`` is ``app/svc.py`` or
``src/app/svc.py`` but not ``myapp/svc.py``. When several files match, the one closest to the
importing file wins.
"""

import posixpath
import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from typing import Final, Literal

from codekavach.analysis.taint.annotations import type_names
from codekavach.analysis.taint.ir import (
    ANY_INDEX,
    MODULE_FUNCTION,
    Assign,
    Call,
    Const,
    IRClass,
    IRFunction,
    IRImport,
    IRModule,
    Op,
    Place,
    Return,
)
from codekavach.parsing.imports import PathAliases

FunctionKey = tuple[str, str]
Parts = tuple[str, ...]
# The names one query has visited, shared by all its branches: a name that led nowhere the first
# time leads nowhere the second, which keeps a web of re-exports linear and ends every cycle.
_Seen = set[tuple[str, Parts]]
MAX_LINEAGE: Final = 32
MAX_ALIASES: Final = 5  # most names followed to settle one annotation
MAX_NESTING: Final = 16  # most functions whose local types depend on one another
CLASS_METHODS: Final = frozenset({"__new__", "__init_subclass__", "__class_getitem__"})
MAX_NAMES: Final = 96  # most names followed to settle one call
MAX_OVERRIDES: Final = 32
"""Most implementations one call is taken to run; with more, it also counts as unknown."""
PROTOCOL: Final = "Protocol"
EXPORTS: Final[Parts] = ("module", "exports")
CONSTRUCTORS: Final = {"python": "__init__"}
ENUMERATIONS: Final = frozenset({"Enum", "StrEnum", "IntEnum", "TextChoices", "IntegerChoices"})
_JS_EXTENSIONS: Final = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts")
_JS_SUFFIXES: Final = (*_JS_EXTENSIONS, *(f"/index{ext}" for ext in _JS_EXTENSIONS))
_COMPILED: Final = {
    ".js": (".ts", ".tsx"),
    ".jsx": (".tsx",),
    ".mjs": (".mts",),
    ".cjs": (".cts",),
}
_NAME: Final = re.compile(r"[^\W\d][\w$]*|\$[\w$]*|#[\w$]+")
_REQUIRE: Final = re.compile(r"""require\(\s*(['"])([^'"]+)\1\s*\)""")


@dataclass(frozen=True, slots=True)
class Entity:
    """What a dotted name stands for: a definition of the project, or an instance of a class."""

    kind: Literal["module", "function", "class", "instance"]
    path: str
    name: str = ""
    via: Literal["", "class", "instance"] = ""  # how a method was reached
    declared: bool = False  # only the declared class is known: the object may be of a subclass


@dataclass(frozen=True, slots=True)
class CallTarget:
    """The project function a call runs.

    ``offset`` is the index of the parameter the first argument binds (1 when the receiver is
    passed as ``self``) and ``receiver`` the caller's place for the object whose attributes the
    callee reads and writes, which for a constructor is the variable that gets the new object.
    ``certain`` is false for a method of a subclass that may be the one that runs.
    """

    key: FunctionKey
    offset: int = 0
    receiver: Place | None = None
    certain: bool = True


@dataclass(frozen=True, slots=True)
class CallTargets:
    """Every project function a call may run, the one the declared class names first.

    ``complete`` is false when there are more implementations than ``MAX_OVERRIDES``.
    """

    found: tuple[CallTarget, ...] = ()
    complete: bool = True


@dataclass(slots=True)
class _Types:
    """Local places of one function: what they hold, or which other name they copy."""

    entities: dict[str, Entity] = field(default_factory=dict)
    copies: dict[str, tuple[Parts, ...]] = field(default_factory=dict)


def calls_of(function: IRFunction) -> Iterable[Call]:
    """Every call of ``function`` in block order."""
    for block in function.blocks:
        for stmt in block.stmts:
            if isinstance(stmt, Call):
                yield stmt


def receiver_name(function: IRFunction, language: str) -> str | None:
    """The name a method uses for its object: ``this``, or the first Python parameter."""
    if function.method_of is None:
        return None
    if language != "python":
        return "this"
    if "staticmethod" in function.decorators or not function.params:
        return None
    return function.params[0]


def _of_class(function: IRFunction) -> bool:
    """Whether the first parameter of a Python method is the class (``cls``), not an object."""
    return "classmethod" in function.decorators or function.name in CLASS_METHODS


def _place_of(text: str) -> Place | None:
    names = names_in(text)
    if names is None:
        return None
    return Place(base=names[0], steps=tuple(f".{name}" for name in names[1:]))


def parts_of(place: Place) -> Parts | None:
    """``a.b.c`` as names, or ``None`` for a place with an index or a cut path."""
    if place.truncated or ANY_INDEX in place.steps:
        return None
    return (place.base, *(step.removeprefix(".") for step in place.steps))


def names_in(text: str) -> Parts | None:
    """The names of a dotted expression (``a?.b!.c``), or ``None`` for any other expression."""
    names = tuple(re.sub(r"\s|!", "", text).replace("?.", ".").split("."))
    return names if all(_NAME.fullmatch(name) for name in names) else None


def dotted_module(path: str) -> str:
    """The dotted module name of a Python file path."""
    stem = posixpath.splitext(path)[0]
    return stem.replace("/", ".").removesuffix(".__init__")


@dataclass(slots=True)
class ProjectIndex:
    """Every lowered function of the project, addressable by (path, qualified name)."""

    modules: dict[str, IRModule] = field(default_factory=dict)
    functions: dict[FunctionKey, IRFunction] = field(default_factory=dict)
    path_aliases: tuple[PathAliases, ...] = ()
    root_name: str = ""  # the folder that is scanned, which can itself be a Python package
    _python: dict[str, list[str]] = field(default_factory=dict)
    _classes: dict[str, dict[str, IRClass]] = field(default_factory=dict)
    _imports: dict[str, dict[str, IRImport]] = field(default_factory=dict)
    _stars: dict[str, list[IRImport]] = field(default_factory=dict)
    _bindings: dict[str, dict[str, str]] = field(default_factory=dict)
    _targets: dict[str, dict[tuple[str, int, int, str], CallTargets]] = field(default_factory=dict)
    _subclasses: dict[FunctionKey, list[FunctionKey]] | None = None
    _types: dict[FunctionKey, _Types] = field(default_factory=dict)
    _members: dict[FunctionKey, list[str]] = field(default_factory=dict)
    _lineages: dict[FunctionKey, list[tuple[str, IRClass]]] = field(default_factory=dict)
    _js_modules: dict[tuple[str, str], str | None] = field(default_factory=dict)
    _nesting: int = 0

    def add(self, module: IRModule) -> None:
        """Register ``module`` and its functions."""
        path = module.path
        self.modules[path] = module
        self._js_modules.clear()
        self._subclasses = None
        for function in module.functions:
            known = self.functions.get((path, function.qualname))
            if known is None or _is_overload(known):  # typing.overload: the last one has the body
                self.functions[(path, function.qualname)] = function
            if function.method_of is not None:
                self._members.setdefault((path, function.method_of), []).append(function.qualname)
        self._classes[path] = {item.name: item for item in module.classes}
        self._imports[path] = {
            item.bound: item for item in module.imports if item.bound and item.bound[-1] != "*"
        }
        self._stars[path] = [
            item for item in module.imports if item.bound is None or item.bound.endswith(".*")
        ]
        self._bindings[path] = dict(module.bindings)
        if module.language == "python":
            tail = dotted_module(path).rsplit(".", 1)[-1]
            self._python.setdefault(tail, []).append(path)

    # --- calls -------------------------------------------------------------------------------

    def target(self, call: Call, path: str, function: IRFunction) -> CallTarget | None:
        """The project function ``call`` runs in ``function`` of ``path``, if it can be told."""
        found = self.targets(call, path, function).found
        return found[0] if found and found[0].certain else None

    def targets(self, call: Call, path: str, function: IRFunction) -> CallTargets:
        """The project functions ``call`` may run, those of subclasses included."""
        known = self._targets.get(path)
        if known is None:
            known = self._targets[path] = {}
            for caller in self.modules[path].functions:
                for item in calls_of(caller):
                    first = self._target(item, path, caller)
                    others = self._overriding(item, path, caller, first)
                    found = (*(() if first is None else (first,)), *others)
                    if found:
                        kept = found[: MAX_OVERRIDES + 1]
                        known[_site(item, caller)] = CallTargets(kept, len(kept) == len(found))
        return known.get(_site(call, function), CallTargets())

    def _overriding(
        self, call: Call, path: str, function: IRFunction, first: CallTarget | None
    ) -> Iterable[CallTarget]:
        """The methods that run instead of ``first`` when the object is of a subclass."""
        owner = parts_of(call.receiver) if call.receiver is not None else None
        method = names_in(call.callee.text.rpartition(".")[2]) if owner is not None else None
        if owner is None or method is None or call.receiver is None or call.defines is not None:
            return
        entity = self.resolve(owner, path, function)
        if entity is None or not entity.declared or entity.kind not in {"class", "instance"}:
            return
        if self._is_super(call.receiver, path, function):
            return
        seen = {None if first is None else first.key}
        for where, name in self.subclasses(entity.path, entity.name):
            found = self.method(where, name, method[0])
            if found is None or (found.path, found.name) in seen:
                continue
            seen.add((found.path, found.name))
            via: Literal["class", "instance"] = "class" if entity.kind == "class" else "instance"
            yield replace(self._bound(replace(found, via=via), call.receiver, path), certain=False)

    def _target(  # noqa: PLR0911 - one return per kind of callee
        self, call: Call, path: str, function: IRFunction
    ) -> CallTarget | None:
        if call.defines is not None:
            inner = (path, call.defines)
            return CallTarget(inner) if inner in self.functions else None
        written = call.callee.text  # ``new Job(x).run()`` also starts with ``new``
        constructs = written.startswith("new ") and names_in(written[4:]) is not None
        entity = self.callee(call, path, function)
        if entity is None:
            return None
        python = self.modules[path].language == "python"
        if entity.kind == "class":
            name = CONSTRUCTORS.get("python" if python else "", "constructor")
            method = self.method(entity.path, entity.name, name)
            if method is None and (entity.path, entity.name) in self.functions:
                method = entity  # ``function Job() {}`` with methods on its prototype
            if method is None or not (python or constructs or _calls_super(call)):
                return None
            receiver = Place(base="this") if _calls_super(call) else call.result
            return CallTarget((method.path, method.name), 1 if python else 0, receiver)
        if entity.kind != "function":
            return None
        key = (entity.path, entity.name)
        if constructs:  # a constructor function: ``this`` is the new object
            return CallTarget(key, 0, call.result)
        receiver = call.receiver if entity.via == "instance" else None
        if receiver is None and entity.via == "instance":
            receiver = _place_of(written)  # ``job(value)`` runs ``job.__call__``
        if receiver is not None and self._is_super(receiver, path, function):
            own = receiver_name(function, self.modules[path].language)
            receiver = Place(base=own) if own else None
        return self._bound(entity, receiver, path)

    def _bound(self, entity: Entity, receiver: Place | None, path: str) -> CallTarget:
        """The call of the function ``entity`` in ``path`` on the object ``receiver``."""
        key = (entity.path, entity.name)
        callee = self.functions[key]
        if self.modules[path].language != "python":
            return CallTarget(key, 0, receiver)
        if callee.method_of is None or "staticmethod" in callee.decorators:
            return CallTarget(key)
        bound = entity.via == "instance" or "classmethod" in callee.decorators
        return CallTarget(key, 1 if bound else 0, receiver)

    def _is_super(self, receiver: Place, path: str, function: IRFunction) -> bool:
        if receiver.base == "super":
            return True
        return any(
            call.result == receiver and call.callee.text == "super" for call in calls_of(function)
        )

    def callee(self, call: Call, path: str, function: IRFunction) -> Entity | None:
        """The function or class the callee expression of ``call`` names."""
        entity = self._named(call, path, function)
        if entity is None or entity.kind != "instance":
            return entity
        method = self.method(entity.path, entity.name, "__call__")  # an object that is called
        return None if method is None else replace(method, via="instance")

    def _named(self, call: Call, path: str, function: IRFunction) -> Entity | None:
        text = call.callee.text.removeprefix("new ")
        if call.receiver is not None:
            owner = parts_of(call.receiver)
            method = names_in(text.rpartition(".")[2])
            if owner is None or method is None:
                return None
            return self.resolve((*owner, *method), path, function)
        if text == "super" and function.method_of is not None:
            return self._base(path, function.method_of)
        names = names_in(text)
        if names is not None:
            return self.resolve(names, path, function)
        inline = _REQUIRE.fullmatch(text)  # require('./job')(value)
        if inline is not None:
            return self._imported(IRImport(module=inline[2]), (), path, set())
        return None

    # --- names -------------------------------------------------------------------------------

    def resolve(  # noqa: PLR0911 - one return per scope a name can come from
        self,
        parts: Parts,
        path: str,
        function: IRFunction | None = None,
        seen: _Seen | None = None,
    ) -> Entity | None:
        """What the dotted name ``parts`` stands for inside ``function`` of ``path``."""
        seen = set() if seen is None else seen
        if function is None or function.qualname == MODULE_FUNCTION:
            return self._in_module(parts, path, seen)
        state = (f"{path}:{function.qualname}", parts)
        if state in seen or len(seen) > MAX_NAMES:
            return None
        seen.add(state)
        found = self._in_types(parts, path, function, seen)
        if found is not None:
            return found
        head, rest = parts[0], parts[1:]
        language = self.modules[path].language
        if function.method_of is not None and head == receiver_name(function, language):
            kind: Literal["class", "instance"] = "class" if _of_class(function) else "instance"
            return self._walk(Entity(kind, path, function.method_of, declared=True), rest, seen)
        if head in function.params:
            return None  # a parameter hides a definition of the same name
        nested = f"{function.qualname}.{head}"
        if (path, nested) in self.functions and not rest:
            return Entity("function", path, nested)
        if nested in self._classes[path]:
            return self._walk(Entity("class", path, nested), rest, seen)
        owner = function.qualname.rpartition(".")[0]
        while owner:  # a closure sees the names of the functions around it, not of a class
            outer = self.functions.get((path, owner))
            if outer is not None:
                return self.resolve(parts, path, outer, seen)
            owner = owner.rpartition(".")[0]
        return self._in_module(parts, path, seen)

    def _in_types(
        self, parts: Parts, path: str, function: IRFunction, seen: _Seen
    ) -> Entity | None:
        """``parts`` read through the local variables of ``function``."""
        types = self._local_types(path, function)
        for split in range(len(parts), 0, -1):
            prefix, rest = ".".join(parts[:split]), parts[split:]
            entity = types.entities.get(prefix)
            if entity is not None:
                return self._walk(entity, rest, seen)
            for copied in types.copies.get(prefix, ()):
                found = self.resolve((*copied, *rest), path, function, seen)
                if found is not None:
                    return found
        return None

    def _in_module(self, parts: Parts, path: str, seen: _Seen) -> Entity | None:
        """What ``parts`` stands for at the top level of ``path``."""
        if (path, parts) in seen or len(seen) > MAX_NAMES or path not in self.modules:
            return None
        seen.add((path, parts))
        defined = self._defined(parts, path, seen)
        if defined is not None:
            return defined
        body = self.functions.get((path, MODULE_FUNCTION))
        if body is not None:
            found = self._in_types(parts, path, body, seen)
            if found is not None:
                return found
        for split in range(len(parts), 0, -1):
            prefix, rest = ".".join(parts[:split]), parts[split:]
            bound = names_in(self._bindings[path].get(prefix, ""))
            if bound is not None:
                return self._in_module((*bound, *rest), path, seen)
            imported = self._imports[path].get(prefix)
            if imported is not None:
                return self._imported(imported, rest, path, seen)
        return self._through_stars(parts, path, seen)

    def _defined(self, parts: Parts, path: str, seen: _Seen) -> Entity | None:
        """A function or class of the file itself, by its longest matching qualified name."""
        for split in range(len(parts), 0, -1):
            prefix, rest = ".".join(parts[:split]), parts[split:]
            if prefix in self._classes[path]:
                return self._walk(Entity("class", path, prefix), rest, seen)
            if not rest and (path, prefix) in self.functions:
                return Entity("function", path, prefix)
        return None

    def _through_stars(self, parts: Parts, path: str, seen: _Seen) -> Entity | None:
        """``from x import *``, ``export * from`` and ``module.exports = {...other}``."""
        for star in self._stars[path]:
            if len(seen) > MAX_NAMES:
                return None
            prefix = names_in((star.bound or "").removesuffix(".*")) or ()
            if parts[: len(prefix)] != prefix or len(parts) == len(prefix):
                continue
            found = self._imported(star, parts[len(prefix) :], path, seen)
            if found is not None:
                return found
        for split in range(len(parts) - 1, 0, -1):
            spread = names_in(self._bindings[path].get(".".join((*parts[:split], "*")), ""))
            if spread is not None:
                return self._in_module((*spread, *parts[split:]), path, seen)
        return None

    def _walk(self, entity: Entity, rest: Parts, seen: _Seen) -> Entity | None:
        """The member ``rest`` of ``entity``."""
        if not rest:
            return entity
        if entity.kind == "module":
            if self.modules[entity.path].language == "python":
                return self._in_module(rest, entity.path, seen)
            return self._exported(None, rest, entity.path, seen)
        if entity.kind == "function":
            return None
        if len(rest) == 1:
            method = self.method(entity.path, entity.name, rest[0])
            if method is not None:
                return Entity(
                    "function",
                    method.path,
                    method.name,
                    "instance" if entity.kind == "instance" else "class",
                )
        attribute = self._attribute(entity, rest[0], seen)
        return None if attribute is None else self._walk(attribute, rest[1:], seen)

    # --- classes -----------------------------------------------------------------------------

    def lineage(self, path: str, name: str) -> list[tuple[str, IRClass]]:
        """The class and its project base classes, nearest first."""
        cached = self._lineages.get((path, name))
        if cached is not None:
            return cached
        found = self._lineages[(path, name)] = []  # also what a class naming itself a base sees
        pending = [(path, name)]
        while pending and len(found) < MAX_LINEAGE:
            where, current = pending.pop(0)
            item = self._classes.get(where, {}).get(current)
            if item is None or any(entry == (where, item) for entry in found):
                continue
            found.append((where, item))
            pending.extend((base.path, base.name) for base in self._bases(where, item))
        return found

    def _bases(self, path: str, item: IRClass) -> list[Entity]:
        """The project classes and interfaces ``item`` extends or implements."""
        found = []
        for text in (*item.bases, *item.implements):
            names = names_in(text.partition("[")[0].partition("<")[0])
            entity = None if names is None else self._in_module(names, path, set())
            if entity is not None and entity.kind == "class":
                found.append(entity)
        return found

    def _narrows(self, made: Entity, declared: Entity) -> bool:
        """Whether an object made in sight says more than the class its variable declares."""
        below = self.subclasses(declared.path, declared.name)
        return not made.declared and (made.path, made.name) in below

    def subclasses(self, path: str, name: str) -> list[FunctionKey]:
        """Every project class below the class or interface ``name``, the nearest first."""
        if self._subclasses is None:
            self._subclasses = {}
            for where, classes in self._classes.items():
                for item in classes.values():
                    for base in self._bases(where, item):
                        below = self._subclasses.setdefault((base.path, base.name), [])
                        below.append((where, item.name))
            for where, classes in self._classes.items():
                for item in classes.values():
                    if any(base.partition("[")[0].endswith(PROTOCOL) for base in item.bases):
                        self._subclasses.setdefault((where, item.name), []).extend(
                            self._fitting(where, item)
                        )
        found: dict[FunctionKey, None] = {}
        pending = [(path, name)]
        while pending:
            for key in sorted(self._subclasses.get(pending.pop(0), ())):
                if key not in found and key != (path, name):
                    found[key] = None
                    pending.append(key)
        return list(found)

    def _fitting(self, path: str, protocol: IRClass) -> list[FunctionKey]:
        """The classes with every method of a Python ``Protocol``, with the same parameters."""
        wanted = [
            (function.name, function.params)
            for qualname in self._members.get((path, protocol.name), ())
            if (function := self.functions[(path, qualname)]).name != "__init__"
        ]

        def fits(where: str, name: str) -> bool:
            for method, params in wanted:
                own = self.method(where, name, method)
                if own is None or self.functions[(own.path, own.name)].params != params:
                    return False
            return True

        return [
            (where, item.name)
            for where, classes in self._classes.items()
            if wanted and self.modules[where].language == "python"
            for item in classes.values()
            if (where, item.name) != (path, protocol.name) and fits(where, item.name)
        ]

    def _base(self, path: str, name: str) -> Entity | None:
        item = self._classes[path].get(name)
        return next(iter(self._bases(path, item)), None) if item is not None else None

    def base_names(self, path: str, name: str) -> frozenset[str]:
        """The last segment of every base class name, through the project's own classes."""
        return frozenset(
            base.partition("[")[0].partition("<")[0].rsplit(".", 1)[-1]
            for _, item in self.lineage(path, name)
            for base in item.bases
        )

    def method(self, path: str, name: str, method: str) -> Entity | None:
        """The definition of ``method`` for class ``name``, inherited ones included."""
        for where, item in self.lineage(path, name):
            if (where, f"{item.name}.{method}") in self.functions:
                return Entity("function", where, f"{item.name}.{method}")
        return None

    def _attribute(self, owner: Entity, name: str, seen: _Seen) -> Entity | None:
        """What the attribute ``name`` of an object of class ``owner`` holds."""
        state = (f"{owner.path}:{owner.name}", ("attribute", name))
        if state in seen or len(seen) > MAX_NAMES:
            return None
        seen.add(state)
        for where, item in self.lineage(owner.path, owner.name):
            for field_name, declared in item.fields:
                if field_name == name:
                    entity = self._typed(declared, where, seen)
                    if entity is not None:
                        return entity
            for qualname in self._members.get((where, item.name), ()):
                function = self.functions[(where, qualname)]
                own = receiver_name(function, self.modules[where].language)
                if own is None:
                    continue
                found = self._in_types((own, name), where, function, seen)
                if found is not None:
                    return found
        return None

    def _typed(self, annotation: str, path: str, seen: _Seen | None = None) -> Entity | None:
        """An instance of the project class an annotation names."""
        seen = set() if seen is None else seen
        for text in type_names(self.annotation(annotation, path)):
            names = names_in(text)
            entity = None if names is None else self._in_module(names, path, seen)
            if entity is not None and entity.kind == "class":
                return Entity("instance", entity.path, entity.name, declared=True)
        return None

    def annotation(self, written: str, path: str) -> str:
        """An annotation of a Python file with a name such as ``SessionDep`` written out."""
        return self.declared_annotation(written, path)[0]

    def declared_annotation(self, written: str, path: str) -> tuple[str, str]:
        """The text a named annotation stands for and the file whose names that text uses.

        Only a name given to an ``Annotated`` type is followed, through imports as well.
        """
        return self._written_out(written, path, lambda module: module.type_aliases)

    def declared_default(self, written: str, path: str) -> tuple[str, str]:
        """The same for a default such as ``UserDep``, a name given to ``Depends(get_user)``."""
        return self._written_out(written, path, lambda module: module.named_calls)

    def _written_out(
        self,
        written: str,
        path: str,
        table: Callable[[IRModule], tuple[tuple[str, str], ...]],
        hops: int = MAX_ALIASES,
    ) -> tuple[str, str]:
        names = names_in(written)
        if names is None or not hops or self.modules[path].language != "python":
            return written, path
        known = dict(table(self.modules[path])).get(written)
        if known is not None:
            return known, path
        for split in range(len(names), 0, -1):
            item = self._imports[path].get(".".join(names[:split]))
            if item is None:
                continue
            level = len(item.module) - len(item.module.lstrip("."))
            module = tuple(name for name in item.module[level:].split(".") if name)
            member = () if item.member in (None, "*") else (str(item.member),)
            wanted: Parts = module + member + names[split:]
            name = wanted[-1]
            for found in self._python_files(wanted[:-1], level, path):
                expanded, home = self._written_out(name, found, table, hops - 1)
                if expanded != name:
                    return expanded, home
        return written, path

    def lists_its_values(self, annotation: str, path: str) -> bool:
        """Whether ``annotation`` names only project enumerations: nothing else gets through."""
        names = type_names(annotation)
        for text in names:
            dotted = names_in(text)
            entity = None if dotted is None else self._in_module(dotted, path, set())
            if entity is None or entity.kind != "class":
                return False
            if ENUMERATIONS.isdisjoint(self.base_names(entity.path, entity.name)):
                return False
        return bool(names)

    def _local_types(self, path: str, function: IRFunction) -> _Types:
        """The visible types of the places ``function`` assigns or declares."""
        key = (path, function.qualname)
        cached = self._types.get(key)
        if cached is not None:
            return cached
        if self._nesting >= MAX_NESTING:
            return _Types()  # not cached: asked for on its own, the answer is complete
        types = self._types[key] = _Types()
        self._nesting += 1
        try:
            self._fill_types(types, path, function)
        finally:
            self._nesting -= 1
        return types

    def _fill_types(self, types: _Types, path: str, function: IRFunction) -> None:
        declared = [(p.name, p.annotation) for p in function.signature if p.annotation]
        for place, annotation in (*declared, *function.annotations):
            entity = self._typed(annotation, path)
            if entity is not None:
                types.entities[place] = entity
        taken = dict(function.destructured)
        for block in function.blocks:
            for stmt in block.stmts:
                if isinstance(stmt, Assign):
                    copied = _copied(stmt, taken.get(stmt.target.text))
                    if copied and stmt.target.text not in types.entities:
                        types.copies.setdefault(stmt.target.text, copied)
                elif isinstance(stmt, Call) and stmt.result is not None:
                    made = self._made(stmt, path, function)
                    if made is not None:
                        known = types.entities.get(stmt.result.text)
                        if known is None or (known.declared and self._narrows(made, known)):
                            types.entities[stmt.result.text] = made

    def _made(self, call: Call, path: str, function: IRFunction) -> Entity | None:
        """What ``call`` returns: a new object, a module or a value of an annotated type."""
        text = call.callee.text
        if text == "require" and call.args and isinstance(call.args[0], Const):
            return self._imported(IRImport(module=call.args[0].shape or ""), (), path, set())
        if text == "super" and function.method_of is not None:
            base = self._base(path, function.method_of)
            return None if base is None else Entity("instance", base.path, base.name)
        entity = self.callee(call, path, function)
        if entity is None:
            return None
        if entity.kind == "class":
            return Entity("instance", entity.path, entity.name)
        made_by = self.functions.get((entity.path, entity.name))
        return None if made_by is None else self._returned(made_by, entity.path)

    def _returned(self, function: IRFunction, path: str) -> Entity | None:
        """The object a function returns: by its annotation, else if its body shows it."""
        if function.returns is not None:
            return self._typed(function.returns, path)
        if self._nesting >= MAX_NESTING:
            return None
        self._nesting += 1
        try:
            for block in function.blocks:
                for stmt in block.stmts:
                    value = stmt.value if isinstance(stmt, Return) else None
                    parts = parts_of(value) if isinstance(value, Place) else None
                    entity = None if parts is None else self.resolve(parts, path, function)
                    if entity is not None and entity.kind == "instance":
                        return entity
        finally:
            self._nesting -= 1
        return None

    # --- modules -----------------------------------------------------------------------------

    def _imported(self, item: IRImport, rest: Parts, path: str, seen: _Seen) -> Entity | None:
        """What ``item``, imported by ``path``, and its member ``rest`` stand for."""
        if self.modules[path].language != "python":
            target = self.js_module(item.module, path)
            return None if target is None else self._exported(item.member, rest, target, seen)
        member = () if item.member in (None, "*") else (str(item.member),)
        level = len(item.module) - len(item.module.lstrip("."))
        names = tuple(name for name in item.module[level:].split(".") if name)
        wanted = (*names, *member, *rest)
        for split in range(len(wanted), len(names) - 1, -1):
            for found in self._python_files(wanted[:split], level, path):
                if split == len(wanted):
                    return Entity("module", found)
                entity = self._in_module(wanted[split:], found, seen)
                if entity is not None:
                    return entity
        return None

    def _python_files(self, names: Parts, level: int, caller: str) -> list[str]:
        """The files a module name can mean, the likeliest first."""
        if level:
            base = posixpath.dirname(caller).split("/") if posixpath.dirname(caller) else []
            if level - 1 > len(base):
                return []
            stem = "/".join((*base[: len(base) - level + 1], *names))
            options = [f"{stem}.py", f"{stem}/__init__.py"] if stem else ["__init__.py"]
            return [option for option in options if option in self.modules]
        if not names:
            return []
        dotted = ".".join(names)
        home = posixpath.dirname(caller).split("/")
        found: list[tuple[int, int, str]] = []
        for path in self._python.get(names[-1], ()):
            module = dotted_module(path)
            if module != dotted and not module.endswith(f".{dotted}"):
                continue
            root = module.removesuffix(dotted).rstrip(".").replace(".", "/")
            inside = f"{root}/__init__.py" if root else "__init__.py"
            if inside in self.modules and root != posixpath.dirname(caller):
                continue  # a package member needs the package name, unless run as a script
            shared = len(posixpath.commonprefix([path.split("/"), home]))
            found.append((-shared, len(path), path))
        if not found and self.root_name in names[:-1] and "__init__.py" in self.modules:
            inner = "/".join(names[names.index(self.root_name) + 1 :])
            options = [f"{inner}.py", f"{inner}/__init__.py"]
            return [option for option in options if option in self.modules]
        return [path for _, _, path in sorted(found)]

    def js_module(self, name: str, caller: str) -> str | None:
        """The project file a JavaScript or TypeScript module specifier names."""
        folder = posixpath.dirname(caller)
        if (name, folder) not in self._js_modules:
            self._js_modules[(name, folder)] = self._js_module(name, folder)
        return self._js_modules[(name, folder)]

    def _js_module(self, name: str, folder: str) -> str | None:
        if name.startswith("."):
            return self._js_file(posixpath.normpath(posixpath.join(folder, name)))
        for aliases in self.path_aliases:  # the closest configuration comes first
            if aliases.folder and not f"{folder}/".startswith(f"{aliases.folder}/"):
                continue
            for option in aliases.candidates(name):
                found = self._js_file(option)
                if found is not None:
                    return found
        return None

    def _js_file(self, base: str) -> str | None:
        base = "" if base == "." else base
        stem, extension = posixpath.splitext(base)
        options = [base, *(f"{base}{suffix}" for suffix in _JS_SUFFIXES)]
        options += [f"{stem}{source}" for source in _COMPILED.get(extension, ())]
        names = (option.lstrip("/") for option in options)
        return next((name for name in names if name in self.modules), None)

    def _exported(self, member: str | None, rest: Parts, path: str, seen: _Seen) -> Entity | None:
        """A member of what a JavaScript module exports; ``None`` is the module itself."""
        default = (*EXPORTS, "default")
        options: list[Parts]
        if member in (None, "*"):
            if not rest:
                whole = self._in_module(EXPORTS, path, seen)
                return whole if whole is not None else Entity("module", path)
            options = [(*EXPORTS, *rest)]
        elif member == "default":
            options = [(*default, *rest), (*EXPORTS, *rest)]
        else:
            options = [(*EXPORTS, str(member), *rest), (*default, str(member), *rest)]
        for option in options:
            found = self._in_module(option, path, seen)
            if found is not None:
                return found
        names = rest if member in (None, "*", "default") else (str(member), *rest)
        return self._defined(names, path, seen) if names else None

    def is_internal(self, item: IRImport, path: str) -> bool:
        """Whether an import of ``path`` names a file of the project."""
        if self.modules[path].language != "python":
            return self.js_module(item.module, path) is not None
        if item.module.startswith("."):
            return True
        names = tuple(item.module.split("."))
        return bool(self._python_files(names, 0, path)) or any(
            f"{prefix}{names[0]}/__init__.py" in self.modules for prefix in ("", "src/")
        )

    def internal_names(self, path: str) -> frozenset[str]:
        """The local names of ``path`` that an import binds to something of the project."""
        return frozenset(
            name for name, item in self._imports[path].items() if self.is_internal(item, path)
        )

    def packages(self) -> frozenset[str]:
        """The packages the project imports by name: ``koa``, ``@koa/router``, ``mysql2``."""
        return frozenset().union(*map(self.packages_of, self.modules))

    def packages_of(self, path: str) -> frozenset[str]:
        """The packages the file ``path`` imports by name."""
        module = self.modules[path]
        python = module.language == "python"
        names = [item.module for item in module.imports]
        names += [] if python else _required(module)
        found: set[str] = set()
        for name in names:
            if not name or name.startswith((".", "/")):
                continue
            parts = name.split("." if python else "/")
            found.add("/".join(parts[: 2 if name.startswith("@") else 1]))
        return frozenset(found)


_REQUIRED: Final = re.compile(r"""\brequire\(\s*['"`]([^'"`]+)['"`]\s*\)""")


def _required(module: IRModule) -> list[str]:
    """What the module loads without naming it: ``require('knex')(options)``."""
    calls = [call for function in module.functions for call in calls_of(function)]
    found = [name for call in calls for name in _REQUIRED.findall(call.callee.text)]
    for call in calls:
        value = call.args[0] if call.args and call.callee.text in {"require", "import"} else None
        if isinstance(value, Const) and value.kind == "str" and value.shape:
            found.append(value.shape)
    return found


def _is_overload(function: IRFunction) -> bool:
    return any(name.rpartition(".")[2] == "overload" for name in function.decorators)


def _calls_super(call: Call) -> bool:
    return call.callee.text == "super"


def _site(call: Call, function: IRFunction) -> tuple[str, int, int, str]:
    loc = call.location
    text = call.callee.text if call.defines is None else f"={call.defines}"
    return (function.qualname, loc.start_line, loc.start_col or 0, text)


def _copied(stmt: Assign, member: str | None) -> tuple[Parts, ...]:
    """The names whose value ``stmt`` copies: ``a = b``, and ``a = b or c`` for each side.

    ``member`` is the member a destructured name takes, empty when that is not known.
    """
    value = stmt.value
    options: Sequence[object] = (value,)
    if isinstance(value, Op) and value.style in {"bool", "binary"}:
        options = value.operands
    if member == "":
        return ()
    taken = () if member is None else (member,)
    found = [parts_of(option) for option in options if isinstance(option, Place)]
    return tuple(
        (*parts, *taken) for parts in found if parts is not None and parts != parts_of(stmt.target)
    )
