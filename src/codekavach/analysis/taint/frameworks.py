"""Framework entry points: where untrusted data enters a function as a parameter (E17-03).

Owning epic: E17. The catalogues name the request *objects* (``request.args``, ``req.query``); what
a source entry cannot name is a value the framework hands to a handler as an argument, such as the
``account_id`` of ``@app.route("/accounts/<account_id>")``. The ``entry_points`` of the catalogues
say which functions a framework calls and which of their parameters hold outside data, and this
module finds those functions in the project. Nothing about a framework is written here: a
catalogue of the operator's own is read in the same way.

An entry-point ``pattern`` has one of six forms. ``$NAME`` stands for any name, or for one of
the listed ones when the entry has ``names`` for it; a leading ``$APP.`` stands for any receiver.

A name in such a list may hold ``*`` for any text.

* decorated function: ``@$APP.route(...)`` and ``def $F(...): ...`` on the next line, or for
  TypeScript ``@$VERB(...)`` and ``$M(...) { ... }``;
* method of a class with a known base: ``class $C($BASE):`` and ``def $VERB(self, ...): ...``, or
  ``class $C extends $BASE { $VERB(...) { ... } }``;
* registration: ``django.urls.path($P, $H, ...)`` or ``$R.$VERB($P, ..., $H)``, where ``$H`` is
  the handler (an inline function, a function of any file, ``View.as_view()``, or one of these
  wrapped in another call) and ``$P`` the route text; ``..., $H`` means any later argument;
* signature: ``function $F($REQ, $RES, ...) { ... }``, for handlers that are only recognisable by
  their parameters;
* declared types: ``func $F($W net/http.ResponseWriter, $R *net/http.Request)``, for a language
  whose functions declare the library types of their parameters;
* decorated parameter, as a *source* entry: ``@Param(...) $X``.

A route text narrows what its parameters can hold (``<int:id>``), and so does an annotation when
the framework converts values to it (``seeds.converts``). A function registered for several routes
is as open as the widest of them.

When entries of several frameworks match one function, the framework its file imports decides. A
function given to a call in ``seeds.skip_defaults`` (``Depends(get_page)``) gets its parameters
from the request as a handler does, and what it returns of them is outside data for the parameter
that receives it.
"""

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from fnmatch import fnmatchcase
from typing import TYPE_CHECKING, Final, Literal

from codekavach.analysis.rules.pack import Catalogue, CatalogueEntry, CatalogueKind, EntrySeeds
from codekavach.analysis.taint.annotations import narrowed_contexts, type_names
from codekavach.analysis.taint.catalogue import LANGUAGE_FAMILY
from codekavach.analysis.taint.defuse import reads_of
from codekavach.analysis.taint.ir import (
    Call,
    CalleeRef,
    Const,
    Expr,
    IRFunction,
    IRModule,
    IRParam,
    Op,
    Place,
)
from codekavach.analysis.taint.project import (
    PACKAGED,
    FunctionKey,
    ProjectIndex,
    calls_of,
    names_in,
    parts_of,
    receiver_name,
)
from codekavach.analysis.taint.propagate import RequestObject, Seed
from codekavach.analysis.taint.strings import (
    ANY_CONTEXT,
    CONVERTERS,
    NARROWING_TYPES,
    PIPES,
    TEXT_CLEARS,
    Narrowing,
)
from codekavach.analysis.taint.vocabulary import vocabulary_of
from codekavach.core.log import get_logger

if TYPE_CHECKING:
    from codekavach.analysis.taint.summary import FunctionSummary

HTTP_HANDLER: Final = "http_handler"
ENTRY_KINDS: Final = ("http_handler", "message_consumer", "scheduled_task", "cli_entry")
INJECTED_NAMES: Final = frozenset(
    {"request", "response", "req", "res", "db", "session", "conn", "background_tasks", "self",
     "cls"}
)  # fmt: skip
"""Parameters that by convention hold a framework object when nothing else is said about them.
``self`` is the task itself in a Celery task with ``bind=True``."""
SCALARS: Final = frozenset(
    {"string", "int", "float", "bool", "array", "mixed", "iterable", "null", "false", "true"}
)
"""The types of PHP that are no class."""
MAX_DEPENDENCIES: Final = 8  # most dependencies followed one below the other
MAX_UNWRAP: Final = 4
MAX_CHAIN: Final = 16  # most calls of ``router.route('/x').get(a).post(b)`` followed
MAX_ROUTE: Final = 2048  # a longer route text is not read for its parameters
_LOG = get_logger("codekavach.analysis.taint.frameworks")

_DECORATED: Final = re.compile(
    r"@(?P<callee>[\w.$]+)(?:\(.*\))?\s*\n\s*(?:async )?(?:def )?\$\w+\("
)
_METHOD: Final = re.compile(
    r"class \$\w+\((?P<base>[\w.$]+)\):\s*\n\s*(?:async )?def (?P<name>[\w$]+)\("
)
_CLASS_METHOD: Final = re.compile(
    r"class \$\w+ extends (?P<base>[\w.$]+) \{\s*(?P<name>[\w$]+)\(\.\.\.\) \{ \.\.\. \}\s*\}"
)
_TYPED: Final = re.compile(
    r"func \$\w+\((?P<params>\$\w+ \*?[\w./-]+(?:, \$\w+ \*?[\w./-]+){0,7})\)"
)
_SIGNATURE: Final = re.compile(r"(?:function|def) \$\w+\((?P<params>[^()]*)\)")
_REGISTERED: Final = re.compile(r"(?<![\w.$])(?P<callee>[\w.$]++)\((?P<args>[^()]*+)\)")
_DECORATED_PARAMETER: Final = re.compile(r"@(?P<name>\w+)\(\.\.\.\) \$\w+")
_DECORATOR_ROUTE: Final = re.compile(
    r"""^[^(]*\(\s*(?:\w+\s*=\s*)?[rbuRBU]{0,2}(['"`])(?P<route>.*?)\1""", re.DOTALL
)
_ANGLE: Final = re.compile(
    r"<(?:(?P<type>[A-Za-z_]\w*)(?:\([^()<>]{0,200}\))?:)?(?P<name>[A-Za-z_]\w*)>"
)
_BRACE: Final = re.compile(
    r"\{(?P<name>[A-Za-z_]\w*)(?::(?P<type>(?:[^{}]|\{[^{}]{0,50}\}){0,200}))?\}"
)
_CONSTRAINT: Final = re.compile(r"[:?=(]")  # ``{id:int:min(1)}`` and ``{id:int?}`` of ASP.NET
_GROUP: Final = re.compile(r"\(\?P<(?P<name>[A-Za-z_]\w*)>")
_CALL_NAME: Final = re.compile(r"\b([A-Za-z_]\w*+)\s*+\(")
_DEPENDENCY: Final = re.compile(
    r"\b(?P<mark>[A-Za-z_]\w*+)\(\s*+(?:dependency\s*+=\s*+)?"
    r"(?:(?P<name>[A-Za-z_][\w.]*+)\s*+)?[,)]"
)
_ARGUMENT: Final = re.compile(r"\(\s*[^\s)]")
_WORD: Final = re.compile(r"\w+")
_LITERAL: Final = re.compile(r"'[^']*'|\"[^\"]*\"|`[^`]*`")

Form = Literal["decorated", "method", "signature", "typed", "registered"]


@dataclass(frozen=True, slots=True)
class EntryPoint:
    """A function a framework calls: its kind, the catalogue entry and the seeded parameters."""

    kind: str
    entry_id: str
    line: int
    seeds: Mapping[str, Seed]
    objects: Mapping[str, RequestObject] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Shape:
    """A compiled entry-point pattern."""

    entry: CatalogueEntry
    form: Form
    names: tuple[str, ...]  # the callee, the base and method, the parameters or their types
    arguments: tuple[str, ...] = ()
    framework: str = ""  # the framework of the catalogue the entry is in

    def accepts(self, token: str, value: str) -> bool:
        """Whether the pattern name ``token`` can stand for ``value``."""
        if not token.startswith("$"):
            return token == value
        allowed = self.entry.names.get(token[1:])
        return allowed is None or _listed(value, allowed)

    def matches_name(self, name: str) -> bool:
        """Whether the pattern's dotted callee can stand for the dotted ``name``."""
        wanted, found = self.names, name.split(".")
        if len(wanted) > 1 and wanted[0].startswith("$"):
            if len(found) < len(wanted):
                return False
            wanted, found = wanted[1:], found[len(found) - len(wanted) + 1 :]
        elif len(wanted) != len(found):
            return False
        return all(self.accepts(token, value) for token, value in zip(wanted, found, strict=True))


def compile_entry(  # noqa: PLR0911 - one return per form
    entry: CatalogueEntry,
) -> Shape | None:
    """The shape of an entry point's pattern, or ``None`` when it has none of the known forms."""
    pattern = (entry.pattern if entry.pattern is not None else f"{entry.symbol}($H)").strip()
    if entry.type not in ENTRY_KINDS:
        return None
    if (found := _DECORATED.match(pattern)) is not None:
        return Shape(entry, "decorated", tuple(found["callee"].split(".")))
    if (found := _METHOD.match(pattern) or _CLASS_METHOD.fullmatch(pattern)) is not None:
        return Shape(entry, "method", (found["base"], found["name"]))
    if (found := _TYPED.fullmatch(pattern)) is not None:
        types = (token.rpartition(" ")[2].lstrip("*") for token in _tokens(found["params"]))
        return Shape(entry, "typed", tuple(types))
    if (found := _SIGNATURE.match(pattern)) is not None:
        return Shape(entry, "signature", _tokens(found["params"]))
    if (found := _REGISTERED.fullmatch(pattern)) is not None and "$H" in _tokens(found["args"]):
        return Shape(entry, "registered", tuple(found["callee"].split(".")), _tokens(found["args"]))
    return None


def _tokens(text: str) -> tuple[str, ...]:
    return tuple(token.strip() for token in text.split(",") if token.strip())


@dataclass(slots=True)
class _Language:
    """The compiled entry points and parameter sources of one language family."""

    shapes: dict[str, list[Shape]] = field(default_factory=dict)
    parameters: dict[str, CatalogueEntry] = field(default_factory=dict)


@dataclass(slots=True)
class _Registration:
    """How one function or class is registered: the entry and each route text (``None``: other)."""

    shape: Shape
    routes: list[str | None] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class RouteSite:
    """One statement of the project that says a function or a class answers a route.

    ``function`` is the function the statement is in, or the handler itself for a decorator.
    ``arguments`` are the values after the route text, handlers and what runs before them.
    """

    shape: Shape
    route: str | None
    path: str
    function: IRFunction
    call: Call | None = None
    decorator: str | None = None
    arguments: tuple[Expr, ...] = ()

    @property
    def verb(self) -> str:
        """The last name of what registers the route: ``get``, ``route``, ``path``."""
        text = _callee(self.decorator) if self.call is None else self.call.callee.text
        return (text or "").rpartition(".")[2]


class EntryPoints:
    """The entry points of a project, by function."""

    def __init__(
        self,
        catalogues: Iterable[Catalogue],
        index: ProjectIndex,
        packages: frozenset[str] | None = None,
        summaries: "Mapping[FunctionKey, FunctionSummary] | None" = None,
    ) -> None:
        """Compile the entry points of ``catalogues`` that apply and find the registrations.

        ``packages`` are the packages the project imports; without it no entry is left out.
        ``summaries`` say what a dependency returns; without them it returns nothing from outside.
        """
        self._index = index
        self._summaries = summaries or {}
        self._found: dict[FunctionKey, EntryPoint | None] = {}
        self._asked: set[FunctionKey] = set()
        self._languages: dict[str, _Language] = {}
        self._registered: dict[FunctionKey, _Registration] = {}
        for catalogue in catalogues:
            rules = self._languages.setdefault(catalogue.language, _Language())
            for entry in catalogue.items():
                if packages is not None and entry.requires and packages.isdisjoint(entry.requires):
                    continue
                self._add(rules, entry, catalogue.framework)
        for path, module in index.modules.items():
            self._find_registrations(path, module, self._rules(module).shapes.get("registered", []))
        self._find_dependencies()

    @staticmethod
    def _add(rules: _Language, entry: CatalogueEntry, framework: str) -> None:
        if entry.kind is CatalogueKind.SOURCE:
            found = _DECORATED_PARAMETER.fullmatch((entry.pattern or "").strip())
            if found is not None:
                rules.parameters[found["name"]] = entry
        elif entry.kind is CatalogueKind.ENTRY_POINT:
            shape = compile_entry(entry)
            if shape is None:
                _LOG.warning("taint_entry_point_unsupported", entry=entry.id)
            else:
                rules.shapes.setdefault(shape.form, []).append(replace(shape, framework=framework))

    def _rules(self, module: IRModule) -> _Language:
        return self._languages.get(
            LANGUAGE_FAMILY.get(module.language, module.language), _Language()
        )

    # --- the answer --------------------------------------------------------------------------

    def of(self, path: str, function: IRFunction) -> EntryPoint | None:
        """The entry point ``function`` of ``path`` is, or ``None``."""
        key = (path, function.qualname)
        if key not in self._found:
            self._found[key] = self._entry(path, function)
        return self._found[key]

    def _entry(self, path: str, function: IRFunction) -> EntryPoint | None:
        module = self._index.modules[path]
        rules = self._rules(module)
        types = vocabulary_of(module.language).types
        enforced = types if module.language in PACKAGED else {}
        seeds, objects = self._decorated_parameters(rules, function, enforced)
        found = self._match(path, module, rules, function)
        line = function.location.start_line
        if found is None:
            if not seeds and not objects:
                return None
            entry = next(iter(rules.parameters.values()))
            return EntryPoint(HTTP_HANDLER, entry.id, line, seeds, objects)
        shape, routes = found
        own = receiver_name(function, module.language)
        original, function = function, self._annotated(path, function)
        closed = self._closed(path, function)
        filled = seeds_of(shape.entry, function, routes, own, closed, types)
        filled |= self._received(path, shape, original, own)
        objects = request_objects(shape.entry, function, own) | objects
        return EntryPoint(shape.entry.type, shape.entry.id, line, filled | seeds, objects)

    def _annotated(self, path: str, function: IRFunction) -> IRFunction:
        """``function`` with ``SessionDep``, ``=UserDep`` and an ``import as`` written out."""
        aliases = dict(self._index.modules[path].aliases)

        def written_out(annotation: str) -> str:
            text = self._index.annotation(annotation, path)
            head, dot, rest = text.partition(".")
            target = aliases.get(head)
            return text if target is None else f"{target}{dot}{rest}"

        signature = []
        for param in function.signature:
            update = {}
            if param.annotation is not None:
                update["annotation"] = written_out(param.annotation)[:300]
            if param.default is not None:
                update["default"] = self._index.declared_default(param.default, path)[0][:300]
            signature.append(param.model_copy(update=update) if update else param)
        return function.model_copy(update={"signature": tuple(signature)})

    def _closed(self, path: str, function: IRFunction) -> frozenset[str]:
        """The parameters that hold one of the values of an enumeration of the project."""
        original = self._index.functions.get((path, function.qualname), function)
        return frozenset(
            param.name
            for param in original.signature
            if param.annotation and self._index.lists_its_values(param.annotation, path)
        )

    def around(self, path: str, function: IRFunction) -> EntryPoint | None:
        """The entry point ``function`` is or is nested in (a callback of a route handler)."""
        current: IRFunction | None = function
        name = function.qualname
        while name:
            entry = self.of(path, current) if current is not None else None
            if entry is not None:
                return entry
            name = name.rpartition(".")[0]
            current = self._index.functions.get((path, name))
        return None

    def _match(
        self, path: str, module: IRModule, rules: _Language, function: IRFunction
    ) -> tuple[Shape, Sequence[str | None]] | None:
        """The entry point that fits best and every route the function is registered for."""
        found: list[tuple[Shape, Sequence[str | None]]] = []
        registered = self._registered.get((path, function.qualname))
        if registered is not None:
            found.append((registered.shape, registered.routes))
        for decorator in function.decorators:
            for shape in rules.shapes.get("decorated", ()):
                names = _names(module, _callee(decorator))
                if any(shape.matches_name(name) for name in names):
                    route = _decorator_route(decorator)
                    if _plausible(shape, route) or self._computed_route(path, shape, decorator):
                        found.append((shape, [route]))
        if function.method_of is not None and not function.hidden:
            bases = self._index.base_names(path, function.method_of)
            by_class = self._registered.get((path, function.method_of))
            for shape in rules.shapes.get("method", ()):
                base, method = shape.names
                if shape.accepts(method, function.name) and any(
                    shape.accepts(base, name) for name in bases
                ):
                    found.append((shape, by_class.routes if by_class is not None else [None]))
        found.extend(
            (shape, [None])
            for shape in rules.shapes.get("signature", ())
            if _signature_matches(shape, function)
        )
        if rules.shapes.get("typed"):
            own = receiver_name(function, module.language)
            held = dict(function.library_types)
            types = tuple(held.get(name, "") for name in function.params if name != own)
            found.extend((s, [None]) for s in rules.shapes["typed"] if s.names == types)
        if not found:
            return None
        imported = self._index.packages_of(path)
        best = min(found, key=lambda item: _rank(item[0], imported))[0]
        return best, [
            route for shape, routes in found if shape.entry.id == best.entry.id for route in routes
        ]

    def _computed_route(self, path: str, shape: Shape, decorator: str) -> bool:
        """Whether ``@router.get(PREFIX + '/x')`` is a route although its text is not known.

        The file must import the framework, and the object must not come from another library, as
        ``mock`` does in ``@mock.patch(TARGET)``.
        """
        if _decorator_route(decorator) is not None or not _ARGUMENT.search(decorator):
            return False
        if _rank(shape, self._index.packages_of(path)) > 0:
            return False
        head = _callee(decorator).partition(".")[0]
        target = dict(self._index.modules[path].aliases).get(head)
        if target is None or head in self._index.internal_names(path):
            return True
        return target.partition(".")[0] == shape.framework

    @staticmethod
    def _decorated_parameters(
        rules: _Language, function: IRFunction, types: Mapping[str, Narrowing]
    ) -> tuple[dict[str, Seed], dict[str, RequestObject]]:
        """The parameters whose decorator is a source (``@Param('id') id``, ``@Req() req``).

        ``types`` are the declared types the language enforces: a ``Long`` parameter is a number.
        """
        seeds: dict[str, Seed] = {}
        objects: dict[str, RequestObject] = {}
        for param in function.signature if rules.parameters else ():
            for decorator in param.decorators:
                entry = rules.parameters.get(_callee(decorator).rsplit(".", 1)[-1])
                if entry is None:
                    continue
                named = set(_WORD.findall(_LITERAL.sub("", decorator)))
                pipes = [pipe for name, pipe in PIPES.items() if name in named]
                declared = narrowed_contexts(param.annotation or "", types)
                seeds[param.name] = Seed(
                    entry.id,
                    entry.type or "http_param",
                    f"handler parameter {param.name}",
                    clears=declared.union(entry.covers, *(pipe.clears for pipe in pipes)),
                    whole=entry.type == "http",
                )
                if entry.seeds is not None and entry.seeds.object:
                    objects[param.name] = RequestObject(
                        entry.seeds.object, frozenset(entry.seeds.object_skip)
                    )
        return seeds, objects

    # --- dependencies ------------------------------------------------------------------------

    def _find_dependencies(self) -> None:
        """Register the functions that handlers name in ``Depends(...)``, and theirs in turn."""
        pending: list[tuple[str, IRFunction, Shape]] = []
        for (path, _), function in self._index.functions.items():
            if not any(param.annotation or param.default for param in function.signature):
                continue
            module = self._index.modules[path]
            found = self._match(path, module, self._rules(module), function)
            if found is not None and _marks(found[0]):
                pending.append((path, function, found[0]))
        while pending:
            path, function, shape = pending.pop()
            for param in function.signature:
                key = self._dependency(path, param, shape)
                if key is None or key in self._registered:
                    continue
                self._registered[key] = _Registration(shape, [None])
                pending.append((key[0], self._index.functions[key], shape))

    def _dependency(self, path: str, param: IRParam, shape: Shape) -> FunctionKey | None:
        """The function that computes ``param``; for a class it is the constructor."""
        written, home = self._index.declared_default(param.default or "", path)
        found = _dependency_name(written, _marks(shape))
        if not found:  # nothing, or ``Depends()``, which stands for the annotated type
            written, home = param.annotation or "", path
        if found is None:
            written, home = self._index.declared_annotation(written, path)
            found = _dependency_name(written, _marks(shape)) if _is_annotated(written) else None
        if found is None:
            return None
        parts = names_in(found or next(iter(type_names(written)), ""))
        entity = None if parts is None else self._index.resolve(parts, home)
        if entity is not None and entity.kind == "class":
            entity = self._index.method(entity.path, entity.name, "__init__")
        if entity is None or entity.kind != "function":
            return None
        key = (entity.path, entity.name)
        return key if key in self._index.functions else None

    def _received(
        self, path: str, shape: Shape, function: IRFunction, own: str | None
    ) -> dict[str, Seed]:
        """The parameters that a dependency fills with something it took from the request."""
        seeds: dict[str, Seed] = {}
        for param in function.signature if _marks(shape) else ():
            key = None if param.name == own else self._dependency(path, param, shape)
            returned = None if key is None else self._returned(key)
            if returned is not None:
                label, clears = returned
                note = f"{_WORDS.get(label, 'request value')} {param.name}"
                seeds[param.name] = Seed(shape.entry.id, label, note, clears=clears)
        return seeds

    def _returned(self, key: FunctionKey) -> tuple[str, frozenset[str]] | None:
        """The kind of outside data a dependency surely returns and what it is harmless for."""
        summary = self._summaries.get(key)
        if summary is None or key in self._asked or len(self._asked) >= MAX_DEPENDENCIES:
            return None
        self._asked.add(key)
        try:
            entry = self.of(key[0], self._index.functions[key])
        finally:
            self._asked.discard(key)
        filled = entry.seeds if entry is not None else {}
        found = [(item.label, frozenset(item.cleared)) for item in summary.sources if item.certain]
        for index, name in enumerate(summary.params):
            seed = filled.get(name)
            if seed is None:
                continue
            if index in summary.param_to_return and index not in summary.unsure_returns:
                cleared = frozenset(ctx for i, ctx in summary.sanitises if i == index)
                found.append((seed.label, seed.clears | cleared))
            found.extend(
                (seed.label, seed.clears | frozenset(flow.cleared))
                for flow in summary.attribute_flows
                if flow.param == index and flow.target and not flow.uncertain
            )
        found = [item for item in found if ANY_CONTEXT not in item[1]]
        if not found:
            return None
        return min(found)[0], frozenset.intersection(*(clears for _, clears in found))

    # --- registrations -----------------------------------------------------------------------

    def _find_registrations(self, path: str, module: IRModule, shapes: list[Shape]) -> None:
        for function in module.functions if shapes else ():
            made: dict[str, Call] = {}
            for written in calls_of(function):
                if written.result is not None:
                    made[written.result.text] = written
                call = _unchained(written, made)
                names = _names(module, call.callee.text.removeprefix("new "))
                for shape in shapes:
                    if any(shape.matches_name(name) for name in names):
                        self._register(path, function, call, shape, made)

    def route_sites(self) -> list[RouteSite]:
        """Every place where the project registers a handler for a route, in source order."""
        return [
            site
            for path, module in self._index.modules.items()
            for function in module.functions
            for site in (
                *self._decorated_sites(path, module, function),
                *self._called_sites(path, module, function),
            )
        ]

    def _decorated_sites(
        self, path: str, module: IRModule, function: IRFunction
    ) -> Iterable[RouteSite]:
        imported = self._index.packages_of(path) if function.decorators else frozenset()
        for decorator in function.decorators:
            names, route = _names(module, _callee(decorator)), _decorator_route(decorator)
            shapes = [
                shape
                for shape in self._rules(module).shapes.get("decorated", ())
                if shape.entry.type == HTTP_HANDLER
                and any(shape.matches_name(name) for name in names)
                and (_plausible(shape, route) or self._computed_route(path, shape, decorator))
            ]
            if shapes:
                best = min(shapes, key=lambda shape: _rank(shape, imported))
                yield RouteSite(best, route, path, function, decorator=decorator)

    def _called_sites(
        self, path: str, module: IRModule, function: IRFunction
    ) -> Iterable[RouteSite]:
        shapes = [
            shape
            for shape in self._rules(module).shapes.get("registered", ())
            if shape.entry.type == HTTP_HANDLER
        ]
        imported = self._index.packages_of(path) if shapes else frozenset()
        made: dict[str, Call] = {}
        for written in calls_of(function) if shapes else ():
            if written.result is not None:
                made[written.result.text] = written
            call = _unchained(written, made)
            names = _names(module, call.callee.text.removeprefix("new "))
            fitting = [
                (shape, route)
                for shape in shapes
                if any(shape.matches_name(name) for name in names)
                and _plausible(shape, route := _call_route(shape, call))
            ]
            if fitting:
                best, route = min(fitting, key=lambda item: _rank(item[0], imported))
                position = best.arguments.index("$P") if "$P" in best.arguments else -1
                rest = (value for at, value in enumerate(call.args) if at != position)
                named = (value for _, value in call.kwargs)
                yield RouteSite(best, route, path, function, call=call, arguments=(*rest, *named))

    def _register(
        self, path: str, function: IRFunction, call: Call, shape: Shape, made: dict[str, Call]
    ) -> None:
        tokens = shape.arguments
        at = tokens.index("$H")
        if at and tokens[at - 1] == "...":
            handlers = [*call.args[at - 1 :], *(value for _, value in call.kwargs)]
        else:
            handlers = list(call.args[at : at + 1])
        route = _call_route(shape, call)
        if "$P" in tokens and not _plausible(shape, route):
            return
        for handler in handlers:
            for key in self._handlers(handler, path, function, made, MAX_UNWRAP):
                target = self._index.functions.get(key)
                if target is not None and not _first_named(shape, target):
                    continue
                self._registered.setdefault(key, _Registration(shape)).routes.append(route)

    def _handlers(  # noqa: PLR0911 - one return per kind of value
        self,
        value: Expr,
        path: str,
        function: IRFunction,
        made: dict[str, Call],
        depth: int,
    ) -> list[FunctionKey]:
        """The functions, or classes used as views, that ``value`` stands for."""
        if depth == 0:
            return []
        if isinstance(value, Const):
            return [(path, value.name)] if value.name is not None else []
        if isinstance(value, Op):
            nested = (self._handlers(o, path, function, made, depth - 1) for o in value.operands)
            return [key for keys in nested for key in keys] if value.style == "collection" else []
        if not isinstance(value, Place):
            return []
        call = made.get(value.text) if value.base.startswith("$") else None
        if call is not None:  # View.as_view(), or a handler wrapped by a decorator call
            wrapped = [call.receiver] if call.receiver is not None else []
            nested = (
                self._handlers(o, path, function, made, depth - 1) for o in (*wrapped, *call.args)
            )
            return [key for keys in nested for key in keys]
        parts = parts_of(value)
        entity = None if parts is None else self._index.resolve(parts, path, function)
        if entity is None or entity.kind not in {"function", "class"}:
            return []
        return [(entity.path, entity.name)]


# --- matching details ------------------------------------------------------------------------


def _call_route(shape: Shape, call: Call) -> str | None:
    """The route text a registering call states, when it is a literal."""
    position = shape.arguments.index("$P") if "$P" in shape.arguments else len(call.args)
    value = call.args[position] if position < len(call.args) else None
    return value.shape or "" if isinstance(value, Const) and value.kind == "str" else None


def _unchained(call: Call, made: Mapping[str, Call]) -> Call:
    """``router.route('/x').get(handler)`` as ``router.get('/x', handler)``; others as they are."""
    owner = call.receiver
    for _ in range(MAX_CHAIN):
        before = made.get(owner.text) if owner is not None else None
        if before is None or before is call:
            return call
        if before.callee.text.endswith(".route") and before.args and before.receiver is not None:
            verb = call.callee.text.rpartition(".")[2]
            callee = CalleeRef(text=f"{before.receiver.text}.{verb}"[:512])
            return call.model_copy(
                update={
                    "callee": callee,
                    "args": (before.args[0], *call.args),
                    "receiver": before.receiver,
                }
            )
        owner = before.receiver
    return call


def _callee(decorator: str | None) -> str:
    return re.sub(r"\s", "", (decorator or "").partition("(")[0])


def _names(module: IRModule, text: str) -> tuple[str, ...]:
    """A dotted name as written and as the imports of the file resolve it."""
    head, dot, rest = text.partition(".")
    target = dict(module.aliases).get(head)
    return (text,) if target is None else (text, f"{target}{dot}{rest}")


def _decorator_route(decorator: str) -> str | None:
    found = _DECORATOR_ROUTE.match(decorator)
    return None if found is None else found["route"]


def _plausible(shape: Shape, route: str | None) -> bool:
    """Whether ``route`` can be a route, when the callee alone does not say it is one.

    ``@mock.patch("a.b")`` and ``cache.get("key", fn)`` have the form of a route on any object; a
    route text there starts with a slash or a wildcard, or is empty.
    """
    if shape.entry.type != HTTP_HANDLER or not shape.names[0].startswith("$"):
        return True
    if len(shape.names) != 2 or not shape.names[1].startswith("$"):
        return True  # a method name such as add_url_rule is evidence enough
    return route is not None and (not route or route.startswith(("/", "*")))


def _rank(shape: Shape, imported: frozenset[str]) -> int:
    """How surely ``shape`` is the framework in use, the surest first.

    0: the file imports its package; 1: another file of the project does; 2: nothing is known.
    """
    if not imported.isdisjoint({shape.framework, *shape.entry.requires}):
        return 0
    return 1 if shape.entry.requires else 2


def _marks(shape: Shape) -> tuple[str, ...]:
    """The calls that say a parameter is computed by another function: ``Depends``."""
    return shape.entry.seeds.skip_defaults if shape.entry.seeds is not None else ()


def _dependency_name(text: str | None, marks: Sequence[str]) -> str | None:
    """What a default or annotation depends on: a dotted name, or empty for the annotated type."""
    for found in _DEPENDENCY.finditer(text or ""):
        if found["mark"] in marks:
            return found["name"] or ""
    return None


def _is_annotated(annotation: str | None) -> bool:
    return (annotation or "").partition("[")[0].rsplit(".", 1)[-1] == "Annotated"


def _first_named(shape: Shape, function: IRFunction) -> bool:
    """Whether the first parameter has one of the names the entry lists for ``REQ``."""
    allowed = shape.entry.names.get("REQ")
    if allowed is None or not function.params:
        return True
    return function.params[0] in allowed or _takes_request(shape, function)


def _takes_request(shape: Shape, function: IRFunction) -> bool:
    """Whether the first parameter is a pattern that takes members of a request: ``{ query }``."""
    members = {_first(param.member) for param in function.signature if param.position == 0}
    return not members.isdisjoint(shape.entry.names.get("MEMBER", ()))


def _first(member: str | None) -> str:
    return (member or "").partition(".")[0]


def _signature_matches(shape: Shape, function: IRFunction) -> bool:
    tokens = shape.names
    params = tuple({param.position: param.name for param in reversed(function.signature)}.values())
    params = params[::-1]
    if tokens and _takes_request(shape, function):
        tokens, params = tokens[1:], params[1:]
    if tokens and tokens[-1] == "...":
        tokens, params = tokens[:-1], params[: len(tokens) - 1]
    return len(tokens) == len(params) and all(map(shape.accepts, tokens, params))


# --- seeds -----------------------------------------------------------------------------------


def seeds_of(  # noqa: PLR0917 - one call site
    entry: CatalogueEntry,
    function: IRFunction,
    routes: Sequence[str | None],
    receiver: str | None = None,
    closed: frozenset[str] = frozenset(),
    types: Mapping[str, Narrowing] = NARROWING_TYPES,
) -> dict[str, Seed]:
    """The parameters of ``function`` that ``entry`` says hold outside data.

    ``closed`` are the parameters whose type lists every value they can have, and ``types`` the
    declared types that hold no text.
    """
    rules = entry.seeds
    if rules is None:
        return {}
    seeds = _attribute_seeds(entry, function, routes, receiver)
    if rules.params == "none":
        return seeds
    params = [param for param in function.signature if param.name != receiver]
    if rules.params == "first":
        return {
            param.name: Seed(entry.id, rules.type, f"request parameter {param.name}", whole=True)
            for param in params
            if param.position == params[0].position
            and _first(param.member) not in rules.object_skip
        }
    if rules.params == "after_first":
        params = params[1:]
    known = _route_parameters(routes)
    others = _others(known, function)
    for param in params:
        in_route = known is not None and param.name in known
        if rules.params == "path" and not in_route:
            if param.keywords and others:  # def show(**values)
                note = f"route parameters {param.name}"
                clears = frozenset.intersection(*others)
                seeds[param.name] = Seed(entry.id, rules.type, note, clears=clears)
            continue
        optional = param.rest or param.default is not None or (param.keywords and others)
        if rules.params == "after_first" and known and not in_route and not optional:
            continue  # not in the route text: another caller passes it
        if not in_route and _injected(param, rules):
            continue
        clears = known[param.name] if known is not None and in_route else frozenset()
        if rules.converts and param.annotation is not None:
            clears |= narrowed_contexts(param.annotation, types)
            clears |= frozenset({ANY_CONTEXT}) if param.name in closed else frozenset()
            clears |= TEXT_CLEARS if type_names(param.annotation) == ("str",) else frozenset()
        note = f"{_WORDS.get(rules.type, 'route parameter')} {param.name}"
        seeds[param.name] = Seed(entry.id, rules.type, note, clears=clears)
    return seeds


def _others(
    known: Mapping[str, frozenset[str]] | None, function: IRFunction
) -> list[frozenset[str]]:
    """What is harmless of each route parameter that has no parameter of its own name."""
    return [clears for name, clears in (known or {}).items() if name not in function.params]


def _attribute_seeds(
    entry: CatalogueEntry,
    function: IRFunction,
    routes: Sequence[str | None],
    receiver: str | None,
) -> dict[str, Seed]:
    """The attributes of ``self`` a framework fills from the route, where the method reads them."""
    rules = entry.seeds
    if rules is None or receiver is None or not rules.attributes:
        return {}
    known = _route_parameters(routes)
    if known is not None and not known:
        return {}
    clears = frozenset.intersection(*known.values()) if known else frozenset()
    read = {
        place.steps[0][1:]
        for block in function.blocks
        for stmt in block.stmts
        for place in reads_of(stmt)
        if place.base == receiver and place.steps
    }
    return {
        f"{receiver}.{name}": Seed(entry.id, rules.type, f"route parameters {name}", clears=clears)
        for name in rules.attributes
        if name in read
    }


def request_objects(
    entry: CatalogueEntry, function: IRFunction, receiver: str | None = None
) -> dict[str, RequestObject]:
    """The parameter that holds the request object, with the name the source entries use for it."""
    rules = entry.seeds
    if rules is None or not rules.object:
        return {}
    params = [param for param in function.signature if param.name != receiver]
    if rules.object_types:
        wanted = set(rules.object_types)
        params = [
            param
            for param in params
            if not wanted.isdisjoint(
                name.rsplit(".", 1)[-1] for name in type_names(param.annotation or "")
            )
        ]
    known = RequestObject(rules.object, frozenset(rules.object_skip))
    return {
        param.name: known._replace(member=param.member or "")
        for param in params
        if param.position == params[0].position and param.member != ""
    }


_WORDS: Final = {"cli": "command argument", "message": "message field"}


def _listed(name: str, patterns: Iterable[str]) -> bool:
    """Whether a list names ``name``; ``OnGet*`` is any name that starts so, ``!X`` excepts one."""
    found = False
    for pattern in patterns:
        if fnmatchcase(name, pattern.removeprefix("!")):
            if pattern.startswith("!"):
                return False
            found = True
    return found


def _injected(param: IRParam, rules: EntrySeeds) -> bool:
    """Whether the framework, not the outside world, fills ``param``."""
    marked = {_callee(decorator).rsplit(".", 1)[-1] for decorator in param.decorators}
    if rules.decorators and not marked <= set(rules.decorators):
        return True
    declared = {name.rsplit(".", 1)[-1] for name in type_names(param.annotation or "")}
    if any(_listed(name, rules.skip_types) for name in declared):
        return True
    if rules.scalars and not declared <= SCALARS:
        return True
    marks = set(_CALL_NAME.findall(param.default or "")[:1])
    if _is_annotated(param.annotation):
        marks |= set(_CALL_NAME.findall(param.annotation or ""))
    if not marks.isdisjoint(rules.skip_defaults):
        return True
    return param.annotation is None and param.default is None and param.name in INJECTED_NAMES


def _route_parameters(routes: Sequence[str | None]) -> dict[str, frozenset[str]] | None:
    """The parameters the route texts name and the contexts their converters make harmless.

    ``None`` when a route is not literal, or captures without naming, so nothing can be ruled out.
    """
    found: dict[str, frozenset[str]] = {}
    for route in routes:
        if route is None or len(route) > MAX_ROUTE:
            return None
        named = {m["name"]: m["type"] for m in _ANGLE.finditer(route)}
        named |= {m["name"]: m["type"] for m in _BRACE.finditer(route)}
        groups = [m["name"] for m in _GROUP.finditer(route)]
        named |= dict.fromkeys(groups)
        if not named and "(" in route.replace("(?:", ""):
            return None  # a regular expression with positional groups
        for name, converter in named.items():
            rule = CONVERTERS.get(_CONSTRAINT.split((converter or "").strip(), maxsplit=1)[0])
            clears = rule.clears if rule is not None else TEXT_CLEARS  # a part of the address
            found[name] = found[name] & clears if name in found else clears
    return found
