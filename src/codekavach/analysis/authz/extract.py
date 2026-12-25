"""The routes of a project and everything that is written in front of them (E17).

Owning epic: E17. ``taint.frameworks.EntryPoints`` recognises where a handler is registered; this
module adds what a guard needs: the HTTP method, the whole route text and the guard candidates.

* On the route: functions passed before the handler (Express, Koa), other decorators, ``Depends``
  in the signature and in ``dependencies=``, wrappers such as ``login_required(view)``.
* On the class: ``decorators`` and ``permission_classes``, mixins, ``@UseGuards``, class decorators.
* On the router: ``router.use(...)``, ``before_request``, ``APIRouter(dependencies=...)``.
* On the application: ``app.use(...)``, ``add_middleware``, Django's ``MIDDLEWARE`` and the default
  permission classes of the REST framework, global guards.

A router is one object wherever it is imported (``values.py``). What runs before a mounted router
runs before its routes. Express and Koa run a middleware only for what is registered after it, so
two registrations in the same function are compared by position; between functions the order is not
known and the middleware counts. A router that is mounted twice is as open as its most open mount.

Not followed: a route text computed at run time, routes read from a file, and a router chosen
by a condition.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from typing import Final

from codekavach.analysis.authz import words
from codekavach.analysis.authz.bases import DISPATCH, Bases, Step
from codekavach.analysis.authz.model import (
    ANY_METHOD,
    SAFE_METHODS,
    Applied,
    Origin,
    Route,
    Written,
)
from codekavach.analysis.authz.values import (
    Values,
    keyword,
    keyword_text,
    library_name,
    member_of,
    texts_of,
    written_text,
)
from codekavach.analysis.rules.routes import joined, parameters_of
from codekavach.analysis.taint.frameworks import EntryPoints, RouteSite
from codekavach.analysis.taint.ir import (
    MODULE_FUNCTION,
    Call,
    Const,
    Expr,
    IRClass,
    IRFunction,
    IRParam,
    Op,
    Place,
    Return,
)
from codekavach.analysis.taint.project import (
    FunctionKey,
    ProjectIndex,
    calls_of,
    names_in,
    parts_of,
)
from codekavach.core.models import Location
from codekavach.core.models.access import GuardKind

LANGUAGES: Final = frozenset({"python", "javascript", "typescript"})
"""Those whose guards are understood; a route of a Java or Go project is not in the map."""
MAX_MOUNTS: Final = 6  # most routers mounted one in another
MAX_PARENTS: Final = 8
ROUTER_MAKER: Final = re.compile(
    r"(^|[.-])([Rr]outer|express|fastify|koa|restify|hono)$|[Rr]outer$"
)
ROUTER_WORDS: Final = frozenset({"app", "application", "router", "routes", "server", "api", "r"})
HTTP_CLIENTS: Final = frozenset(
    {"axios", "got", "ky", "needle", "node-fetch", "request", "superagent", "supertest", "undici"}
)
"""Public libraries whose calls look like the registration of a route."""
INLINE_HANDLER: Final = "inline function"
VERBS: Final = {
    "get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE",
    "del": "DELETE", "head": "HEAD", "options": "OPTIONS", "trace": "TRACE", "websocket": "WS",
    "add_get": "GET", "add_post": "POST", "add_put": "PUT", "add_patch": "PATCH",
    "add_delete": "DELETE", "add_head": "HEAD",
    "list": "GET", "retrieve": "GET", "create": "POST", "update": "PUT",
    "partial_update": "PATCH", "destroy": "DELETE",
}  # fmt: skip
"""The method a route verb or a method of a class view answers."""
IMPLIED: Final = {
    "ModelViewSet": ("list", "retrieve", "create", "update", "partial_update", "destroy"),
    "ReadOnlyModelViewSet": ("list", "retrieve"),
    "ListAPIView": ("get",), "CreateAPIView": ("post",), "RetrieveAPIView": ("get",),
    "UpdateAPIView": ("put", "patch"), "DestroyAPIView": ("delete",),
    "ListCreateAPIView": ("get", "post"), "RetrieveUpdateAPIView": ("get", "put", "patch"),
    "RetrieveDestroyAPIView": ("get", "delete"),
    "RetrieveUpdateDestroyAPIView": ("get", "put", "patch", "delete"),
    "ListView": ("get",), "DetailView": ("get",), "TemplateView": ("get",),
    "CreateView": ("get", "post"), "UpdateView": ("get", "post"), "DeleteView": ("get", "post"),
    "FormView": ("get", "post"),
}  # fmt: skip
"""What a class view of Django answers without a method of its own."""
ON_ITEM: Final = frozenset({"retrieve", "update", "partial_update", "destroy"})
DRF_BASES: Final = ("APIView", "ViewSet", "GenericViewSet")
GUARDS_ATTRIBUTES: Final = ("decorators", "method_decorators", "permission_classes")
OPEN_DECORATORS: Final = frozenset({"csrf_exempt"})
_METHOD_DECORATORS: Final = {
    "require_POST": "POST", "require_GET": "GET", "require_safe": "GET",
}  # fmt: skip
_APP_GUARD: Final = re.compile(r"\{[^{}]*\bAPP_GUARD\b[^{}]*\}")
_PROVIDED: Final = re.compile(r"\buse(?:Class|Existing)\s*:\s*([A-Za-z_$][\w$.]*)")
_API: Final = re.compile(r"(^|\.)Api$")
_CONTROLLER: Final = re.compile(r"\A(?:\w+\.)*+(?:Json)?Controller\s*\(")


@dataclass(frozen=True, slots=True)
class _Order:
    """Where a statement stands; two in one function can be compared."""

    path: str
    function: str
    line: int
    column: int
    end: tuple[int, int] = (0, 0)  # tells the calls of ``route('/x').all(auth).post(add)`` apart

    def before(self, other: "_Order") -> bool:
        """Whether this runs first, as far as can be told; unknown counts as yes."""
        if (self.path, self.function) != (other.path, other.function):
            return True
        own, its = (self.line, self.column, self.end), (other.line, other.column, other.end)
        return own < its


@dataclass(frozen=True, slots=True)
class _Run:
    """One thing that runs before the routes of a router.

    ``where`` is ``below`` (the prefix and all under it), ``under`` (only what is under it, as with
    ``/admin/*``), ``same`` (that route text alone), ``starts`` (route texts that begin with it) or
    ``param`` (routes with that parameter).
    """

    order: _Order | None  # where it is written, when what stands before it is not touched
    prefix: str
    written: Written
    where: str = "below"
    view: FunctionKey | None = None  # the one controller of NestJS it runs for

    def covers(self, route: str) -> bool:
        """Whether it runs for ``route``, seen from its router."""
        if self.where == "starts":  # a pattern such as /^\/api/
            return f"/{route.strip('/')}".startswith(self.prefix)
        if self.where == "param":
            return self.prefix in parameters_of(route)
        if self.where == "same":
            return route.strip("/") == self.prefix.strip("/")
        if self.where == "under" and route.strip("/") == self.prefix.strip("/"):
            return False
        return _covers(self.prefix, route)

    def left(self, route: str) -> str:
        """What a middleware mounted on the prefix sees of ``route``."""
        own = self.prefix.strip("/")
        plain = own and self.where == "below" and _covers(own, route)
        return joined(route.strip("/")[len(own) :]) if plain else route


@dataclass(slots=True)
class _Router:
    """What is known about one router or application object."""

    prefix: str = ""
    runs: list["_Run"] = field(default_factory=list)
    shares: list[Origin] = field(default_factory=list)  # plugins whose hooks are its own
    mounts: list[tuple[Origin, _Order | None, str, list[Written]]] = field(default_factory=list)
    apart: bool = False  # an application of its own: ``app.mount('/x', other)`` of Starlette


@dataclass(slots=True)
class _Found:
    """A route with what is needed to look up its router."""

    route: Route
    router: Origin | None
    order: _Order
    registered: bool = False  # by a call, which gives it a route text, be it an empty one
    action: str | None = None  # the route text of ``@action`` below that of its viewset


class Extractor:
    """Finds the routes of one project."""

    def __init__(self, values: Values, entries: EntryPoints) -> None:
        self.values = values
        self.index = values.index
        self.entries = entries
        self._routers: dict[Origin, _Router] = {}
        self._global: list[_Run] = []
        self._defaults: list[Written] = []  # the REST framework's default permission classes
        self._included: dict[str, list[tuple[str, str, list[Written]]]] = {}
        self._classes: set[tuple[FunctionKey, str]] = set()
        # the application that is given the route a call defines, by the name of its result
        self._tables: dict[tuple[str, str, str], Origin] = {}
        # where a viewset of the REST framework is registered: its route text, router and place
        self._viewsets: dict[FunctionKey, tuple[str, Origin | None, _Order]] = {}

    def routes(self) -> list[Route]:
        """Every route, in order of file and line, with all its guard candidates."""
        sites = [
            site
            for site in self.entries.route_sites()
            if self.index.modules[site.path].language in LANGUAGES
        ]
        self._read_projects()
        found = _registered([item for site in sites for item in self._routes_of(site)])
        for item in found:
            self._place_action(item)
            item.route.applied += [
                Applied("application", written)
                for written in self._application(item.route, item.order.path)
            ]
            if item.router is not None:
                prefix, applied = self._around(item.router, item.order, item.route.text)
                item.route.text = joined(prefix, item.route.text)
                item.route.applied += applied
            item.route.parameters = parameters_of(item.route.text)
        ordered = sorted(
            found,
            key=lambda item: (
                item.route.location.path,
                item.route.location.start_line,
                item.route.location.start_col or 0,
                item.route.text,
                item.route.method,
            ),
        )
        return [item.route for item in ordered]

    # --- one registration --------------------------------------------------------------------

    def _routes_of(self, site: RouteSite) -> Iterable[_Found]:
        if site.verb == "use" and site.call is not None:
            return  # a middleware or a mounted router: read with the routers
        if site.verb == "all" and site.call is not None and self._in_front(site, site.call):
            return
        if site.decorator is not None:
            yield from self._decorated(site)
        elif site.call is not None:
            yield from self._called(site, site.call)

    def _in_front(self, site: RouteSite, call: Call) -> bool:
        """``app.all('/x', auth)`` runs before the other handlers of ``/x`` and is no route.

        A function that answers itself is one: it does not call ``next()``.
        """
        if call.receiver is None or self.index.modules[site.path].language == "python":
            return False
        path, function = site.path, site.function
        made = self.values.made(path, function)
        handler, _ = (
            self._handler(site.arguments[-1], path, function, made)
            if (site.arguments)
            else (None, [])
        )
        known = None if handler is None else self.index.functions.get(handler)
        goes_on = (
            known is not None
            and "next" in known.params
            and any(call.callee.text == "next" and not call.args for call in calls_of(known))
        )
        router = self._router(self.values.object(call.receiver, path, function))
        text = site.route or ""
        if text and _WILDCARD.fullmatch(text) is None:
            order = _order(path, function, call.location)
            items = [w for v in site.arguments for w in self._written(v, path, function)]
            router.runs += [_Run(order, text, item, "same") for item in items]
        return goes_on

    def _decorated(self, site: RouteSite) -> Iterable[_Found]:
        function, text = site.function, site.decorator or ""
        name = text.partition("(")[0].strip()
        order = _order(site.path, function, function.location)
        owner = function.method_of
        applied: list[Applied] = []
        prefix, router = "", None
        group = name.rpartition(".")[0]
        if owner is not None:
            view = (site.path, owner)
            prefix = self._class_prefix(view)
            own = keyword_text(text, "permission_classes")  # @action(permission_classes=[...])
            applied += self._class_guards(view, function.name, own=own)
            group = owner
        else:
            parts = names_in(group) if group else None
            if parts is not None:
                body = self.index.functions[(site.path, MODULE_FUNCTION)]
                around = self._around_function(site.path, function) or body
                router = self.values.origin(parts, site.path, around) or Origin(
                    site.path, MODULE_FUNCTION, group
                )
        applies, too_late = self._decorators_around(site.path, function, text, name)
        applied += applies
        applied += self._dependencies(site.path, function)
        dependencies = keyword_text(text, "dependencies")
        if dependencies is not None:
            applied += _all("dependency", written_text(dependencies, site.path, function))
        for method in self._decorated_methods(site, name):
            route = Route(
                method=method,
                text=joined(prefix, site.route or ""),
                framework=site.shape.framework,
                group=self._group(router, site.path, group),
                location=function.location,
                name=function.qualname,
                handler=(site.path, function.qualname),
                view=None if owner is None else (site.path, owner),
                applied=list(applied),
                too_late=too_late,
                changes_state=method not in SAFE_METHODS,
            )
            yield _Found(route, router, order, action=self._action(name, text, function))

    def _place_action(self, item: _Found) -> None:
        """``@action(detail=True)`` of a viewset answers below the route of the viewset."""
        if item.action is None or item.route.view is None:
            return
        for view, (text, router, order) in self._viewsets.items():
            if any((path, own.name) == item.route.view for path, own in self.index.lineage(*view)):
                item.route.text = joined(text, item.action)
                item.route.view = view
                item.router, item.order = router, order
                return
        item.route.text = joined(item.action)

    @staticmethod
    def _action(name: str, text: str, function: IRFunction) -> str | None:
        """``<pk>/cancel`` for ``@action(detail=True) def cancel``; ``None`` for another one."""
        if name.rpartition(".")[2] != "action":
            return None
        given = (keyword_text(text, "url_path") or "").strip("'\"")
        last = given or function.name
        return joined("<pk>", last) if keyword_text(text, "detail") == "True" else last

    @staticmethod
    def _decorated_methods(site: RouteSite, name: str) -> list[str]:
        verb = name.rpartition(".")[2]
        if verb in {"route", "api_route"}:
            return _methods(keyword_text(site.decorator or "", "methods")) or ["GET"]
        if verb in {"api_view", "action"}:
            text = site.decorator or ""
            return _methods(keyword_text(text, "methods") or text.partition("(")[2]) or ["GET"]
        return [VERBS.get(verb.lower(), ANY_METHOD)]

    def _called(self, site: RouteSite, call: Call) -> Iterable[_Found]:
        """``router.get('/x', auth, handler)``, ``path('x/', view)``, ``add_url_rule(...)``."""
        path, function = site.path, site.function
        made = self.values.made(path, function)
        receiver = call.receiver
        router = None if receiver is None else self.values.object(receiver, path, function)
        if call.result is not None:  # ``web.post(...)`` in the list an application is given
            listed = self._tables.get((path, function.qualname, call.result.text))
            router = listed if listed is not None else router
        if router is not None and router.rest == ("router",) and "add_" in site.verb:
            router = replace(router, rest=())  # ``app.router.add_post`` of aiohttp
        django = site.shape.framework == "django"
        if django and receiver is not None and not self._has_routes(router):
            router = None
        views = ("$H" in site.shape.arguments[:2]) or "add_" in site.verb or django
        values = [v for v in site.arguments if not (isinstance(v, Const) and v.name is None)]
        named = keyword(call, "view_func")
        if named is not None:
            values = [named]
        elif views:
            values = values[:1]
        if not values or self._is_include(call, values[0], path, function):
            return
        *front, last = values
        if receiver is not None and self.index.modules[path].language != "python":
            handler, _ = self._handler(last, path, function, made)
            if not self._registers(receiver, router, call, handler):
                return
        methods = self._called_methods(call, site.verb)
        for expr in self._taken_apart(last, front):
            handler, wrappers = self._handler(expr, path, function, made)
            applied = _all(
                "middleware", [w for v in front for w in self._written(v, path, function)]
            )
            applied += _all("decorator", wrappers)
            dependencies = keyword(call, "dependencies")
            if dependencies is not None:
                applied += _all("dependency", self._written(dependencies, path, function))
            text = site.route or ""
            for item in self._answers(site, handler, expr, methods, applied, text, router):
                yield _Found(item, router, _order(path, function, call.location), registered=True)

    def _registers(
        self, receiver: Place, router: Origin | None, call: Call, handler: FunctionKey | None
    ) -> bool:
        """Whether the object is a router. ``http.post('/images', form)`` of a client looks alike.

        It is one when it was made by a router library or has the name of a router. Of any other
        object the handler has to be a function that takes a request.
        """
        made_by = router.call.callee if router is not None and router.call is not None else None
        name = library_name((made_by or call.callee).symbol or "")
        if name.partition(".")[0] in HTTP_CLIENTS:
            return False
        if made_by is not None and ROUTER_MAKER.search(name or made_by.text.removeprefix("new ")):
            return True
        said = words.words(receiver.steps[-1] if receiver.steps else receiver.base)
        if said and said[-1] in ROUTER_WORDS:
            return True
        taken = self.index.functions[handler].params if handler in self.index.functions else ()
        return len(taken) > 1 or (bool(taken) and taken[0] in {"req", "request", "ctx", "context"})

    @staticmethod
    def _taken_apart(last: Expr, front: list[Expr]) -> list[Expr]:
        """The handler; of a list of functions it is the last, and the others run before it."""
        if isinstance(last, Op) and last.style == "collection" and last.operator == "array":
            front.extend(last.operands[:-1])
            return list(last.operands[-1:])
        return [last]

    def _written(self, value: Expr, path: str, function: IRFunction) -> list[Written]:
        return self.values.written(value, path, function)

    @staticmethod
    def _called_methods(call: Call, verb: str) -> list[str]:
        given = keyword(call, "methods")
        if given is not None:
            return [text.upper() for text in texts_of(given)] or [ANY_METHOD]
        if verb in {"add_url_rule", "add_api_route"}:
            return ["GET"]
        if verb in {"route", "add_route"}:
            first = call.args[0] if call.args else None
            text = texts_of(first)
            return [text[0].upper()] if text and text[0].isupper() else [ANY_METHOD]
        return [VERBS.get(verb, ANY_METHOD)]

    def _handler(  # noqa: PLR0911 - one return per kind of value
        self, value: Expr, path: str, function: IRFunction, made: dict[str, Call]
    ) -> tuple[FunctionKey | None, list[Written]]:
        """The function or class that answers, and the calls it is wrapped in."""
        if isinstance(value, Const):
            return ((path, value.name) if value.name else None), []
        if not isinstance(value, Place):
            return None, []
        call = made.get(value.text)
        if call is not None and value.base.startswith("$"):
            name = call.callee.text.rpartition(".")[2]
            if name in {"as_view", "bind"} and call.receiver is not None:
                return self._handler(call.receiver, path, function, made)
            wrapper = Written(call.callee.text, path, function, called=True, location=call.location)
            for argument in call.args:
                found, wrappers = self._handler(argument, path, function, made)
                if found is not None:
                    return found, [wrapper, *wrappers]
            return None, [wrapper]
        parts = parts_of(value)
        entity = None if parts is None else self.index.resolve(parts, path, function)
        if entity is None or entity.kind not in {"function", "class"}:
            return None, []
        return (entity.path, entity.name), []

    def _answers(  # noqa: PLR0917 - the facts of one registration
        self,
        site: RouteSite,
        handler: FunctionKey | None,
        written: Expr,
        methods: list[str],
        applied: list[Applied],
        text: str,
        router: Origin | None,
    ) -> Iterable[Route]:
        call = site.call
        assert call is not None  # noqa: S101 - only called sites get here
        group = self._group(router, site.path, call.receiver.text if call.receiver else "")
        known = None if handler is None else self.index.functions.get(handler)
        if handler is not None and known is None:
            yield from self._class_routes(site, handler, applied, text, group, router=router)
            return
        name = written.text if isinstance(written, Place) else INLINE_HANDLER
        location = call.location
        if known is not None and handler is not None:
            name = known.qualname if "<" not in known.qualname else INLINE_HANDLER
            if known.decorators or site.shape.framework in {"django", "flask"}:
                location = known.location
            applied = [
                *applied,
                *self._decorators(handler[0], known, ""),
                *self._dependencies(handler[0], known),
            ]
            if methods == [ANY_METHOD]:
                methods = self._declared_methods(known)
        for method in methods:
            yield Route(
                method=method,
                text=text,
                framework=site.shape.framework,
                group=group,
                location=location,
                name=name,
                handler=handler if known is not None else None,
                applied=list(applied),
                changes_state=method not in SAFE_METHODS or _acts_on_post(known),
            )

    @staticmethod
    def _declared_methods(function: IRFunction) -> list[str]:
        """What ``@require_POST`` and ``@api_view(['POST'])`` say about a view."""
        for decorator in function.decorators:
            name = decorator.partition("(")[0].rpartition(".")[2].strip()
            if name in _METHOD_DECORATORS:
                return [_METHOD_DECORATORS[name]]
            if name in {"api_view", "require_http_methods"}:
                return _methods(decorator.partition("(")[2]) or ["GET"]
        return [ANY_METHOD]

    # --- class views -------------------------------------------------------------------------

    def _class_routes(
        self,
        site: RouteSite,
        view: FunctionKey,
        applied: list[Applied],
        text: str,
        group: str,
        *,
        router: Origin | None,
    ) -> Iterable[Route]:
        """One route for each method of a class that answers a request."""
        lineage = self.index.lineage(*view)
        if not lineage or (view, text) in self._classes:
            return
        self._classes.add((view, text))
        if "register" in site.verb and site.call is not None:
            order = _order(site.path, site.function, site.call.location)
            self._viewsets.setdefault(view, (text, router, order))
        bases = self.index.base_names(*view)
        defined: dict[str, FunctionKey] = {}
        for name in VERBS:
            entity = self.index.method(*view, name)
            if entity is not None:
                defined[name] = (entity.path, entity.name)
        implied = [name for base in IMPLIED if base in bases for name in IMPLIED[base]]
        call = site.call
        allowed = self._mapped(site, call) if call is not None else None
        names = dict.fromkeys((*defined, *implied))
        for name in names:
            if allowed is not None and name not in allowed:
                continue
            handler = defined.get(name)
            function = None if handler is None else self.index.functions[handler]
            own = [
                *applied,
                *self._class_guards(view, name),
                *(self._decorators(handler[0], function, "") if handler and function else ()),
            ]
            item = joined(text, "<pk>") if name in ON_ITEM and "register" in site.verb else text
            located = lineage[0][1].location if function is None else function.location
            yield Route(
                method=VERBS[name],
                text=item,
                framework=site.shape.framework,
                group=group,
                location=located or (call.location if call is not None else _nowhere(view[0])),
                name=f"{view[1]}.{name}",
                handler=handler,
                view=view,
                applied=own,
                changes_state=VERBS[name] not in SAFE_METHODS,
            )

    def _mapped(self, site: RouteSite, call: Call) -> set[str] | None:
        """The methods named by ``as_view({'get': 'list'})``; ``None`` when it names none."""
        made = self.values.made(site.path, site.function)
        for value in call.args:
            inner = made.get(value.text) if isinstance(value, Place) else None
            if inner is None or not inner.callee.text.endswith(".as_view") or not inner.args:
                continue
            table = inner.args[0]
            if isinstance(table, Op) and table.operator == "dictionary":
                return set(texts_of(table))
        return None

    def _class_prefix(self, view: FunctionKey) -> str:
        """``orders`` of ``@Controller('orders')``, or the route a viewset is registered under."""
        item = self._class(view)
        for decorator in item.decorators if item is not None else ():
            if _CONTROLLER.match(decorator):
                given = keyword_text(decorator, "path")
                found = re.search(r"""['"`]([^'"`]*)['"`]""", given or decorator)
                return found[1] if found is not None else ""
        return ""

    def _class(self, view: FunctionKey) -> IRClass | None:
        lineage = self.index.lineage(*view)
        return lineage[0][1] if lineage else None

    def _class_guards(
        self, view: FunctionKey, method: str, *, own: str | None = None
    ) -> list[Applied]:
        """What a class puts in front of its methods, inherited declarations included.

        ``own`` are the permission classes the method names itself; those of the class are not used.
        """
        found: list[Written] = []
        settled: set[str] = set()
        declares = own is not None
        around = self.index.functions.get((view[0], MODULE_FUNCTION))
        if own is not None and around is not None:
            settled.add("permission_classes")
            found += written_text(own, view[0], around)
        steps = self._reached(view)
        reached = None if steps is None else {name for step in steps for name in step.written}
        found += self._dispatched(steps or [])
        for path, item in self.index.lineage(*view):
            body = self.index.functions.get((path, MODULE_FUNCTION))
            if body is None:
                continue
            settings = dict(item.settings)
            for name in GUARDS_ATTRIBUTES:
                if name in settings and name not in settled:
                    settled.add(name)
                    declares = declares or name == "permission_classes"
                    found += written_text(settings[name], path, body)
            for decorator in item.decorators:
                limited = keyword_text(decorator, "name")
                if limited is not None and limited.strip("'\"") not in {"dispatch", method}:
                    continue
                if not _CONTROLLER.match(decorator):
                    found += written_text(decorator, path, body)
            for base in item.bases:
                names = names_in(base.partition("[")[0].partition("(")[0])
                if names is not None and (reached is None or (path, ".".join(names)) in reached):
                    found.append(Written(".".join(names), path, body))
        chosen = self.index.method(*view, "get_permissions")
        if chosen is not None:  # which of them applies depends on the action
            found += self._chosen((chosen.path, chosen.name))
        elif not declares and any(
            name.endswith(DRF_BASES) for name in self.index.base_names(*view)
        ):
            found += self._defaults
        return _all("class", found)

    def _dispatched(self, steps: Iterable[Step]) -> list[Written]:
        """What a class view does in its ``dispatch``, which runs before every method."""
        found: list[Written] = []
        for path, qualname in (step.node for step in steps):
            for name in DISPATCH:
                runs = self.index.functions.get((path, f"{qualname}.{name}"))
                if runs is not None:
                    found += [item.written for item in self._decorators(path, runs, "")]
                    found.append(Written("", path, runs, inline=runs.qualname))
        return found

    def _reached(self, view: FunctionKey) -> list[Step] | None:
        """The classes whose ``dispatch`` runs; ``None`` when the order says nothing.

        Python asks the classes in the order of ``bases.py``. ``View`` answers without asking the
        next one, so the mixin of ``class Orders(View, LoginRequiredMixin)`` never runs.
        """
        if self.index.modules[view[0]].language != "python":
            return None
        order = Bases(self.index).order(view)
        if order is None:
            return None
        last = next((at for at, step in enumerate(order) if step.settles), len(order))
        return order[: last + 1]

    def _chosen(self, key: FunctionKey) -> list[Written]:
        """The permission classes ``get_permissions`` names."""
        function = self.index.functions[key]
        given: list[Expr] = list(self.values.assigned(key[0], function).values())
        for block in function.blocks:
            returned = [stmt.value for stmt in block.stmts if isinstance(stmt, Return)]
            given += [value for value in returned if value is not None]
        return [item for value in given for item in self._written(value, key[0], function)]

    # --- decorators and dependencies ---------------------------------------------------------

    def _decorators(self, path: str, function: IRFunction, own: str) -> list[Applied]:
        found: list[Written] = []
        for decorator in function.decorators:
            name = decorator.partition("(")[0].rpartition(".")[2].strip()
            if decorator != own and name not in OPEN_DECORATORS:
                scope = self._around_function(path, function)
                found += written_text(decorator, path, scope or function)
        return _all("decorator", found)

    def _decorators_around(
        self, path: str, function: IRFunction, own: str, name: str
    ) -> tuple[list[Applied], list[Applied]]:
        """The decorators that run for the route ``own`` registers, and those that do not.

        Flask, FastAPI and aiohttp register the function as it is when ``@app.route`` is reached,
        so what is written above that line wraps a function no request gets to.
        """
        found = self._decorators(path, function, own)
        marks = name.rpartition(".")[2] in {"api_view", "action"}  # these return what is routed
        if marks or self.index.modules[path].language != "python" or own not in function.decorators:
            return found, []
        below = function.decorators[function.decorators.index(own) + 1 :]
        runs = self._decorators(path, function.model_copy(update={"decorators": below}), own)
        above = [item for item in found if item not in runs]
        return runs, above

    def _around_function(self, path: str, function: IRFunction) -> IRFunction | None:
        """The function a decorated one is written in; the module body at the top level."""
        outer = function.qualname.rpartition(".")[0]
        while outer and (path, outer) not in self.index.functions:
            outer = outer.rpartition(".")[0]
        return self.index.functions.get((path, outer or MODULE_FUNCTION))

    def _dependencies(self, path: str, function: IRFunction) -> list[Applied]:
        found = (
            w for param in function.signature for w in dependencies_of(self.index, param, path)
        )
        return _all("dependency", found)

    # --- routers and applications ------------------------------------------------------------

    def _read_projects(self) -> None:
        """What every call and declaration of the project adds to a router or an application."""
        for path, module in self.index.modules.items():
            for function in module.functions:
                for call in calls_of(function):
                    self._router_call(path, function, call)
                for decorator in function.decorators:
                    self._router_decorator(path, function, decorator)
            for item in module.classes:
                for decorator in item.decorators:
                    self._nest_module(path, decorator)
            if module.language == "python":
                self._django_settings(path)

    def _nest_module(self, path: str, decorator: str) -> None:
        """``@Module({ providers: [{ provide: APP_GUARD, useClass: AuthGuard }] })`` of NestJS."""
        body = self.index.functions.get((path, MODULE_FUNCTION))
        if body is None or "APP_GUARD" not in decorator:
            return
        for provider in _APP_GUARD.findall(decorator):
            for name in _PROVIDED.findall(provider):
                self._global.append(_Run(None, "", Written(name, path, body)))

    def _router(self, origin: Origin) -> _Router:
        known = self._routers.get(origin)
        if known is None:
            known = self._routers[origin] = _Router()
            if origin.call is not None:
                self._constructed(origin, known)
        return known

    def _has_routes(self, origin: Origin | None) -> bool:
        return origin is not None and origin in self._routers

    def _constructed(self, origin: Origin, router: _Router) -> None:
        """``APIRouter(prefix='/x', dependencies=[...])``, ``Blueprint(..., url_prefix='/x')``."""
        call = origin.call
        function = self.index.functions[(origin.path, origin.function)]
        if call is None:
            return
        for name in ("prefix", "url_prefix"):
            router.prefix = router.prefix or "".join(texts_of(keyword(call, name))[:1])
        if _API.search(call.callee.text) and call.args:  # Flask-RESTful: Api(app)
            self._belongs_to(call.args[0], origin, origin.path, function)
        for name in ("dependencies", "middlewares", "decorators"):
            value = keyword(call, name)
            if value is not None:
                router.runs += [
                    _Run(None, "", item) for item in self._written(value, origin.path, function)
                ]
        if call.callee.text.endswith("Router") and call.args:  # Koa: new Router({ prefix: '/x' })
            options = call.args[0]
            given = member_of(options, "prefix") if isinstance(options, Op) else None
            router.prefix = router.prefix or "".join(texts_of(given)[:1])

    def _belongs_to(self, app: Expr, api: Origin, path: str, function: IRFunction) -> None:
        """Resources of an ``Api`` are routes of the application or blueprint it was made for."""
        if isinstance(app, Place):
            parent = self.values.object(app, path, function)
            if parent != api:
                self._router(api).mounts.append((parent, None, "", []))

    def _router_call(  # noqa: PLR0912 - one branch per call of a framework
        self, path: str, function: IRFunction, call: Call
    ) -> None:
        name = call.callee.text.rpartition(".")[2]
        if call.receiver is None or name not in _ROUTER_CALLS:
            return
        origin = self.values.object(call.receiver, path, function)
        if name == "init_app":
            made_by = origin.call.callee.text if origin.call is not None else ""
            if _API.search(made_by) and call.args:
                self._belongs_to(call.args[0], origin, path, function)
            return
        owner = self._router(origin)
        order = _order(path, function, call.location)
        prefix = "".join(texts_of(call.args[0])[:1]) if call.args else ""
        if name == "use":
            self._use(owner, order, path, function, call)
        elif name in {"register_blueprint", "include_router"} and call.args:
            given = keyword(call, "url_prefix") or keyword(call, "prefix")
            guards = keyword(call, "dependencies")
            child = call.args[0]
            if isinstance(child, Place):
                origin = self.values.object(child, path, function)
                before = [] if guards is None else self._written(guards, path, function)
                self._mount(call.receiver, origin, None, given, before, path, function)
        elif name in {"mount", "add_subapp"} and call.args[1:] and isinstance(call.args[1], Place):
            origin = self.values.object(call.args[1], path, function)
            self._mount(call.receiver, origin, None, call.args[0], [], path, function)
            if name == "mount":
                self._router(origin).apart = True
        elif name == "all":  # app.all('/api/*', auth)
            if _WILDCARD.fullmatch(prefix):
                self._runs(owner, order, [prefix], call.args[1:], path, function)
        elif name == "param":  # the order does not matter, and routers below do not have it
            owner.runs += [
                _Run(None, text, item, "param")
                for text in texts_of(call.args[0] if call.args else None)
                for value in call.args[1:]
                for item in self._written(value, path, function)
            ]
        elif name in {"before_request", "before_app_request", "add_middleware"}:
            owner.runs += [
                _Run(None, "", item)
                for value in call.args[:1]
                for item in self._written(value, path, function)
            ]
        elif name == "register" and self.index.modules[path].language != "python":
            self._plugin(call, path, function)
        elif name == "addHook" and prefix in _FASTIFY_HOOKS:
            owner.runs += [
                _Run(None, "", item)
                for v in call.args[1:]
                for item in self._written(v, path, function)
            ]
        elif name == "add_routes":
            self._add_routes(origin, path, function, call)
        elif name == "forRoutes":
            self._for_routes(call, path, function)
        elif name == "useGlobalGuards":
            self._global += [
                _Run(None, "", item)
                for value in call.args
                for item in self._written(value, path, function)
            ]

    def _for_routes(self, call: Call, path: str, function: IRFunction) -> None:
        """``consumer.apply(Auth).exclude('/hooks').forRoutes('orders')`` of a NestJS module."""
        made = self.values.made(path, function)
        step, exempt = call.receiver, []
        given: list[Written] = []
        while step is not None and (before := made.get(step.text)) is not None:
            last = before.callee.text.rpartition(".")[2]
            if last == "apply":
                given += [w for value in before.args for w in self._written(value, path, function)]
            elif last == "exclude":
                exempt += [text for value in before.args for text in _paths_of(value)]
            step = before.receiver
        for item in (replace(written, exempt=tuple(exempt)) for written in given):
            for value in call.args:
                for text in _paths_of(value):
                    self._global.append(_Run(None, text.rstrip("*"), item))
                parts = parts_of(value) if isinstance(value, Place) else None
                entity = None if parts is None else self.index.resolve(parts, path, function)
                if entity is not None and entity.kind == "class":
                    self._global.append(_Run(None, "", item, view=(entity.path, entity.name)))

    def _add_routes(self, app: Origin, path: str, function: IRFunction, call: Call) -> None:
        """``app.add_routes([web.post('/x', add)])`` and ``app.add_routes(routes)`` of aiohttp."""
        for value in call.args:
            listed = isinstance(value, Op) and value.style == "collection"
            for item in value.operands if isinstance(value, Op) and listed else (value,):
                if not isinstance(item, Place):
                    continue
                if item.base.startswith("$"):
                    self._tables[(path, function.qualname, item.text)] = app
                    continue
                table = self.values.object(item, path, function)
                if table != app:
                    self._router(table).mounts.append((app, None, "", []))

    def _mount(  # noqa: PLR0917 - the facts of one mount
        self,
        parent: Place,
        child: Origin,
        order: _Order | None,
        prefix: Expr | None,
        before: list[Written],
        path: str,
        function: IRFunction,
    ) -> None:
        text = "".join(texts_of(prefix)[:1])
        origin = self.values.object(parent, path, function)
        if child != origin:
            self._router(child).mounts.append((origin, order, text, before))

    def _use(
        self, owner: _Router, order: _Order, path: str, function: IRFunction, call: Call
    ) -> None:
        """``app.use('/api', auth, router)``: guards, and routers they stand in front of."""
        assert call.receiver is not None  # noqa: S101 - checked by the caller
        first = call.args[0] if call.args else None
        prefixes = texts_of(first)
        pattern = _pattern_start(first)
        values = call.args[1:] if prefixes or pattern else call.args
        before: list[Written] = []
        for value in values:
            child = self._child(value, path, function)
            if child is not None:
                for prefix in prefixes or [""]:
                    text = Const(kind="str", shape=prefix[:200])
                    guards = list(before)
                    self._mount(call.receiver, child, order, text, guards, path, function)
                continue
            before += self._written(value, path, function)
            if pattern:
                items = self._written(value, path, function)
                owner.runs += [_Run(order, pattern, item, "starts") for item in items]
                continue
            self._runs(owner, order, prefixes or [""], [value], path, function)

    def _runs(  # noqa: PLR0917 - the facts of one call
        self,
        owner: _Router,
        order: _Order,
        prefixes: list[str],
        values: Iterable[Expr],
        path: str,
        function: IRFunction,
    ) -> None:
        """``app.use('/admin/*', auth)``: in Express ``/admin`` itself is not under it."""
        items = [item for value in values for item in self._written(value, path, function)]
        for prefix in prefixes:
            wild = _WILDCARD.fullmatch(prefix)
            below = prefix if wild is None else wild[1]
            strict = wild is not None and below and "hono" not in self.index.packages_of(path)
            owner.runs += [
                _Run(order, below, item, "under" if strict else "below") for item in items
            ]

    def _plugin(self, call: Call, path: str, function: IRFunction) -> None:
        """``fastify.register(orders, { prefix: '/orders' })``.

        The hooks of the application run for the routes of a plugin, and those of a plugin for its
        own routes only, unless ``fastify-plugin`` wraps it.
        """
        given = call.args[0] if call.args else None
        found = None if given is None else self._plugin_function(given, path, function)
        if found is None or call.receiver is None:
            return
        key, shared = found
        inner = self.index.functions[key]
        if not inner.params:
            return
        child = self.values.origin((inner.params[0],), key[0], inner)
        if child is None:
            return
        options = call.args[1] if len(call.args) > 1 else None
        prefix = member_of(options, "prefix") if isinstance(options, Op) else None
        self._mount(call.receiver, child, None, prefix, [], path, function)
        parent = self.values.object(call.receiver, path, function)
        if shared and child != parent:
            self._router(parent).shares.append(child)

    def _plugin_function(  # noqa: PLR0911 - one return per way a plugin is written
        self, value: Expr, path: str, function: IRFunction, depth: int = 4
    ) -> tuple[FunctionKey, bool] | None:
        """The function a plugin is, and whether ``fastify-plugin`` makes its hooks those of all."""
        if isinstance(value, Const):
            return ((path, value.name), False) if value.name else None
        parts = parts_of(value) if isinstance(value, Place) else None
        if parts is None or depth == 0:
            return None
        entity = None if parts[0].startswith("$") else self.index.resolve(parts, path, function)
        if entity is not None and entity.kind == "function":
            return (entity.path, entity.name), False
        held = self.values.literal(parts, path, function)
        if held is None:
            return None
        what, where, around = held
        if not isinstance(what, Call):
            return self._plugin_function(what, where, around, depth - 1)
        name = what.callee.symbol or what.callee.text
        if what.args and (name.startswith("fastify-plugin") or name in {"fp", "fastifyPlugin"}):
            inner = self._plugin_function(what.args[0], where, around, depth - 1)
            return None if inner is None else (inner[0], True)
        return None

    def _child(self, value: Expr, path: str, function: IRFunction) -> Origin | None:
        """The router ``value`` is: ``router``, ``require('./routes')``, ``router.routes()``."""
        if not isinstance(value, Place):
            return None
        call = self.values.made(path, function).get(value.text)
        if (
            call is not None
            and call.receiver is not None
            and call.callee.text.endswith((".routes", ".middleware"))
        ):
            return self.values.object(call.receiver, path, function)
        origin = self.values.origin(parts_of(value) or (value.base,), path, function)
        if origin is None or origin.call is None:
            return None
        made_by = origin.call.callee
        name = (made_by.symbol or made_by.text).removeprefix("new ")
        is_router = re.search(r"(^|\.)([Rr]outer|express)$|router$", library_name(name))
        return origin if is_router else None

    def _router_decorator(self, path: str, function: IRFunction, decorator: str) -> None:
        """``@app.before_request`` and ``@app.middleware("http")`` on a function."""
        name = decorator.partition("(")[0].strip()
        owner, _, last = name.rpartition(".")
        parts = names_in(owner) if owner else None
        if parts is None or last not in {"before_request", "before_app_request", "middleware"}:
            return
        if dict(self.index.modules[path].aliases).get(owner) == "aiohttp.web":
            return  # ``@web.middleware`` only marks the function; ``middlewares=[...]`` uses it
        around = self._around_function(path, function) or function
        origin = self.values.origin(parts, path, around) or Origin(path, MODULE_FUNCTION, owner)
        item = Written("", path, function, inline=function.qualname)
        if last == "before_app_request":
            self._global.append(_Run(None, "", item))
        else:
            self._router(origin).runs.append(_Run(None, "", item))

    # --- Django ------------------------------------------------------------------------------

    def _django_settings(self, path: str) -> None:
        """``MIDDLEWARE``, the default permission classes and the ``include`` calls of a file."""
        body = self.index.functions.get((path, MODULE_FUNCTION))
        if body is None:
            return
        assigned = self.values.assigned(path, body)
        for text in texts_of(assigned.get("MIDDLEWARE")):
            self._global.append(_Run(None, "", self._dotted(text, path, body)))
        framework = assigned.get("REST_FRAMEWORK")
        if isinstance(framework, Op):
            for text in texts_of(member_of(framework, "DEFAULT_PERMISSION_CLASSES")):
                self._defaults.append(self._dotted(text, path, body))
        for call in calls_of(body):
            if call.callee.text.rpartition(".")[2] in {"path", "re_path", "url"} and call.args[1:]:
                self._include(call, path, body)

    def _dotted(self, text: str, path: str, body: IRFunction) -> Written:
        """A class named by its import path, as in the settings of Django."""
        module, _, name = text.rpartition(".")
        for where, names in self.index.module_value(module, path, name) if module else ():
            home = self.index.functions.get((where, MODULE_FUNCTION))
            if names and home is not None:
                return Written(".".join(names), where, home)
        return Written(text, path, body)

    def _is_include(self, call: Call, value: Expr, path: str, function: IRFunction) -> bool:
        made = self.values.made(path, function)
        inner = made.get(value.text) if isinstance(value, Place) else None
        return inner is not None and inner.callee.text.rpartition(".")[2] == "include"

    def _include(self, call: Call, path: str, body: IRFunction) -> None:
        """``path('shop/', include('shop.urls'))``: a prefix for the routes of another file."""
        if not self._is_include(call, call.args[1], path, body):
            return
        value = call.args[1]
        assert isinstance(value, Place)  # noqa: S101 - it is the result of a call
        inner = self.values.made(path, body)[value.text]
        prefix = "".join(texts_of(call.args[0])[:1])
        target = inner.args[0] if inner.args else None
        for text in texts_of(target)[:1]:
            for where, names in self.index.module_value(text, path):
                if not names and where != path:
                    self._included.setdefault(where, []).append((path, prefix, []))
        if isinstance(target, Place) and target.steps[-1:] == (".urls",):
            owner = Place(base=target.base, steps=target.steps[:-1])
            origin = self.values.object(owner, path, body)
            self._router(origin).prefix = prefix

    def _django_prefix(self, path: str, depth: int = MAX_MOUNTS) -> str:
        parents = self._included.get(path, [])
        if not parents or depth == 0:
            return ""
        parent, prefix, _ = parents[0]
        return joined(self._django_prefix(parent, depth - 1), prefix)

    # --- what applies to a route -------------------------------------------------------------

    def _application(self, route: Route, path: str) -> list[Written]:
        """Global guards; those of a language apply to the routes of that language."""
        python = self.index.modules[path].language == "python"
        if route.framework == "django":
            route.text = joined(self._django_prefix(path), route.text)
        return [
            item
            for run in self._global
            for item in (run.written,)
            if (self.index.modules[item.path].language == "python") == python
            and run.view in {None, route.view}
            and run.covers(route.text)
            and not _covers_any(item.exempt, route.text)
        ]

    def _around(
        self, origin: Origin, order: _Order, text: str, depth: int = MAX_MOUNTS
    ) -> tuple[str, list[Applied]]:
        """The prefix of a router and what runs before a route of it."""
        nested = depth < MAX_MOUNTS
        router = self._router(origin)
        full = joined(router.prefix, text)
        kind: GuardKind = "router" if router.mounts else "application"
        runs = [*router.runs, *(run for other in router.shares for run in self._router(other).runs)]
        own = [
            Applied(kind, run.written, run.left(full))
            for run in runs
            if (run.order is None or run.order.before(order))
            and run.covers(full if run.where != "param" else text)
            and not (run.where == "param" and nested)
            and not _covers_any(run.written.exempt, full)
        ]
        if not router.mounts or depth == 0:
            return router.prefix, own
        options: list[tuple[str, list[Applied]]] = []
        for parent, mounted, prefix, before in router.mounts[:MAX_PARENTS]:
            below = joined(prefix, full)
            outer, applied = self._around(parent, mounted or order, below, depth - 1)
            if router.apart:  # the middleware of the outer one runs, its dependencies do not
                applied = [item for item in applied if not _is_dependency(item.written)]
            options.append(
                (
                    joined(outer, prefix, router.prefix),
                    [*_all("router", before), *applied],
                )
            )
        prefix, applied = min(options, key=lambda option: len(option[1]))
        return prefix, [*own, *applied]

    @staticmethod
    def _group(router: Origin | None, path: str, written: str) -> str:
        """A name for the routes that belong together, readable in the map."""
        if router is None:
            return f"{path}:{written}" if written else path
        return f"{router.path}:{router.name}" if router.name else router.path


_WILDCARD: Final = re.compile(r"(.*?)/?(?:\*\w*|\(\.\*\)|\{\*\w+\})")
_PATTERN: Final = re.compile(r"/\^((?:\\/|[\w-])+)(?![?*{|\w-])")
_FASTIFY_HOOKS: Final = frozenset({"onRequest", "preParsing", "preValidation", "preHandler"})
_ROUTER_CALLS: Final = frozenset(
    {"use", "register_blueprint", "include_router", "mount", "before_request",
     "before_app_request", "add_middleware", "all", "param", "useGlobalGuards",
     "init_app", "addHook", "add_routes", "add_subapp", "register",
     "forRoutes"}
)  # fmt: skip


def _paths_of(value: Expr) -> list[str]:
    """``'orders'`` and ``{ path: 'orders', method: RequestMethod.GET }``."""
    if isinstance(value, Op) and value.operator == "object":
        return texts_of(member_of(value, "path"))
    return texts_of(value)


def _pattern_start(value: Expr | None) -> str:
    """The fixed text a pattern that is tied to the start begins with, or an empty text."""
    if not (isinstance(value, Const) and value.kind == "regex"):
        return ""
    found = _PATTERN.match(value.shape or "")
    return found[1].replace("\\/", "/") if found is not None else ""


def _registered(found: list[_Found]) -> list[_Found]:
    """``found`` without the views that say only their methods, when a route text names them.

    ``@api_view(['POST'])`` makes a view and says nothing about its route; ``urls.py`` does.
    """
    named = {item.route.handler for item in found if item.route.text.strip("/")}
    return [
        item
        for item in found
        if item.route.text.strip("/")
        or item.route.framework != "django"
        or item.registered
        or item.route.handler not in named
    ]


def _order(path: str, function: IRFunction, location: Location) -> _Order:
    end = (location.end_line, location.end_col or 0)
    return _Order(path, function.qualname, location.start_line, location.start_col or 0, end)


def _all(kind: GuardKind, found: Iterable[Written]) -> list[Applied]:
    return [Applied(kind, item) for item in found]


def _is_dependency(written: Written) -> bool:
    return written.called and written.name.rpartition(".")[2] in {"Depends", "Security"}


def dependencies_of(index: ProjectIndex, param: IRParam, path: str) -> list[Written]:
    """``user = Depends(get_user)`` and ``user: Annotated[User, Depends(get_user)]``.

    ``Depends()`` on its own calls the class the parameter is declared as.
    """
    found: list[Written] = []
    for text, home in (
        index.declared_default(param.default or "", path),
        index.declared_annotation(param.annotation or "", path),
    ):
        scope = index.functions.get((home, MODULE_FUNCTION))
        if scope is None or not ("Depends" in text or "Security" in text):
            continue
        head, bracket, inside = text.partition("[")
        annotated = bracket and head.rpartition(".")[2].strip() == "Annotated"
        items = written_text(
            inside.rstrip().removesuffix("]") if annotated else text, home, scope
        )  # fmt: skip
        for item in items:
            found += _depended(item)
            if _is_dependency(item) and not item.inner:
                declared = items[0] if annotated else None
                if declared is None and names_in(param.annotation or "") is not None:
                    declared = Written(
                        param.annotation or "", path, index.functions[path, MODULE_FUNCTION]
                    )
                found += [declared] if declared is not None and not declared.called else []
    return found


def _depended(item: Written) -> list[Written]:
    """The functions named in ``Depends(...)`` and ``Security(...)`` below ``item``."""
    if _is_dependency(item):
        return list(item.inner)
    return [found for inner in item.inner for found in _depended(inner)]


def _methods(text: str | None) -> list[str]:
    """The HTTP methods quoted in ``text``."""
    return [name.upper() for name in re.findall(r"""['"]([A-Za-z]{3,7})['"]""", text or "")]


def _acts_on_post(function: IRFunction | None) -> bool:
    """Whether a view of any method asks for a POST: ``if request.method == 'POST'``."""
    if function is None:
        return False
    for block in function.blocks:
        for stmt in block.stmts:
            condition = getattr(stmt, "condition", None)
            if isinstance(condition, Op) and "POST" in _strings(condition):
                return True
    return False


def _strings(value: Expr) -> set[str]:
    if isinstance(value, Const):
        return {value.shape or ""}
    return {t for o in value.operands for t in _strings(o)} if isinstance(value, Op) else set()


def _covers(prefix: str, text: str) -> bool:
    """Whether a middleware for ``prefix`` runs for the route ``text``."""
    wanted = prefix.rstrip("*").strip("/")
    if not wanted:
        return True
    return f"{text.strip('/')}/".startswith(f"{wanted}/")


def _covers_any(prefixes: Iterable[str], text: str) -> bool:
    return any(prefix.strip("/") and _covers(prefix, text) for prefix in prefixes)


def _nowhere(path: str) -> Location:
    return Location(path=path, start_line=1, end_line=1)


__all__ = ["ON_ITEM", "Extractor", "dependencies_of"]
