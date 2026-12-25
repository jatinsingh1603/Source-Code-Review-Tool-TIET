"""Whether the record a request names is compared with the caller (E17).

Owning epic: E17. For one route the summaries of its handler, its dependencies and its guards
(``flow.py``) are read as one request: a parameter becomes an identifier of the route text, a member
of the request object becomes who is calling, and so on. Then

* a lookup is *covered* when the caller is part of the same query, or is compared with the record
  it gave, or with the identifier it was given; what is looked up by a covered identifier or from a
  covered record is covered too;
* an identifier of the route text whose lookup is not covered is *missing* a check, also when
  another record of the same request has one;
* an identifier from the query or the body counts only when nothing in the request is compared with
  the caller, because the other party of a transfer is not the caller's either.

A guard that asks for a role settles the question: such a caller may see records of others.
"""

from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from typing import Final

from codekavach.analysis.authz import words
from codekavach.analysis.authz.extract import ON_ITEM, dependencies_of
from codekavach.analysis.authz.flow import Flows, Label, Lookup, Site
from codekavach.analysis.authz.guards import Guards
from codekavach.analysis.authz.model import Assessed, Judgement, Route, Uncovered
from codekavach.analysis.taint.catalogue import LANGUAGE_FAMILY
from codekavach.analysis.taint.frameworks import EntryPoints
from codekavach.analysis.taint.ir import IRFunction
from codekavach.analysis.taint.project import FunctionKey, receiver_name
from codekavach.core.models import Location

MAX_DEPENDENCIES: Final = 4
IN_ROUTE: Final = frozenset({"params", "match_info", "view_args", "path_params", "kwargs"})
"""Members of a request object, or of a class view, that hold the parameters of the route text."""
OBJECT_CHECK: Final = "has_object_permission"
INLINE: Final = "check in the handler"


@dataclass(frozen=True, slots=True)
class Token:
    """What a value is for one request.

    ``kind`` is ``caller``, ``role`` (what the caller may do), ``id`` (an identifier of the route
    text), ``weak`` (one from the query or the body) or ``record`` (what a lookup gave).
    """

    kind: str
    name: str = ""
    site: Site = ()


Tokens = frozenset[Token]
CALLER: Final = Token("caller")
ROLE: Final = Token("role")
_NONE: Final[Tokens] = frozenset()


@dataclass(slots=True)
class _Reach:
    """One lookup of the request with what selects it."""

    lookup: Lookup
    keys: Tokens
    covered: bool = False


@dataclass(slots=True)
class _Request:
    """Everything the functions of one request do, and the names guards gave a value."""

    route: Route
    reaches: dict[Site, _Reach] = field(default_factory=dict)
    checks: list[Tokens] = field(default_factory=list)
    written: dict[str, Tokens] = field(default_factory=dict)
    filled: dict[tuple[FunctionKey, str], Tokens] = field(default_factory=dict)


class Ownership:
    """Answers the question of the owner for every route of a project."""

    def __init__(self, flows: Flows, entries: EntryPoints, guards: Guards) -> None:
        self.flows = flows
        self.index = flows.index
        self.entries = entries
        self.guards = guards
        self._checked: set[str] = set()  # calls whose record some route compares with the caller
        self._nested: dict[FunctionKey, list[FunctionKey]] = {}
        for path, name in self.index.functions:
            outer = name.rpartition(".")[0]
            while outer and (path, outer) not in self.index.functions:
                outer = outer.rpartition(".")[0]
            if outer:
                self._nested.setdefault((path, outer), []).append((path, name))

    def assess(self, item: Assessed) -> Judgement | None:
        """Fill in ``ownership`` and ``missing``; the check in the handler itself, if there is one.

        Called for every route before ``settle``, which looks at all of them together.
        """
        route = item.route
        request = _Request(route)
        for _ in range(2):  # a guard can read what an earlier one wrote
            for _, judged in item.guards:
                for key in judged.functions:
                    self._guard(key, request, identity=not judged.open)
        item.guards = [(kind, self._asks_for_a_role(j, request)) for kind, j in item.guards]
        if route.handler is not None:
            self._read(route.handler, request)
        if route.view is not None:
            self._view(route, request)
        inline = self._inline(request)
        self._cover(request, signed=inline is not None and inline.signature)
        for reach in request.reaches.values():
            item.read_from |= {path for path, _, _ in reach.lookup.site}
        role = any(judged.role for _, judged in item.guards) or (inline is not None and inline.role)
        self._decide(item, request, role=role)
        return inline

    def _asks_for_a_role(self, judged: Judgement, request: _Request) -> Judgement:
        """``judged`` with ``role`` set when it decides by ``req.user.isAdmin`` or the like."""
        if judged.role or judged.open:
            return judged
        for key in (k for own in judged.functions for k in (own, *self._nested.get(own, ()))):
            for check in self.flows.of(key).checks:
                tokens = self._tokens(check, key, request)
                if ROLE in tokens and not _about_record(tokens):
                    return replace(judged, role=True)
        return judged

    def settle(self, items: Iterable[Assessed]) -> None:
        """Mark the lookups whose record another route does check."""
        for item in items:
            item.missing = [
                replace(found, elsewhere=_last(found.callee) in self._checked)
                for found in item.missing
            ]

    # --- reading one request -----------------------------------------------------------------

    def _guard(self, key: FunctionKey, request: _Request, *, identity: bool) -> None:
        """What a guard compares and what it leaves behind in the request."""
        pending = [key]
        seen: set[FunctionKey] = set()
        while pending:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            if current[1].endswith(OBJECT_CHECK):
                self._is_given_the_record(current, request)
            pending += self._nested.get(current, [])
            self._read(current, request)
            function = self.index.functions.get(current)
            for label in self.flows.of(current).returns:  # ``return obj.owner == request.user``
                if label.kind == "compared" and current == key:
                    request.checks.append(self._tokens({label}, current, request))
            for place, labels in self.flows.of(current).writes if function is not None else ():
                name = self._canonical(place, current, function)
                if name is None:
                    continue
                tokens = self._tokens(labels, current, request)
                held = frozenset(
                    t for t in tokens if t.kind == "record" and self._by_id(t, request)
                )
                if held:
                    request.written[name] = held
                elif identity and words.carries_credentials(name.rpartition(".")[2]):
                    request.written[name] = frozenset({CALLER})
                elif identity and tokens:
                    request.written[name] = tokens | (
                        {CALLER} if any(t.kind == "record" for t in tokens) else _NONE
                    )

    def _is_given_the_record(self, key: FunctionKey, request: _Request) -> None:
        """``has_object_permission(self, request, view, obj)``: the last is what was looked up."""
        params = self.index.functions[key].params
        ids = frozenset(Token("id", name) for name in request.route.parameters)
        request.filled[(key, params[-1] if params else "")] = ids

    @staticmethod
    def _by_id(token: Token, request: _Request) -> bool:
        reach = request.reaches.get(token.site)
        return reach is not None and any(key.kind == "id" for key in reach.keys)

    def _read(self, key: FunctionKey, request: _Request, depth: int = MAX_DEPENDENCIES) -> Tokens:
        """Add what ``key`` does to the request; what it returns."""
        function = self.index.functions.get(key)
        if function is None:
            return _NONE
        self._fill(key, function, request, depth)
        flow = self.flows.of(key)
        for lookup in flow.lookups:
            keys = self._tokens(lookup.keys, key, request)
            known = request.reaches.get(lookup.site)
            if known is None:
                request.reaches[lookup.site] = _Reach(lookup, keys)
            else:
                known.keys |= keys
        for check in flow.checks:
            tokens = self._tokens(check, key, request)
            if tokens and tokens not in request.checks:
                request.checks.append(tokens)
        return self._tokens(flow.returns, key, request)

    def _fill(self, key: FunctionKey, function: IRFunction, request: _Request, depth: int) -> None:
        """What the dependencies of a function put into its parameters."""
        for param in function.signature if depth else ():
            if (key, param.name) in request.filled:
                continue
            for written in dependencies_of(self.index, param, key[0]):
                request.filled[(key, param.name)] = _NONE
                judged = self.guards.judge(written)
                tokens = _NONE
                for used in self._function_of(written.name, written.path):
                    tokens |= self._read(used, request, depth - 1)
                    if judged is not None:  # it can leave the caller in the request as well
                        self._guard(used, request, identity=not judged.open)
                records = frozenset(t for t in tokens if self._by_id(t, request))
                if judged is not None and not records:
                    tokens = frozenset({CALLER})
                request.filled[(key, param.name)] = records or tokens

    def _function_of(self, name: str, path: str) -> Iterable[FunctionKey]:
        entity = self.index.resolve(tuple(name.split(".")), path) if name else None
        if entity is not None and entity.kind in {"class", "instance"}:
            entity = self.index.method(entity.path, entity.name, "__call__")
        if entity is not None and entity.kind == "function":
            yield (entity.path, entity.name)

    def _view(self, route: Route, request: _Request) -> None:
        """A class view: ``get_queryset`` decides which records its lookup can find."""
        assert route.view is not None  # noqa: S101 - checked by the caller
        narrows = self.index.method(*route.view, "get_queryset")
        by: Tokens = _NONE
        if narrows is not None:
            key = (narrows.path, narrows.name)
            flow = self.flows.of(key)
            every = flow.returns.union(*(lookup.keys for lookup in flow.lookups), *flow.checks)
            by = self._tokens(every, key, request) & {CALLER, ROLE}
        own = request.route.name.rpartition(".")[2]
        if route.handler is None and own in ON_ITEM | {"get", "put", "patch", "delete", "post"}:
            where = route.location
            shows_one = own in ON_ITEM or bool(route.parameters)
            if shows_one and route.parameters:
                site: Site = ((where.path, where.start_line, where.start_col or 0),)
                ids = frozenset(Token("id", name) for name in route.parameters)
                lookup = Lookup(site, where, "get_object", frozenset())
                request.reaches[site] = _Reach(lookup, ids)
        for reach in request.reaches.values():
            if _last(reach.lookup.callee) == "get_object":
                reach.keys |= by
        if self.index.method(*route.view, "get_permissions") is not None:
            for reach in request.reaches.values():
                reach.covered = reach.covered or _last(reach.lookup.callee) == "get_object"

    # --- labels ------------------------------------------------------------------------------

    def _tokens(self, labels: Iterable[Label], key: FunctionKey, request: _Request) -> Tokens:
        found: set[Token] = set()
        for label in labels:
            if label.kind == "compared":
                found |= self._tokens(label.parts, key, request)
            elif label.kind in {"caller", "role"}:
                found.add(Token(label.kind))
            elif label.kind == "record":
                found.add(Token("record", site=label.site))
            else:
                found |= self._outside(label, key, request)
        return frozenset(found)

    def _outside(  # noqa: PLR0911 - one return per place a value can come from
        self, label: Label, key: FunctionKey, request: _Request
    ) -> Tokens:
        """What a parameter or an imported name of ``key`` holds for this request."""
        function = self.index.functions[key]
        filled = request.filled.get((key, label.name)) if label.kind == "param" else None
        carried = self._carried(label, request) if not filled else None
        if carried is not None:
            return carried
        if filled is not None:
            role = CALLER in filled and any(map(words.names_a_role, label.steps))
            return filled | {ROLE} if role else filled
        name = self._canonical(label, key, function)
        language = self.index.modules[key[0]].language
        if name is not None:
            for length in range(len(name.split(".")), 0, -1):
                known = request.written.get(".".join(name.split(".")[:length]))
                if known is not None:
                    role = CALLER in known and words.names_a_role(name)
                    return known | {ROLE} if role else known
            if self.guards.library.is_principal(language, name):
                return frozenset({CALLER, ROLE} if words.names_a_role(name) else {CALLER})
            return self._from_request(name.split("."), request)
        parameters = request.route.parameters
        if label.kind != "param":
            return _NONE
        if label.name in parameters:
            return frozenset({Token("id", label.name)})
        if label.steps and label.steps[0] in parameters and label.name == "kwargs":
            return frozenset({Token("id", label.steps[0])})
        return self._declared(label, function, request)

    def _carried(self, label: Label, request: _Request) -> Tokens | None:
        """The caller in a request that another object holds: ``session.info["request"].state``."""
        if "request" not in label.steps[:-1]:
            return None
        names = label.steps[label.steps.index("request") :]
        for length in range(len(names), 1, -1):
            known = request.written.get(".".join(names[:length]))
            if known is not None and CALLER in known:
                return known | ({ROLE} if words.names_a_role(names[-1]) else _NONE)
        return None

    def _declared(self, label: Label, function: IRFunction, request: _Request) -> Tokens:
        """A parameter the framework fills from the request or, by decorator, with the caller."""
        entry = self.entries.of(function.location.path, function)
        param = next((p for p in function.signature if p.name == label.name), None)
        for decorator in param.decorators if param is not None else ():
            named = decorator.partition("(")[0]
            if named.endswith("Param"):
                wanted = label.steps[:1] or tuple(
                    text for text in decorator.replace('"', "'").split("'")[1:2]
                )
                names = wanted or request.route.parameters
                return frozenset(Token("id", name) for name in names)
            if {"user", "auth", "principal", "caller", "session"} & set(words.words(named)):
                return frozenset({CALLER})
        last = (label.name, *label.steps)[-1]
        if entry is not None and label.name in entry.seeds and words.identifies(last):
            return frozenset({Token("weak", last)})
        return _NONE

    @staticmethod
    def _from_request(parts: list[str], request: _Request) -> Tokens:
        """``req.params.id``, ``request.args.get('id')``, ``self.kwargs['pk']``."""
        for at, part in enumerate(parts[1:], start=1):
            if part in IN_ROUTE:
                names = parts[at + 1 : at + 2] or list(request.route.parameters)
                return frozenset(Token("id", name) for name in names)
        if len(parts) > 2 and words.identifies(parts[-1]):
            return frozenset({Token("weak", parts[-1])})
        return _NONE

    def _canonical(  # noqa: PLR0911 - one return per way a function gets its request
        self, label: Label, key: FunctionKey, function: IRFunction | None
    ) -> str | None:
        """The name the catalogues use: ``request.user`` for ``r.user``, ``flask.g.user``."""
        if label.kind == "symbol":
            return ".".join((label.name, *label.steps))
        if function is None:
            return None
        if label.kind == "outer":  # a callback reads the request of the function around it
            outer = key[1].rpartition(".")[0]
            around = self.index.functions.get((key[0], outer))
            if around is None:
                return None
            kind = "param" if label.name in around.params else "outer"
            return self._canonical(replace(label, kind=kind), (key[0], outer), around)
        language = self.index.modules[key[0]].language
        if label.name == receiver_name(function, language):
            if label.steps[:1] == ("request",):
                return ".".join(label.steps)
            return ".".join(("view", *label.steps)) if label.steps[:1] == ("kwargs",) else None
        entry = self.entries.of(key[0], function)
        held = entry.objects.get(label.name) if entry is not None else None
        if held is not None:
            return ".".join((held.name, *(p for p in (held.member,) if p), *label.steps))
        family = LANGUAGE_FAMILY.get(language, language)
        names = function.params
        if family == "javascript" and names[1:2] == (label.name,) and "locals" in label.steps[:1]:
            return ".".join(("res", *label.steps))
        if family == "javascript" and label.name in {"req", "request", "ctx"}:
            return ".".join((label.name, *label.steps))
        if family == "python" and label.name == "request" and "request" in names[:2]:
            return ".".join((label.name, *label.steps))
        return None

    # --- the answer --------------------------------------------------------------------------

    @staticmethod
    def _cover(request: _Request, *, signed: bool) -> None:
        """Spread every comparison with the caller to the records and identifiers it settles.

        ``signed`` is for a handler that checks a signature itself: the link or message was made
        for its record by whoever holds the key.
        """
        settled: set[Token] = set()
        for check in request.checks:
            if CALLER in check:
                settled |= {token for token in check if token.kind in {"id", "weak", "record"}}
        for reach in request.reaches.values():
            if signed or CALLER in reach.keys:
                reach.covered = True
        changed = True
        while changed:
            changed = False
            for site, reach in request.reaches.items():
                token = Token("record", site=site)
                if not reach.covered and (token in settled or reach.keys & settled):
                    reach.covered = changed = True
                if reach.covered:
                    more = {token, *(k for k in reach.keys if k.kind in {"id", "weak"})} - settled
                    changed = changed or bool(more)
                    settled |= more

    def _inline(self, request: _Request) -> Judgement | None:
        """The guard the handler itself is: it refuses, or asks who is calling."""
        handler = request.route.handler
        if handler is None:
            return None
        refusal = self.guards.refusal(handler)
        asks = any(
            CALLER in self._tokens(check, handler, request)
            for check in self.flows.of(handler).checks
        )
        if not (refusal.turns_away or refusal.library or refusal.signature or asks):
            return None
        role = any(ROLE in check and not _about_record(check) for check in request.checks)
        return Judgement(INLINE, "verified", role=role, signature=refusal.signature)

    def _decide(self, item: Assessed, request: _Request, *, role: bool) -> None:
        open_ones: list[_Reach] = []
        about_caller = any(CALLER in check and _about_record(check) for check in request.checks)
        any_covered = about_caller or any(r.covered for r in request.reaches.values())
        for reach in request.reaches.values():
            kinds = {key.kind for key in reach.keys}
            if reach.covered:
                self._checked.add(_last(reach.lookup.callee))
            elif "id" in kinds or ("weak" in kinds and not any_covered):
                open_ones.append(reach)
        if role:
            item.ownership = "role"
        elif open_ones:
            item.ownership = "missing"
            item.missing = self._first_of_each(open_ones)
        elif any_covered:
            item.ownership = "checked"

    @staticmethod
    def _first_of_each(reaches: list[_Reach]) -> list[Uncovered]:
        """The first lookup by each identifier: one missing check is one finding."""
        found: dict[str, Uncovered] = {}
        ordered = sorted(
            reaches,
            key=lambda reach: (
                reach.lookup.location.start_line,
                reach.lookup.location.start_col or 0,
            ),
        )
        for reach in ordered:
            for key in sorted(reach.keys, key=lambda token: token.name):
                if key.kind in {"id", "weak"}:
                    found.setdefault(
                        key.name, Uncovered(reach.lookup.location, reach.lookup.callee, key.name)
                    )
        places: dict[Location, Uncovered] = {}
        for item in found.values():
            places.setdefault(item.location, item)
        return list(places.values())


def _about_record(check: Tokens) -> bool:
    return any(token.kind in {"id", "weak", "record"} for token in check)


def _last(callee: str) -> str:
    return callee.rpartition(".")[2]


__all__ = ["INLINE", "Ownership"]
