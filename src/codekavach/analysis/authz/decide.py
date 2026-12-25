"""From the routes and their guards to the access-control map and the findings (E17).

Owning epic: E17. ``analyse`` puts the parts together: the routes of the project (``extract.py``),
what stands in front of each (``guards.py``), who may see the record it names (``ownership.py``).
The rules are:

* ``authz.unguarded_sibling``: at least two thirds of three or more routes of one group are guarded
  and this one is not. One that only reads and names no record is a point to look at;
* ``authz.unguarded_state_change``: a route that changes something is not guarded. Where nothing in
  the project is guarded it is a point to look at, since the check may be in front of the service;
* ``authz.unguarded_admin_route``: a route that only reads, whose text says that it is for
  administrators, is not guarded;
* ``authz.object_without_owner_check``: a record is looked up by an identifier of the request and
  nothing compares it with the caller;
* ``authz.unverified_guard``: something is named like a guard and cannot be seen to refuse. It is
  reported once, however many routes rely on it.

A route is never reported by two of the first four rules: without a guard there is no caller to
compare anything with.
"""

from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Final

from codekavach.analysis.authz.asked import Asked
from codekavach.analysis.authz.extract import Extractor
from codekavach.analysis.authz.flow import Flows
from codekavach.analysis.authz.guards import Guards, LibraryGuards
from codekavach.analysis.authz.model import (
    ANY_METHOD,
    SAFE_METHODS,
    Applied,
    Assessed,
    Judgement,
    Route,
)
from codekavach.analysis.authz.ownership import Ownership
from codekavach.analysis.authz.values import Values
from codekavach.analysis.rules.pack import Catalogue
from codekavach.analysis.rules.routes import for_administrators, listed, public_reason
from codekavach.analysis.taint.frameworks import EntryPoints
from codekavach.analysis.taint.ir import Call
from codekavach.analysis.taint.load import LoadedProject
from codekavach.analysis.taint.project import FunctionKey, ProjectIndex, names_in
from codekavach.core.absence import MAX_GUARDED
from codekavach.core.models import Confidence, Location, Severity
from codekavach.core.models.access import AccessMap, Endpoint, RouteGuard
from codekavach.core.models.enums import CandidateKind

SIBLING: Final = "authz.unguarded_sibling"
STATE_CHANGE: Final = "authz.unguarded_state_change"
ADMIN_ROUTE: Final = "authz.unguarded_admin_route"
NO_OWNER_CHECK: Final = "authz.object_without_owner_check"
UNVERIFIED: Final = "authz.unverified_guard"
RULES: Final = (SIBLING, STATE_CHANGE, ADMIN_ROUTE, NO_OWNER_CHECK, UNVERIFIED)
UNGUARDED: Final = frozenset({SIBLING, STATE_CHANGE, ADMIN_ROUTE})
TOO_LATE: Final = (
    "A check is written above the line that registers the route, so it wraps a function that no "
    "request reaches; move it below that line."
)
MIN_GROUP: Final = 3
MAX_ENDPOINTS: Final = 5_000
MAX_GUARDS: Final = 32


@dataclass(frozen=True, slots=True)
class Issue:
    """One finding of the analysis. The message quotes nothing from the code."""

    rule: str
    cwe: int
    severity: Severity
    confidence: Confidence
    kind: CandidateKind
    location: Location
    message: str
    handler: FunctionKey | None = None  # what answers the route
    guarded: tuple[Location, ...] = ()  # routes of the same kind that do have the check
    declared: frozenset[str] = frozenset()  # team decisions about a guard every request passes


def assess(
    project: LoadedProject, catalogues: tuple[Catalogue, ...], public_routes: Sequence[str] = ()
) -> list[Assessed]:
    """Every route of the project with its guards, its protection and its owner check."""
    index = project.index
    bindings = project.bindings(catalogues)
    library = LibraryGuards(catalogues)
    values = Values(index)

    def is_principal(path: str, symbol: str) -> bool:
        return library.is_principal(index.modules[path].language, symbol)

    def proves_the_caller(path: str, symbol: str) -> bool:
        return library.type_of(index.modules[path].language, [symbol]) == "identity"

    flows = Flows(values, bindings.__getitem__, is_principal, proves_the_caller)
    guards = Guards(flows, library)
    entries = EntryPoints(catalogues, index, index.packages())
    ownership = Ownership(flows, entries, guards)
    found: list[Assessed] = []
    for route in Extractor(values, entries).routes():
        item = Assessed(route)
        for applied in route.applied:
            asked = _asked(route, applied)
            judged = guards.judge_for(applied.written, asked)
            if judged is None and route.method in SAFE_METHODS - {ANY_METHOD}:
                writes = guards.judge_for(applied.written, replace(asked, method="POST"))
                item.reads_free = item.reads_free or (writes is not None and not writes.open)
            if judged is not None and (applied.kind, judged) not in item.guards:
                item.guards.append((applied.kind, judged))
        item.too_late = any(
            judged is not None and judged.status != "unverified" and not judged.open
            for judged in (guards.judge(applied.written) for applied in route.too_late)
        )
        inline = ownership.assess(item)
        if inline is not None:
            item.guards.append(("inline", inline))
        _protect(item, public_routes)
        found.append(item)
    ownership.settle(found)
    return found


def _asked(route: Route, applied: Applied) -> Asked:
    """The request as a guard sees it. A handler with a name of its own choice has none here."""
    known = route.view is None and route.framework == "flask" and "." not in route.name
    return Asked(route.method, route.text, applied.below, route.name if known else "")


def _protect(item: Assessed, public_routes: Sequence[str]) -> None:
    route = item.route
    real = [judged for _, judged in item.guards if not judged.open]
    declared_open = any(judged.open for _, judged in item.guards)
    reason = public_reason(route.text, changes_state=route.changes_state)
    if listed(route.method, route.text, public_routes):
        item.protection, item.note = "public", "listed by the operator"
    elif declared_open:
        item.protection, item.note = "open", "declared open in the code"
    elif any(judged.status != "unverified" for judged in real):
        item.protection = "guarded"
    elif reason is not None:
        item.protection, item.note = "public", reason
    elif real:
        item.protection = "unverified"
    elif item.reads_free and not for_administrators(route.text):
        item.protection, item.note = "open", "a guard lets requests that only read pass"
    if item.protection in {"public", "open"}:
        item.ownership, item.missing = "not_applicable", []


def issues_of(found: Sequence[Assessed]) -> list[Issue]:
    """The findings, at most one for each place and rule, in order of file and line."""
    knows_callers = any(judged for item in found for _, judged in item.guards)
    issues = [*_unguarded(found, knows_callers=knows_callers), *_unverified(found)]
    without = {issue.location for issue in issues if issue.rule in UNGUARDED}
    for item in found:
        if item.route.location not in without:
            issues += _ownerless(item)
    unique: dict[tuple[str, Location], Issue] = {}
    for issue in issues:
        unique.setdefault((issue.rule, issue.location), issue)
    return sorted(unique.values(), key=lambda i: (i.location.path, i.location.start_line, i.rule))


def _unguarded(found: Sequence[Assessed], *, knows_callers: bool) -> list[Issue]:
    groups: dict[str, list[Assessed]] = defaultdict(list)
    for item in found:
        rest = not item.route.text.strip("/*") and not item.route.changes_state
        if rest and "*" in item.route.text:  # the page for an address that no route has
            continue
        if item.protection in {"guarded", "unverified", "unguarded"}:
            groups[item.route.group].append(item)
    issues: list[Issue] = []
    for group in groups.values():
        guarded = sum(item.protection != "unguarded" for item in group)
        exception = len(group) >= MIN_GROUP and 3 * guarded >= 2 * len(group)
        for item in group:
            if item.protection != "unguarded":
                continue
            if exception:
                matters = item.route.changes_state or bool(item.route.parameters)
                issues.append(
                    Issue(
                        SIBLING,
                        862,
                        Severity.HIGH if matters else Severity.MEDIUM,
                        Confidence.HIGH if matters else Confidence.LOW,
                        CandidateKind.VULNERABILITY if matters else CandidateKind.HOTSPOT,
                        item.route.location,
                        "Nothing checks who is calling this route, although most routes registered "
                        "with it have such a check.",
                    )
                )
            elif item.route.changes_state:
                issues.append(
                    Issue(
                        STATE_CHANGE,
                        862,
                        Severity.HIGH if knows_callers else Severity.LOW,
                        Confidence.MEDIUM if knows_callers else Confidence.LOW,
                        CandidateKind.VULNERABILITY if knows_callers else CandidateKind.HOTSPOT,
                        item.route.location,
                        "This route changes something and nothing checks who is calling."
                        if knows_callers
                        else "This route changes something and nothing checks who is calling. No "
                        "route of the project has such a check, so confirm that one is made in "
                        "front of the service.",
                    )
                )
            elif for_administrators(item.route.text):
                issues.append(
                    Issue(
                        ADMIN_ROUTE,
                        862,
                        Severity.MEDIUM if knows_callers else Severity.LOW,
                        Confidence.MEDIUM if knows_callers else Confidence.LOW,
                        CandidateKind.VULNERABILITY if knows_callers else CandidateKind.HOTSPOT,
                        item.route.location,
                        "The address of this route says that it is for administrators, and nothing "
                        "checks who is calling.",
                    )
                )
    routes = {item.route.location: item.route for item in reversed(found)}
    too_late = {item.route.location for item in found if item.too_late}
    return [
        replace(
            issue,
            message=f"{issue.message} {TOO_LATE}" if issue.location in too_late else issue.message,
            handler=routes[issue.location].handler,
            guarded=_examples(found, routes[issue.location]),
        )
        for issue in issues
    ]


def with_declared(
    issues: Sequence[Issue],
    found: Sequence[Assessed],
    index: ProjectIndex,
    declared: Mapping[FunctionKey, frozenset[str]],
) -> list[Issue]:
    """``issues`` with the decisions about a function that stands before each of their routes.

    The route stays reported: a person said that the function is a guard, and its code does not
    show it. A handler that answers several routes carries a decision only when all of them do.
    """
    if not declared:
        return list(issues)
    before: dict[FunctionKey, frozenset[str]] = {}
    for item in found:
        handler = item.route.handler
        if handler is not None:
            ids = _declared_before(item, index, declared)
            before[handler] = before.get(handler, ids) & ids
    own = {
        function.location: ids
        for key, ids in declared.items()
        if (function := index.functions.get(key)) is not None
    }
    return [
        replace(
            issue,
            declared=own.get(issue.location, frozenset())
            if issue.rule == UNVERIFIED
            else before.get(issue.handler, frozenset())
            if issue.handler is not None
            else frozenset(),
        )
        for issue in issues
    ]


def _declared_before(
    item: Assessed, index: ProjectIndex, declared: Mapping[FunctionKey, frozenset[str]]
) -> frozenset[str]:
    """The decisions about what is written before the handler or runs at its start."""
    ids: frozenset[str] = frozenset()
    waiting = [applied.written for applied in item.route.applied]
    while waiting:
        written = waiting.pop()
        if written.optional:  # it is told to let a request without credentials pass
            continue
        waiting += written.inner
        parts = names_in(written.name) if written.name else None
        entity = index.resolve(parts, written.path, written.function) if parts else None
        if entity is not None:
            ids |= declared.get((entity.path, entity.name), frozenset())
    handler = item.route.handler
    function = index.functions.get(handler) if handler is not None else None
    if handler is not None and function is not None and function.blocks:
        # Only the first block runs for every request: a later call may be in one branch.
        for call in (s for s in function.blocks[0].stmts if isinstance(s, Call)):
            targets = index.targets(call, handler[0], function)
            if targets.complete and targets.found:
                ids |= frozenset.intersection(
                    *(declared.get(target.key, frozenset()) for target in targets.found)
                )
    return ids


def _examples(found: Sequence[Assessed], route: Route) -> tuple[Location, ...]:
    """The guarded routes nearest to ``route``: of its file, and before others of its group."""
    near = [
        (item.route.group != route.group, abs(place.start_line - route.location.start_line), place)
        for item in found
        if item.protection == "guarded"
        and (place := item.route.location).path == route.location.path
    ]
    ordered = sorted(near, key=lambda each: (each[0], each[1], each[2].start_line))
    return tuple(dict.fromkeys(place for _, _, place in ordered))[:MAX_GUARDED]


def _ownerless(item: Assessed) -> list[Issue]:
    if item.ownership != "missing":
        return []
    guarded = item.protection != "unguarded"
    message = (
        "A record is looked up by an identifier from the request, and nothing compares its owner "
        "with the caller."
    )
    return [
        Issue(
            NO_OWNER_CHECK,
            639,
            Severity.HIGH if guarded else Severity.LOW,
            (Confidence.HIGH if missing.elsewhere else Confidence.MEDIUM)
            if guarded
            else Confidence.LOW,
            CandidateKind.VULNERABILITY if guarded else CandidateKind.HOTSPOT,
            missing.location,
            message if guarded else f"{message} The route has no check of the caller either.",
            handler=item.route.handler,
        )
        for missing in item.missing
    ]


def _unverified(found: Sequence[Assessed]) -> list[Issue]:
    issues: list[Issue] = []
    seen: set[tuple[str, Location | None]] = set()
    for item in found:
        for _, judged in item.guards:
            if judged.status != "unverified" or judged.open:
                continue
            if (judged.name, judged.location) in seen:
                continue
            seen.add((judged.name, judged.location))
            of_project = judged.location is not None and judged.location != item.route.location
            issues.append(
                Issue(
                    UNVERIFIED,
                    862,
                    Severity.MEDIUM if of_project else Severity.LOW,
                    Confidence.MEDIUM if of_project else Confidence.LOW,
                    CandidateKind.HOTSPOT,
                    judged.location or item.route.location,
                    "This is named like an access check, and its code never turns a request away."
                    if judged.seen
                    else "Routes rely on this access check, and its code is not in the project: "
                    "confirm that it turns requests away.",
                )
            )
    return issues


def map_of(found: Sequence[Assessed]) -> AccessMap:
    """What is kept and shown of the routes."""
    return AccessMap(
        endpoints=tuple(_endpoint(item) for item in found[:MAX_ENDPOINTS]),
        omitted=max(0, len(found) - MAX_ENDPOINTS),
    )


def _endpoint(item: Assessed) -> Endpoint:
    route = item.route
    guards = [
        RouteGuard(
            name=judged.name[:512],
            kind=kind,
            status=judged.status,
            role=judged.role,
            seen=judged.seen or bool(judged.functions),
        )
        for kind, judged in item.guards
        if not judged.open
    ]
    return Endpoint(
        method=route.method[:16],
        path=route.text,
        handler=route.name[:1024],
        location=route.location,
        framework=route.framework,
        group=route.group[:2048],
        guards=tuple(dict.fromkeys(guards))[:MAX_GUARDS],
        parameters=route.parameters[:32],
        changes_state=route.changes_state,
        protection=item.protection,
        ownership=item.ownership,
        note=item.note,
        files=_files(item),
    )


def _files(item: Assessed) -> tuple[str, ...]:
    """Every file the row was read from, so that policy can speak for all of them.

    That includes where a guard is put in front of the router, which can be a file of its own, and
    the service in which the record is looked up.
    """
    found = {item.route.location.path, *item.read_from}
    found |= {applied.written.path for applied in item.route.applied}
    if item.route.handler is not None:
        found.add(item.route.handler[0])
    for _, judged in item.guards:
        found |= {path for path, _ in judged.functions}
        if judged.location is not None:
            found.add(judged.location.path)
    return tuple(sorted(found))


__all__ = [
    "ADMIN_ROUTE",
    "NO_OWNER_CHECK",
    "RULES",
    "SIBLING",
    "STATE_CHANGE",
    "UNVERIFIED",
    "Issue",
    "Judgement",
    "assess",
    "issues_of",
    "map_of",
    "with_declared",
]
