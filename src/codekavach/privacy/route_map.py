"""Router groups whose routes the analysis could not settle, as a table of stand-ins (E17, E23).

Owning epic: E17. With the ``authz`` task on, the model may be asked about the routes for which the
access-control analysis found no guard it could verify. It is shown one router group per request,
and never a route text, a name or a line of code: each row says ``route_3``, the HTTP method,
``handler_2``, the kind and state of each guard candidate (``guard_1:dependency:never_refuses``),
whether the route names a record and whether an owner check was found. Every word of the table is
of the closed vocabulary below, so it meets level L4, and no mapping goes to the vault: the table's
own record (``AskedRoutes``) says which route a stand-in was, and stays on this computer.

* A group is left out as a whole when policy keeps any file its rows were read from at L0 or marks
  it never-send, or when the file may not be sliced (vendored, generated or minified).
* No column is called a token: the egress guard rightly takes a value after that word for a secret.
* The finished text is checked against the grammar of the table; what does not fit is not sent.
* In a change scan only a route is asked about that was read from a file the change touches.
* Groups are ranked by what is open in them, never by their names.
"""

import json
import re
from collections import defaultdict
from collections.abc import Callable, Collection, Sequence
from typing import Final, get_args

from codekavach.core.models.access import AccessMap, AskedRoutes, Endpoint, GuardKind
from codekavach.core.models.enums import PrivacyLevel
from codekavach.core.models.ids import new_candidate_id
from codekavach.core.models.payload import PayloadFacts, SanitisedPayload
from codekavach.core.models.text import SanitisedText

RULE: Final = "authz.route_map"
STRATEGY: Final = "route_map"
CWES: Final = (862, 639)
MAX_ROWS: Final = 40  # most routes of one table; the rest of a longer group is not asked about
UNCLEAR: Final = frozenset({"unguarded", "unverified"})
"""The states of a route the model may be asked about: no guard that turns callers away is known."""
FRAMEWORKS: Final = frozenset(
    {"aiohttp", "django", "express", "fastapi", "flask", "koa", "nestjs", "node"}
)
METHODS: Final = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ANY")
_OWNER_CHECK: Final = {
    "checked": "found", "role": "found", "missing": "not_found", "not_applicable": "no_record",
}  # fmt: skip

_COUNT: Final = r"[0-9]{1,6}"
_HEAD: Final = re.compile(
    rf'\{{"framework":"(?:{"|".join(sorted(FRAMEWORKS))}|other)","routes":{_COUNT},'
    rf'"with_verified_guard":{_COUNT},"public":{_COUNT},"shown":{_COUNT}\}}'
)
_GUARD: Final = (
    rf'"guard_{_COUNT}:(?:{"|".join(get_args(GuardKind))}):(?:never_refuses|code_not_in_project)"'
)
_ROW: Final = re.compile(
    rf'\{{"route":"route_{_COUNT}","method":"(?:{"|".join(METHODS)})",'
    rf'"handler":"handler_{_COUNT}","guards":\[(?:{_GUARD}(?:,{_GUARD})*+)?\],'
    rf'"resource_param":(?:null|"param_{_COUNT}"),"owner_check":"(?:found|not_found|no_record)",'
    rf'"cited_lines":\[{_COUNT}\]\}}'
)

CLOSED_WORDS: Final = frozenset(
    word.strip("_") for word in re.findall(r"[a-z_]{3,}", (_HEAD.pattern + _ROW.pattern).lower())
)
"""Every word of the table, in lower case; a stand-in (``route_3``) counts without its number."""


class RouteMapError(ValueError):
    """The table does not have its closed shape; nothing is built or sent."""


def plan_route_maps(
    access: AccessMap,
    *,
    limit: int,
    allowed: Callable[[Sequence[str]], bool],
    changed: Collection[str] | None = None,
) -> list[AskedRoutes]:
    """At most ``limit`` router groups with routes that are unclear, the most exposed first.

    ``allowed`` answers for every file a group was read from, together. ``changed`` are the files a
    change touches; with it, only the unclear routes that were read from one of them count.
    """
    groups: dict[str, list[Endpoint]] = defaultdict(list)
    for endpoint in access.endpoints:
        groups[endpoint.group].append(endpoint)
    found: list[tuple[tuple[int, int], AskedRoutes]] = []
    for members in groups.values():
        unclear = [
            item
            for item in members
            if item.protection in UNCLEAR
            and (changed is None or any(path in changed for path in item.files))
        ]
        files = sorted({path for item in members for path in item.files})
        if not unclear or not files or not allowed(files):
            continue
        asked = AskedRoutes(
            candidate_id=new_candidate_id(),
            files=tuple(files),
            routes=len(members),
            guarded=sum(item.protection == "guarded" for item in members),
            public=sum(item.protection in {"public", "open"} for item in members),
            endpoints=tuple(unclear[:MAX_ROWS]),
        )
        writing = sum(item.changes_state for item in unclear)
        found.append(((-writing, -len(unclear)), asked))
    found.sort(key=lambda pair: pair[0])  # stable: ties stay in the order of the map
    return [asked for _, asked in found[: max(0, limit)]]


def route_token(position: int) -> str:
    """The stand-in of the route at ``position`` of ``AskedRoutes.endpoints``."""
    return f"route_{position + 1}"


def route_map_payload(asked: AskedRoutes) -> SanitisedPayload:
    """The table of ``asked``: a line about the group, then one line for each route.

    Raises:
        RouteMapError: a line has another shape than the grammar allows.
    """
    lines = _lines(asked)
    if not _HEAD.fullmatch(lines[0]) or not all(map(_ROW.fullmatch, lines[1:])):
        raise RouteMapError("route_map_shape")
    return SanitisedPayload.build(
        candidate_id=asked.candidate_id,
        slice_id=None,
        text=SanitisedText("\n".join(lines) + "\n"),
        level=PrivacyLevel.L4,
        facts=PayloadFacts(rule=RULE, cwe=CWES, strategy=STRATEGY),
    )


def _lines(asked: AskedRoutes) -> list[str]:
    numbers: dict[tuple[str, str], int] = {}
    counts: dict[str, int] = defaultdict(int)

    def stand_in(kind: str, name: str) -> str:
        """``handler_2``: the same number for the same name within one table."""
        if (kind, name) not in numbers:
            counts[kind] += 1
            numbers[kind, name] = counts[kind]
        return f"{kind}_{numbers[kind, name]}"

    frameworks = {item.framework for item in asked.endpoints}
    known = len(frameworks) == 1 and frameworks <= FRAMEWORKS
    lines = [
        _json(
            framework=next(iter(frameworks)) if known else "other",
            routes=asked.routes,
            with_verified_guard=asked.guarded,
            public=asked.public,
            shown=len(asked.endpoints),
        )
    ]
    for position, item in enumerate(asked.endpoints):
        guards = [
            f"{stand_in('guard', guard.name)}:{guard.kind}:"
            f"{'never_refuses' if guard.seen else 'code_not_in_project'}"
            for guard in item.guards
        ]
        lines.append(
            _json(
                route=route_token(position),
                method=item.method if item.method in METHODS else "ANY",
                handler=stand_in("handler", item.handler),
                guards=guards[:8],
                resource_param=stand_in("param", item.parameters[0]) if item.parameters else None,
                owner_check=_OWNER_CHECK[item.ownership],
                cited_lines=[position + 2],
            )
        )
    return lines


def _json(**fields: object) -> str:
    return json.dumps(fields, separators=(",", ":"))


__all__ = [
    "CWES",
    "MAX_ROWS",
    "RULE",
    "STRATEGY",
    "UNCLEAR",
    "RouteMapError",
    "plan_route_maps",
    "route_map_payload",
    "route_token",
]
