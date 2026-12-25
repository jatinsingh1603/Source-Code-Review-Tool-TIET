"""The working types of the access-control analysis: a route while it is being resolved (E17).

Owning epic: E17. What is stored and shown is ``core.models.access``; these types also hold the
places in the lowered code that the guards and the ownership check are read from.
"""

from dataclasses import dataclass, field
from typing import Final

from codekavach.analysis.taint.ir import Call, IRFunction
from codekavach.analysis.taint.project import FunctionKey, Parts
from codekavach.core.models import Location
from codekavach.core.models.access import GuardKind, GuardStatus, OwnershipState, Protection

ANY_METHOD: Final = "ANY"
SAFE_METHODS: Final = frozenset({"GET", "HEAD", "OPTIONS", "TRACE", "WS", ANY_METHOD})
"""Methods that by the HTTP standard change nothing. ``ANY`` is a route that does not say."""


@dataclass(frozen=True, slots=True)
class Origin:
    """Where a value of the project comes from: a variable of a function, and the call that made it.

    ``rest`` are the members taken from that value. Two names with the same origin are one object,
    in whatever file they are used.
    """

    path: str
    function: str
    name: str
    rest: Parts = ()
    call: Call | None = field(default=None, compare=False)


@dataclass(frozen=True, slots=True)
class Written:
    """A name, a call or an inline function as it stands where a guard can stand.

    ``path`` and ``function`` are where it is written, which is what its names are resolved from.
    ``inner`` are the names and functions among its arguments, ``literals`` the texts among them,
    and ``exempt`` the route texts a middleware is told to leave alone.
    """

    name: str
    path: str
    function: IRFunction
    called: bool = False
    literals: tuple[str, ...] = ()
    inner: tuple["Written", ...] = ()
    inline: str = ""
    exempt: tuple[str, ...] = ()
    location: Location | None = None
    optional: bool = False  # told to let a request without credentials pass


@dataclass(frozen=True, slots=True)
class Applied:
    """A guard candidate with the kind of place it is written in.

    ``below`` is the route text without what a middleware is mounted on: ``app.use('/api', auth)``
    leaves ``/orders`` in the path that ``auth`` reads.
    """

    kind: GuardKind
    written: Written
    below: str = ""


@dataclass(frozen=True, slots=True)
class Judgement:
    """What a guard candidate turned out to be.

    ``open`` marks a declaration that the route needs no guard. ``functions`` are the functions of
    the project it runs, whose own checks count for the route.
    """

    name: str
    status: GuardStatus
    role: bool = False
    signature: bool = False
    open: bool = False
    functions: tuple[FunctionKey, ...] = ()
    location: Location | None = None
    seen: bool = False  # its code is in the project


@dataclass(slots=True)
class Route:
    """One route found in the code, before anything is decided about it."""

    method: str
    text: str
    framework: str
    group: str
    location: Location
    name: str
    handler: FunctionKey | None = None
    view: FunctionKey | None = None  # the class, when methods of a class answer the route
    applied: list[Applied] = field(default_factory=list)
    too_late: list[Applied] = field(default_factory=list)  # written where they do not run
    changes_state: bool = False
    parameters: tuple[str, ...] = ()


@dataclass(slots=True)
class Assessed:
    """A route with its guards and the answer to both questions: who may call it, and for whom."""

    route: Route
    guards: list[tuple[GuardKind, Judgement]] = field(default_factory=list)
    protection: Protection = "unguarded"
    note: str = ""
    ownership: OwnershipState = "not_applicable"
    missing: list["Uncovered"] = field(default_factory=list)
    read_from: set[str] = field(default_factory=set)  # files with a lookup or a check of its own
    reads_free: bool = False  # a guard lets it pass because it only reads
    too_late: bool = False  # a guard is written where it does not run for the route


@dataclass(frozen=True, slots=True)
class Uncovered:
    """A lookup by an identifier of the request whose result nobody compares with the caller."""

    location: Location
    callee: str
    identifier: str
    elsewhere: bool = False  # another route of the project does check the owner of this record


__all__ = [
    "ANY_METHOD",
    "SAFE_METHODS",
    "Applied",
    "Assessed",
    "Judgement",
    "Origin",
    "Route",
    "Uncovered",
    "Written",
]
