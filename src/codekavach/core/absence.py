"""Flaws that are something missing, and the code a reader needs to see that it is missing.

Owning epic: E11. Most findings point at a line that does something wrong, and the statements that
line depends on are enough to judge it. A missing check, a missing encryption or a missing
validation has no such line: only the whole function shows that nothing was done, and what goes on
without it. A model that is shown a route without a guard, but not the call that closes the account,
answers that nothing is at risk.

``rests_on_absence`` says which findings these are. The slicer then takes the whole function, and
the evidence check does not let a dismissal stand when a part of that function was not shown. A
finding with a recorded taint path is not one of them: the path is what is wrong.

An analysis can name further places that belong to its finding. ``HANDLER`` is the function that
answers a route when the finding is reported where the route is registered; ``GUARDED`` are routes
of the same kind that do have the check, whose first lines show how the project guards a route.
"""

from collections.abc import Iterable
from typing import Final

from codekavach.core.models import Candidate, Location
from codekavach.core.models.candidate import MAX_PROPERTY_VALUE_LENGTH

ABSENCE_CWES: Final = frozenset(
    {
        # nobody asks who is calling, or what the caller may do
        *(284, 285, 287, 288, 306, 425, 566, 639, 862, 863, 1220),
        # the origin, the certificate, the signature or the freshness is not verified
        *(294, 295, 296, 297, 299, 322, 345, 346, 347, 352, 353, 354, 494, 940),
        # the data, the channel or the cookie is not protected, or the randomness is missing
        *(311, 312, 313, 314, 315, 316, 317, 318, 319, 325, 329, 522, 523, 614, 1004, 1204, 1275),
        # an input, a file, a parser or a set of fields is not limited
        *(20, 129, 434, 602, 611, 776, 915, 1284, 1285, 1286, 1287, 1288, 1289),
        # a result is not checked, or something is not limited, ended or recorded
        *(252, 253, 307, 367, 384, 400, 401, 416, 476, 613, 770, 772, 775, 778, 799),
    }
)
"""CWE numbers of weaknesses that are the lack of something, or show only in what comes later."""

HANDLER: Final = "authz.handler"
GUARDED: Final = "authz.guarded"
MAX_GUARDED: Final = 3


def rests_on_absence(candidate: Candidate) -> bool:
    """Whether the finding says that something is missing, so that a part can not show it."""
    return candidate.taint_path is None and not ABSENCE_CWES.isdisjoint(candidate.cwe)


def places_of(handler: Location | None, guarded: Iterable[Location]) -> tuple[tuple[str, str], ...]:
    """The candidate properties that name these places."""
    named = [] if handler is None else [(HANDLER, handler)]
    named += [(f"{GUARDED}.{n}", where) for n, where in enumerate(guarded, 1) if n <= MAX_GUARDED]
    written = ((name, f"{where.path}:{where.start_line}") for name, where in named)
    return tuple((name, text) for name, text in written if len(text) <= MAX_PROPERTY_VALUE_LENGTH)


def handler_of(candidate: Candidate) -> Location | None:
    """The first line of the function that answers the route, when the finding names one."""
    return next(iter(_places(candidate, HANDLER)), None)


def guarded_of(candidate: Candidate) -> tuple[Location, ...]:
    """The first lines of routes that do have the check this finding misses."""
    return tuple(_places(candidate, GUARDED))


def _places(candidate: Candidate, name: str) -> Iterable[Location]:
    for key, value in candidate.properties:
        path, _, line = value.rpartition(":")
        if (key == name or key.startswith(f"{name}.")) and path and line.isdecimal():
            yield Location(path=path, start_line=int(line), end_line=int(line))


__all__ = [
    "ABSENCE_CWES",
    "guarded_of",
    "handler_of",
    "places_of",
    "rests_on_absence",
]
