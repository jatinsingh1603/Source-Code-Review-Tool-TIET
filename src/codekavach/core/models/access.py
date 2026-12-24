"""The access-control map: which routes the project answers and who may call them (E17).

Owning epic: E17. ``AccessMap`` is the artefact ``authz.map``. The analysis writes it, the report
and the dashboard show it. It holds route texts and the names of handlers and guards as the project
writes them, so it is raw client data: it stays on this computer, no integration gets it and no
model is ever shown it.
"""

from typing import ClassVar, Literal

from pydantic import Field

from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.location import Location

GuardKind = Literal[
    "decorator", "dependency", "middleware", "router", "application", "class", "inline"
]
"""Where a guard is written: on the handler, on its router, on the application or in the body."""
GuardStatus = Literal["verified", "library", "unverified"]
"""``verified``: code of the project that turns a request away; ``library``: a catalogued guard;
``unverified``: only its name says that it is one."""
Protection = Literal["guarded", "unverified", "public", "open", "unguarded"]
"""``public``: a route anyone may call, such as a sign-in; ``open``: declared open by the code."""
OwnershipState = Literal["checked", "missing", "role", "not_applicable"]
"""``role``: the caller needs a role, so the record may be anybody's; ``not_applicable``: no record
is looked up by an identifier of the request, or anyone may call the route."""


class RouteGuard(KavachModel):
    """Something that runs before a handler, or in it, and can turn the request away."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    name: str = Field(min_length=1, max_length=512)
    kind: GuardKind
    status: GuardStatus
    role: bool = Field(default=False, description="Asks for a role or permission as well.")


class Endpoint(KavachModel):
    """One route: how it is called, what answers it and what stands in front of it."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    method: str = Field(max_length=16, description="HTTP method, or ANY.")
    path: str = Field(max_length=2048, description="Route text with the prefix of its router.")
    handler: str = Field(max_length=1024)
    location: Location
    framework: str = Field(max_length=64)
    group: str = Field(max_length=2048, description="The router, class or file it is one of.")
    guards: tuple[RouteGuard, ...] = Field(default=(), max_length=32)
    parameters: tuple[str, ...] = Field(default=(), max_length=32)
    changes_state: bool = False
    protection: Protection
    ownership: OwnershipState = "not_applicable"
    note: str = Field(default="", max_length=200, description="Why the route may be public.")


class AccessMap(KavachModel):
    """Every route found, in order of file and line, and how many did not fit."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    endpoints: tuple[Endpoint, ...] = ()
    omitted: int = Field(default=0, ge=0, description="Routes left out because of the size cap.")


__all__ = [
    "AccessMap",
    "Endpoint",
    "GuardKind",
    "GuardStatus",
    "OwnershipState",
    "Protection",
    "RouteGuard",
]
