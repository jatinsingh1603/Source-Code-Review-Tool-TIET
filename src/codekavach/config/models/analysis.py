"""The ``[analysis]`` section: what the built-in analyses are told about the project (E17).

Owning epic: E17 (section conventions: E03). ``analysis.authz`` belongs to the access-control
analysis. The section is restricted: a project that could list its own routes as public could hide
that nothing guards them.
"""

from typing import Annotated

from pydantic import AfterValidator, Field

from codekavach.config.models.base import INVALID, SectionModel, StrList, restricted

MAX_PUBLIC_ROUTES = 500
MAX_ROUTE_LENGTH = 300


def _check_routes(values: list[str]) -> list[str]:
    if len(values) > MAX_PUBLIC_ROUTES:
        raise ValueError(f"{INVALID} at most {MAX_PUBLIC_ROUTES} routes can be listed")
    for value in values:
        route = value.rpartition(" ")[2]
        if not route.startswith("/") or len(value) > MAX_ROUTE_LENGTH:
            raise ValueError(
                f"{INVALID} a route starts with a slash, optionally after a method: "
                "'/rates' or 'GET /catalogue/*'"
            )
    return values


class AuthzSettings(SectionModel):
    """The access-control analysis."""

    public_routes: Annotated[StrList, AfterValidator(_check_routes)] = Field(
        default_factory=list,
        description="Routes anybody may call, such as '/rates' or 'GET /catalogue/*'.",
        json_schema_extra=restricted(),
    )


class AnalysisSettings(SectionModel):
    """What the built-in analyses are told about the project."""

    authz: AuthzSettings = Field(
        default_factory=AuthzSettings, description="Access control: routes, guards and owners."
    )
