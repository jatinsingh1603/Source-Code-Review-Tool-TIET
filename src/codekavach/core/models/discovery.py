"""What discovery needs to know about the project's own functions (issue 247).

Owning epic: E23. ``ReachableFunction`` is the artefact ``taint.reachable``: the analysis writes
which functions an entry point can reach, and the privacy layer plans from it what the model may
be shown where no rule fired. A function that is not in the list is never sent for discovery.
``DiscoveryResults`` is the artefact ``discovery``: what the model suggested there.
"""

from typing import ClassVar, Literal

from pydantic import Field

from codekavach.core.models.base import DataClassification, KavachModel
from codekavach.core.models.finding import ModelDiscovery
from codekavach.core.models.location import Location

# How a function is entered from outside: the kinds of the framework catalogues.
EntryKind = Literal["http_handler", "message_consumer", "scheduled_task", "cli_entry"]


class ReachableFunction(KavachModel):
    """A function that an entry point of the project reaches, directly or through calls."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    function: str = Field(min_length=1, max_length=1024, description="Qualified name.")
    location: Location
    entry: EntryKind = Field(description="The most exposed kind of entry point that reaches it.")
    calls: int = Field(ge=0, description="Calls between that entry point and the function.")


class DiscoveryResults(KavachModel):
    """What discovery came to in one scan (artefact ``discovery``).

    The issues are unconfirmed and are never counted as findings. The figures say how much of the
    plan was carried out, so a short list cannot be read as "the rest is clean".
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    planned: int | None = Field(
        default=None, ge=0, description="Functions chosen for the model; null when it was off."
    )
    reviewed: int = Field(default=0, ge=0, description="Functions the model answered about.")
    routers_planned: int | None = Field(
        default=None,
        ge=0,
        description="Routers with an unclear route the model was to be asked about; null when that "
        "was off.",
    )
    routers_reviewed: int = Field(default=0, ge=0, description="Routers it answered about.")
    dropped: int = Field(
        default=0, ge=0, description="Issues left out because they name no line or name shown."
    )
    issues: tuple[ModelDiscovery, ...] = ()


__all__ = ["DiscoveryResults", "EntryKind", "ReachableFunction"]
