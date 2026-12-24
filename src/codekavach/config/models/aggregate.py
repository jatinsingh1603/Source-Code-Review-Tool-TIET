"""The ``[aggregate]`` and ``[secrets]`` sections: baselines, suppressions, history (#236, #240).

Owning epic: E03 (section conventions); consumed by ``codekavach.analysis.aggregate`` and
``codekavach.analysis.secrets`` and by the ``baseline``, ``suppress``, ``secrets`` and ``diff``
commands. Both file settings are paths relative to the project root.
"""

from typing import Annotated

from pydantic import Field, field_validator

from codekavach.config.models.base import INVALID, SectionModel, bounds, in_range


def _relative(key: str, value: str) -> str:
    if not value or len(value) > 256 or "\x00" in value:
        raise ValueError(f"{INVALID} {key} must be 1 to 256 characters")
    normal = value.replace("\\", "/")
    if (
        normal.startswith("/")
        or (len(normal) > 1 and normal[1] == ":")
        or ".." in normal.split("/")
    ):
        raise ValueError(f"{INVALID} {key} must be a path inside the project root")
    return normal


class AggregateSettings(SectionModel):
    """Where the accepted-findings baseline and the suppression rules live, and what they may do.

    A project file that nobody trusted may not set any of it (``config.trust``), because the
    project is what is being reviewed. The organisation policy can switch the four limits on for
    every run (section ``findings`` of the policy).
    """

    baseline_file: str = Field(
        default=".codekavach/baseline.json",
        description=(
            "Baseline of accepted findings, relative to the project root; findings in it are "
            "known and are not reviewed again."
        ),
    )
    suppressions_file: str = Field(
        default=".codekavach/suppressions.yaml",
        description=(
            "Suppression rules, relative to the project root; every rule needs a justification."
        ),
    )
    forbid_wildcard_suppression: bool = Field(
        default=False,
        description=(
            "Do not honour a suppression whose rule is a pattern (`*`, `python.*`) or an inline "
            "marker that names no rule."
        ),
    )
    forbid_inline_suppression: bool = Field(
        default=False,
        description="Do not honour `codekavach:ignore` markers inside the code.",
    )
    max_suppression_days: (
        Annotated[int, in_range(1, 3650, "aggregate.max_suppression_days")] | None
    ) = Field(
        default=None,
        description=(
            "Longest time from today a suppression may still last; one that ends later, or never, "
            "is not honoured. Unset means no limit."
        ),
        json_schema_extra=bounds(1, 3650),
    )
    forbid_project_baseline: bool = Field(
        default=False,
        description=(
            "Do not honour the baseline file of the project; the one an operator names with "
            "CODEKAVACH_BASELINE still counts."
        ),
    )

    @field_validator("baseline_file")
    @classmethod
    def _check_baseline(cls, value: str) -> str:
        return _relative("aggregate.baseline_file", value)

    @field_validator("suppressions_file")
    @classmethod
    def _check_suppressions(cls, value: str) -> str:
        return _relative("aggregate.suppressions_file", value)


class SecretsSettings(SectionModel):
    """Options of the secret scan beyond the working tree."""

    history: bool = Field(
        default=False,
        description="Also scan the added lines of past commits for credentials that were removed.",
    )
    history_max_commits: Annotated[int, in_range(1, 5000, "secrets.history_max_commits")] = Field(
        default=200,
        description="Most recent commits the history scan reads.",
        json_schema_extra=bounds(1, 5000),
    )
