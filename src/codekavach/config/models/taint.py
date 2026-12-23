"""The ``[taint]`` section: limits of the taint engine's lowering (E17-01).

Owning epic: E17 (section conventions: E03); consumed by ``codekavach.analysis.taint``.

Every limit bounds one pathological-input risk of the intermediate representation: an access path
that grows without end, a generated function with hundreds of thousands of statements, a control
flow graph too large for the dataflow pass, and a lowering that does not return.

The section is restricted: each limit, set low enough, makes flows disappear, so a scanned project
that is not trusted must not be able to set one and hide its own flaws (E17-03).
"""

from typing import Annotated, Literal

from pydantic import Field

from codekavach.config.models.base import (
    SectionModel,
    bounds,
    float_in_range,
    in_range,
    restricted,
    volatile,
)

MIN_TIMEOUT_SECONDS = 0.1
MAX_TIMEOUT_SECONDS = 300.0


class TaintSettings(SectionModel):
    """Resource limits and diagnostics of the taint engine."""

    max_access_path: Annotated[int, in_range(1, 16, "taint.max_access_path")] = Field(
        default=3,
        description="Longest attribute or index path tracked as one place; longer paths are cut.",
        json_schema_extra=bounds(1, 16) | restricted(),
    )
    max_function_nodes: Annotated[int, in_range(100, 5_000_000, "taint.max_function_nodes")] = (
        Field(
            default=20_000,
            description="Most intermediate nodes in one function; larger functions are skipped.",
            json_schema_extra=bounds(100, 5_000_000) | restricted(),
        )
    )
    max_blocks: Annotated[int, in_range(10, 1_000_000, "taint.max_blocks")] = Field(
        default=5_000,
        description="Largest number of basic blocks in one function; larger ones are skipped.",
        json_schema_extra=bounds(10, 1_000_000) | restricted(),
    )
    timeout_seconds: Annotated[
        float, float_in_range(MIN_TIMEOUT_SECONDS, MAX_TIMEOUT_SECONDS, "taint.timeout_seconds")
    ] = Field(
        default=10.0,
        description="Time limit for lowering one file, in seconds.",
        json_schema_extra={
            **volatile(),
            **bounds(int(MIN_TIMEOUT_SECONDS), int(MAX_TIMEOUT_SECONDS)),
            **restricted(),
        },
    )
    max_path_steps: Annotated[int, in_range(4, 1_000, "taint.max_path_steps")] = Field(
        default=64,
        description="Most steps in one reported taint path; longer paths are trimmed.",
        json_schema_extra=bounds(4, 1_000) | restricted(),
    )
    max_paths_per_sink: Annotated[int, in_range(1, 1_000, "taint.max_paths_per_sink")] = Field(
        default=10,
        description="Most paths reported for one sink; the shortest are kept.",
        json_schema_extra=bounds(1, 1_000) | restricted(),
    )
    loop_iterations: Annotated[int, in_range(1, 20, "taint.loop_iterations")] = Field(
        default=3,
        description="Extra passes over a function with a loop before taint propagation stops.",
        json_schema_extra=bounds(1, 20) | restricted(),
    )
    max_depth: Annotated[int, in_range(1, 16, "taint.max_depth")] = Field(
        default=5,
        description="Longest chain of calls a taint path may cross between source and sink.",
        json_schema_extra=bounds(1, 16) | restricted(),
    )
    recursion_iterations: Annotated[int, in_range(1, 20, "taint.recursion_iterations")] = Field(
        default=3,
        description=(
            "Passes over a recursive group of functions before its summaries are widened "
            "and marked degraded."
        ),
        json_schema_extra=bounds(1, 20) | restricted(),
    )
    max_summarised_functions: Annotated[
        int, in_range(1, 10_000_000, "taint.max_summarised_functions")
    ] = Field(
        default=50_000,
        description=(
            "Most functions summarised per scan for data flow across calls; a call to a function "
            "beyond it follows unknown_callee, and the report says how many were left out."
        ),
        json_schema_extra=bounds(1, 10_000_000) | restricted(),
    )
    unknown_callee: Literal["propagate", "block"] = Field(
        default="propagate",
        description=(
            "What a call to an unresolved function does with tainted arguments: 'propagate' "
            "(the result is tainted, the path is marked uncertain) or 'block' (it is clean)."
        ),
        json_schema_extra=restricted(),
    )
    explain: bool = Field(
        default=False,
        description="Record why each taint step was taken, for debugging a missed finding.",
        json_schema_extra=restricted(),
    )
