"""Entry-point discovery of plugins; nothing is imported here.

Owning epic: E04.

Six entry-point groups are recognised. Discovery reads distribution metadata only; the registry
(``codekavach.core.plugins.registry``) imports a plugin when it is first used.

One scan builds several registries (its plan, its engines, its report formats). Reading the
metadata of every installed distribution for each of them, once per group, was a large part of the
time of a small scan, so a process reads it once and again only when an import path or the
content of a directory on it has changed.
"""

import importlib.metadata
import os
import sys
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Final

GROUPS: Final = (
    "codekavach.stages",
    "codekavach.languages",
    "codekavach.engines",
    "codekavach.detectors",
    "codekavach.providers",
    "codekavach.renderers",
)
UNKNOWN_DIST: Final = "unknown"
CORE_DIST: Final = "codekavach"

EntryPointsFn = Callable[..., Iterable[Any]]


@dataclass(frozen=True, slots=True)
class PluginSpec:
    """One entry point: where it points and which distribution declares it."""

    group: str
    name: str
    target: str
    dist_name: str
    dist_version: str


def kind_of(group: str) -> str:
    """``codekavach.stages`` gives ``stage``."""
    return group.removeprefix("codekavach.").removesuffix("s")


def _spec(group: str, entry_point: Any) -> PluginSpec:
    dist = getattr(entry_point, "dist", None)
    return PluginSpec(
        group=group,
        name=str(entry_point.name),
        target=str(entry_point.value),
        dist_name=str(dist.name) if dist is not None else UNKNOWN_DIST,
        dist_version=str(dist.version) if dist is not None else "",
    )


def _import_paths() -> tuple[tuple[str, int], ...]:
    """Every import path with its modification time, which installing a distribution changes."""
    found: list[tuple[str, int]] = []
    for path in sys.path:
        try:
            changed = os.stat(path or os.curdir).st_mtime_ns  # noqa: PTH116 - a path or ``""``
        except OSError:
            changed = 0
        found.append((path or os.getcwd(), changed))  # noqa: PTH109
    return tuple(found)


@lru_cache(maxsize=1)
def _installed(paths: tuple[tuple[str, int], ...]) -> tuple[PluginSpec, ...]:
    """The entry points of every group; ``paths`` is the state of the environment they are of."""
    known: dict[int, tuple[str, str]] = {}  # reading a name or a version parses a metadata file

    def spec(entry_point: importlib.metadata.EntryPoint) -> PluginSpec:
        dist = entry_point.dist
        if dist is None:
            return _spec(entry_point.group, entry_point)
        if id(dist) not in known:
            known[id(dist)] = (str(dist.name), str(dist.version))
        return PluginSpec(entry_point.group, entry_point.name, entry_point.value, *known[id(dist)])

    points = importlib.metadata.entry_points()  # holds every distribution, so an id stays unique
    return tuple(spec(point) for point in points if point.group in GROUPS)


def discover(
    groups: Sequence[str] = GROUPS, *, entry_points_fn: EntryPointsFn | None = None
) -> list[PluginSpec]:
    """Every entry point of ``groups``, sorted by (group, name, distribution); no imports.

    ``entry_points_fn(group=...)`` replaces the installed distributions, for a test.
    """
    if entry_points_fn is None:
        specs = {spec for spec in _installed(_import_paths()) if spec.group in groups}
    else:
        specs = {
            _spec(group, entry_point)
            for group in groups
            for entry_point in entry_points_fn(group=group)
        }
    return sorted(specs, key=lambda spec: (spec.group, spec.name, spec.dist_name, spec.target))
