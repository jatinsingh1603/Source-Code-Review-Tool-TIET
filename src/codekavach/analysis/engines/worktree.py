"""A read-only view of the scan root for an engine (E14-01).

Owning epic: E14.

``materialise_readonly`` copies the regular files of the scan root into a private directory and
marks the copy read-only, so an engine cannot change the client's tree even if it tries: the
original is never opened for writing. Symbolic links are not followed or copied (CWE-59). The
``.git`` directory and everything the scan leaves out (``ingest.filters.Exclusions``) are not
copied either.

``neutralise_repo_config`` then moves the engine configuration files the repository ships (an
ESLint configuration, a Ruby style file, a scanner ignore file) out of the view, because an engine
may execute or honour such a file and the adapter passes its own configuration explicitly
(``docs/research/INSIGHTS.md`` section 7). Hiding in the copy, not deleting in the original, keeps
the original tree untouched. ``neutralise_silencers`` does the same for the comments and annotations
in the code by which an engine leaves results out, where the engine has no option against them.

Read-only is enforced with file modes. That holds against an engine running as the same user that
does not change modes itself; it is not a security boundary against a hostile engine, which is what
the container sandbox is for.
"""

import fnmatch
import os
import re
import shutil
import stat
from collections.abc import Callable, Mapping, Sequence
from functools import partial
from pathlib import Path
from types import MappingProxyType
from typing import Final

from codekavach.analysis.engines.base import EngineSpec
from codekavach.core.log import get_logger
from codekavach.core.store.written import is_written_report

SKIPPED_DIRECTORIES: Final = frozenset({".git"})
HIDDEN_DIRECTORY: Final = "hidden-config"
SILENCER_MAX_BYTES: Final = 64 * 1024 * 1024
_FILE_MODE: Final = stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH
_DIR_MODE: Final = _FILE_MODE | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
_WRITABLE: Final = stat.S_IRWXU

_log = get_logger("codekavach.analysis.engines.worktree")


def _inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
    except ValueError:
        return False
    return True


def materialise_readonly(
    root: Path,
    *,
    into: Path,
    leave_out: Sequence[Path] = (),
    own_reports: Mapping[Path, str] = MappingProxyType({}),
    excluded: Callable[[str, bool], bool] | None = None,
) -> Path:
    """Copy the regular files of ``root`` below ``into / "src"`` and make the copy read-only.

    Returns the view. ``into`` must exist and be outside ``root``. ``leave_out`` names directories
    and ``own_reports`` files (with their hashes) an engine must not see: the vault and the reports
    of earlier scans are not the client's code. ``excluded`` is asked about each path below
    ``root`` with whether it is a directory; what it names is not copied.

    Raises:
        ValueError: ``into`` is inside ``root``.
    """
    root = root.resolve()
    if _inside(into, root):
        raise ValueError("the view must be created outside the scan root")
    view = into / "src"
    view.mkdir(parents=True, exist_ok=True)
    skipped_links = 0
    hidden = {path.resolve() for path in leave_out}
    for current, directories, names in os.walk(root, followlinks=False):
        directories[:] = sorted(d for d in directories if d not in SKIPPED_DIRECTORIES)
        base = Path(current)
        directories[:] = [d for d in directories if base / d not in hidden]
        relative = base.relative_to(root)
        if excluded is not None:
            directories[:] = [
                d for d in directories if not excluded((relative / d).as_posix(), True)
            ]
        for directory in list(directories):
            if (base / directory).is_symlink():
                directories.remove(directory)
                skipped_links += 1
        target_dir = view / relative
        target_dir.mkdir(parents=True, exist_ok=True)
        for name in sorted(names):
            source = base / name
            if excluded is not None and excluded((relative / name).as_posix(), False):
                continue
            if source.is_symlink() or not source.is_file():
                skipped_links += 1
                continue
            if is_written_report(source, own_reports):
                continue
            shutil.copyfile(source, target_dir / name)
    if skipped_links:
        _log.debug("engine_view_skipped_links", count=skipped_links)
    lock(view)
    return view


def lock(view: Path) -> None:
    """Make every file and directory of ``view`` read-only."""
    for current, directories, names in os.walk(view, topdown=False):
        base = Path(current)
        for name in names:
            (base / name).chmod(_FILE_MODE)
        for directory in directories:
            (base / directory).chmod(_DIR_MODE)
    view.chmod(_DIR_MODE)


def unlock(view: Path) -> None:
    """Make ``view`` writable again so that it can be removed."""
    if not view.exists():
        return
    for current, directories, names in os.walk(view):
        base = Path(current)
        base.chmod(_WRITABLE)
        for name in names:
            (base / name).chmod(_WRITABLE)
        for directory in directories:
            (base / directory).chmod(_WRITABLE)


def remove_view(into: Path) -> None:
    """Delete a view directory made by :func:`materialise_readonly`, read-only files included."""
    unlock(into)
    shutil.rmtree(into, ignore_errors=True)


def neutralise_silencers(view: Path, specs: Sequence[EngineSpec]) -> int:
    """Break the comments and annotations by which code tells ``specs`` to say nothing.

    An engine that obeys them gives no result, so a change could hide its own flaw and no report
    would show that something was hidden. What is accepted is decided by the suppressions of
    CodeKavach, where it stays visible (ADR-0029). Returns the number of files altered in the
    copy; each keeps its length and its lines.
    """
    rules = sorted({rule for spec in specs for rule in spec.silencers})
    if not rules:
        return 0
    patterns = [
        (re.compile(pattern.encode("ascii")), end.encode("ascii")) for pattern, end in rules
    ]
    altered = 0
    for current, directories, names in os.walk(view):
        directories.sort()
        for name in names:
            path = Path(current) / name
            if path.stat().st_size > SILENCER_MAX_BYTES:
                continue
            before = after = path.read_bytes()
            for pattern, end in patterns:
                after = pattern.sub(partial(_overwritten, end), after)
            if after != before:
                path.chmod(_WRITABLE)
                path.write_bytes(after)
                path.chmod(_FILE_MODE)
                altered += 1
    return altered


def obeyed_silencers(view: Path, specs: Sequence[EngineSpec]) -> frozenset[str]:
    """The ids of the engines that the code tells to say nothing in a way they still obey."""
    left = {spec.id: re.compile(spec.obeys.encode("ascii")) for spec in specs if spec.obeys}
    found: set[str] = set()
    for current, _, names in os.walk(view):
        for name in names:
            waiting = left.keys() - found
            if not waiting:
                return frozenset(found)
            path = Path(current) / name
            if path.stat().st_size > SILENCER_MAX_BYTES:
                continue
            text = path.read_bytes()
            found |= {engine for engine in waiting if left[engine].search(text)}
    return frozenset(found)


def _overwritten(end: bytes, match: re.Match[bytes]) -> bytes:
    """What ``match`` found, with ``end`` written over its last bytes."""
    found = match[0]
    return (found[: max(0, len(found) - len(end))] + end)[: len(found)]


def neutralise_repo_config(view: Path, spec: EngineSpec) -> list[str]:
    """Move the engine's own configuration out of ``view``; returns the relative paths moved.

    Files and directories go to a directory next to the view, never into it. A name in
    ``spec.config_filenames`` may be a ``fnmatch`` pattern such as ``.eslintrc*``.
    """
    if not spec.config_filenames:
        return []
    hidden_root = view.parent / HIDDEN_DIRECTORY / spec.id
    hidden: list[str] = []
    for current, directories, names in os.walk(view):
        directories.sort()
        base = Path(current)
        matches = sorted(
            name
            for name in (*directories, *names)
            if any(fnmatch.fnmatchcase(name, pattern) for pattern in spec.config_filenames)
        )
        # A moved directory must not be walked into.
        directories[:] = [name for name in directories if name not in matches]
        if not matches:
            continue
        base.chmod(_WRITABLE)
        try:
            for name in matches:
                relative = (base / name).relative_to(view)
                destination = hidden_root / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(base / name), str(destination))
                hidden.append(relative.as_posix())
        finally:
            base.chmod(_DIR_MODE)
    return sorted(hidden)
