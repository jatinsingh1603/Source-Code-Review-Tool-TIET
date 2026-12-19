"""Finding and checking a compilation database for the Clang-family engines (E15-03).

Owning epic: E15.

A compilation database (``compile_commands.json``) lists, for each translation unit, the exact
compiler invocation the client's build used. Path-sensitive C and C++ analysis needs it, so the
build-tier Clang engines run only when one exists. It is produced by a build system that has just
read the repository under audit, so it is attacker-influenced data:

* it is read with a size cap and parsed as JSON, never executed: the ``command`` form is split
  with ``shlex`` only to inspect its arguments, and the ``arguments`` form is preferred;
* an entry whose ``file`` resolves outside the scan root is dropped (CWE-22);
* an entry whose arguments would make the compiler load code (``-fplugin``, ``-load``,
  ``-Xclang``, ``-fpass-plugin``) is dropped, because the analyser would reuse those arguments;
* at most ``MAX_ENTRIES`` entries are considered.

**The analyser never reads the database itself.** The engine runs on a read-only copy of the
source (``/src`` in a container), while the database names the paths of the client's original
checkout. So the database is rewritten in memory: the original checkout root is inferred from the
entries (the absolute path of an entry's file minus its path inside the scan root), the files are
passed as targets under ``ROOT_TOKEN``, and only the include, define and language-standard flags
are kept, with every include directory inside the checkout rebased under ``ROOT_TOKEN`` and any
other dropped (the compiler finds its own system headers). The flags of all entries are merged,
which is exact for the usual single-configuration build and an approximation otherwise.
"""

import json
import shlex
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final

from codekavach.analysis.engines.adapters.common import option_text
from codekavach.analysis.engines.base import ROOT_TOKEN
from codekavach.config import Settings

DATABASE_NAME: Final = "compile_commands.json"
SEARCH_DIRECTORIES: Final = (
    "",
    "build",
    "out",
    "cmake-build-debug",
    "cmake-build-release",
    "_build",
)
MAX_DATABASE_BYTES: Final = 32 * 1024 * 1024
MAX_ENTRIES: Final = 20_000
MAX_FLAGS: Final = 512
COMPILE_DB_OPTION: Final = "compile_db"
_LOADING_FLAGS: Final = ("-fplugin", "-fpass-plugin", "-load", "-Xclang", "--plugin", "-plugin")
_PATH_FLAGS: Final = ("-iquote", "-isystem", "-idirafter", "-I")
_VALUE_FLAGS: Final = ("-D", "-U")
NO_DATABASE_REASON: Final = (
    "no compile_commands.json at the root, under build/ or at "
    "engines.options.<id>.options.compile_db; generate one with CMake "
    "(-DCMAKE_EXPORT_COMPILE_COMMANDS=ON) or Bear"
)


@dataclass(frozen=True, slots=True)
class CompileDatabase:
    """A checked database: the files to analyse, the flags to pass and how many entries it dropped.

    ``files`` are root-relative; ``flags`` name paths under ``ROOT_TOKEN`` only.
    """

    path: Path
    files: tuple[str, ...]
    flags: tuple[str, ...]
    dropped: int


def _inside(root: Path, candidate: Path) -> Path | None:
    try:
        resolved = candidate.resolve()
        resolved.relative_to(root.resolve())
    except (OSError, ValueError):
        return None
    return resolved


def find_database(root: Path, configured: str | None) -> Path | None:
    """The configured database (only inside the root), else the first conventional one."""
    if configured:
        given = Path(configured)
        target = given if given.is_absolute() else root / given
        if target.is_dir():
            target = target / DATABASE_NAME
        found = _inside(root, target)
        return found if found is not None and found.is_file() else None
    for directory in SEARCH_DIRECTORIES:
        candidate = root / directory / DATABASE_NAME if directory else root / DATABASE_NAME
        found = _inside(root, candidate)
        if found is not None and found.is_file():
            return found
    return None


def _arguments(entry: dict[str, object]) -> list[str] | None:
    arguments = entry.get("arguments")
    if isinstance(arguments, list) and all(isinstance(item, str) for item in arguments):
        return [str(item) for item in arguments]
    command = entry.get("command")
    if isinstance(command, str):
        try:
            return shlex.split(command)  # inspected only; never run
        except ValueError:
            return None
    return None


def _loads_code(arguments: Sequence[str]) -> bool:
    return any(
        argument == flag or argument.startswith(flag + "=")
        for argument in arguments
        for flag in _LOADING_FLAGS
    )


def _absolute(directory: str, path: str) -> PurePosixPath:
    """``path`` joined to ``directory`` and normalised lexically (no file system access)."""
    joined = PurePosixPath(path) if path.startswith("/") else PurePosixPath(directory) / path
    parts: list[str] = []
    for part in joined.parts:
        if part == "..":
            if len(parts) > 1:
                parts.pop()
        elif part != ".":
            parts.append(part)
    return PurePosixPath(*parts) if parts else PurePosixPath("/")


def _checkout_root(root: Path, files: Sequence[PurePosixPath]) -> PurePosixPath | None:
    """The root of the client's checkout: an entry's absolute file minus its path in ``root``."""
    votes: Counter[PurePosixPath] = Counter()
    for file in files:
        parts = file.parts
        for start in range(1, len(parts)):
            relative = PurePosixPath(*parts[start:])
            if _inside(root, root / relative) is not None and (root / relative).is_file():
                votes[PurePosixPath(*parts[:start])] += 1
                break
    return votes.most_common(1)[0][0] if votes else None


def _rebase(path: PurePosixPath, checkout: PurePosixPath, root: Path) -> str | None:
    """``path`` relative to the scan root when it lies inside the checkout; ``.`` for the root."""
    try:
        relative = path.relative_to(checkout)
    except ValueError:
        return None
    text = relative.as_posix()
    if text in {"", "."}:
        return "."
    return text if _inside(root, root / text) is not None else None


def _flags_of(
    arguments: Sequence[str], directory: str, checkout: PurePosixPath, root: Path
) -> list[str]:
    """The include, define and standard flags of one entry, rebased under ``ROOT_TOKEN``."""
    kept: list[str] = []
    index = 0
    while index < len(arguments):
        argument = arguments[index]
        index += 1
        if argument.startswith("-std="):
            kept.append(argument)
            continue
        flag = next((f for f in (*_PATH_FLAGS, *_VALUE_FLAGS) if argument.startswith(f)), None)
        if flag is None:
            continue
        value = argument[len(flag) :]
        if not value and index < len(arguments):
            value = arguments[index]
            index += 1
        if not value or "\x00" in value:
            continue
        if flag in _VALUE_FLAGS:
            kept.append(f"{flag}{value}")
            continue
        rebased = _rebase(_absolute(directory, value), checkout, root)
        if rebased is not None:
            where = ROOT_TOKEN if rebased == "." else f"{ROOT_TOKEN}/{rebased}"
            kept.append(f"{flag}{where}")
    return kept


def check_database(root: Path, path: Path) -> CompileDatabase | None:  # noqa: PLR0912
    """The entries of ``path`` that are safe to analyse, rewritten for the scan root.

    ``None`` when the database cannot be read as a JSON list or is over the size cap.
    """
    try:
        if path.stat().st_size > MAX_DATABASE_BYTES:
            return None
        data = json.loads(path.read_bytes())
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(data, list):
        return None
    entries: list[tuple[str, PurePosixPath, list[str]]] = []
    dropped = max(len(data) - MAX_ENTRIES, 0)
    for entry in data[:MAX_ENTRIES]:
        if not isinstance(entry, dict):
            dropped += 1
            continue
        directory, file, arguments = entry.get("directory"), entry.get("file"), _arguments(entry)
        if not isinstance(directory, str) or not isinstance(file, str) or arguments is None:
            dropped += 1
            continue
        if _loads_code(arguments):
            dropped += 1
            continue
        entries.append((directory, _absolute(directory, file.replace("\\", "/")), arguments))
    checkout = _checkout_root(root, [file for _, file, _ in entries])
    files: list[str] = []
    flags: list[str] = []
    for directory, file, arguments in entries:
        relative = _rebase(file, checkout, root) if checkout is not None else None
        if checkout is None or relative is None or relative == ".":
            dropped += 1
            continue
        if not (root / relative).is_file():
            dropped += 1
            continue
        if relative not in files:
            files.append(relative)
        for flag in _flags_of(arguments, directory, checkout, root):
            if flag not in flags and len(flags) < MAX_FLAGS:
                flags.append(flag)
    return CompileDatabase(path=path, files=tuple(files), flags=tuple(flags), dropped=dropped)


def database_for(root: Path, settings: Settings, engine_id: str) -> CompileDatabase | None:
    """The checked database for ``engine_id`` at ``root``, or ``None`` when there is none to use."""
    path = find_database(root, option_text(settings, engine_id, COMPILE_DB_OPTION))
    if path is None:
        return None
    checked = check_database(root, path)
    if checked is None or not checked.files:
        return None
    return checked
