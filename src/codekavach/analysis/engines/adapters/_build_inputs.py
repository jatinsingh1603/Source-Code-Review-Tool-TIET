"""Shared answers for build-tier engine adapters: bytecode, project files, the build gate (E15-02).

Owning epic: E15. Every build-tier adapter (SpotBugs, the .NET analysers) asks the same three
questions the same way: where compiled output already lies (``find_bytecode_roots``), which build
files the project has (``find_project_files``), and whether the configuration lets a build-tier
engine run at all (``build_allowed``). The walk follows no symbolic link, never leaves the root,
and stops at a fixed depth and entry count, so a hostile tree cannot make it slow.
"""

from pathlib import Path
from typing import Final

from codekavach.config import Settings

MAX_DEPTH: Final = 12
MAX_ENTRIES: Final = 50_000
SKIPPED_DIRS: Final = frozenset({".git", ".hg", ".svn", "node_modules", ".gradle", ".idea"})
ARCHIVE_SUFFIXES: Final = (".jar", ".war")
PROJECT_FILES: Final = frozenset(
    {"pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"}
)
PROJECT_SUFFIXES: Final = (".csproj", ".vbproj", ".fsproj", ".sln")
# Directories that hold compiled classes in the Maven, Gradle and IntelliJ layouts.
CLASS_DIR_PARENTS: Final = (("target", "classes"), ("build", "classes"), ("out", "production"))


def _walk(root: Path) -> list[Path]:
    """Every regular file and directory under ``root``, relative, without following links."""
    found: list[Path] = []
    pending: list[tuple[Path, int]] = [(root, 0)]
    while pending and len(found) < MAX_ENTRIES:
        directory, depth = pending.pop()
        try:
            entries = sorted(directory.iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.is_symlink() or len(found) >= MAX_ENTRIES:
                continue
            found.append(entry.relative_to(root))
            if entry.is_dir() and entry.name not in SKIPPED_DIRS and depth + 1 < MAX_DEPTH:
                pending.append((entry, depth + 1))
    return found


def _is_class_root(relative: Path) -> bool:
    parts = relative.parts
    for parent, child in CLASS_DIR_PARENTS:
        for at in range(len(parts) - 1):
            if parts[at] == parent and parts[at + 1] == child:
                # build/classes/java/main and out/production/<module> hold classes one level down.
                depth = len(parts) - at - 2
                return depth == (0 if parent == "target" else 2 if parent == "build" else 1)
    return False


def _holds_classes(root: Path, directory: Path, entries: list[Path]) -> bool:
    """True when the walk saw a ``.class`` file inside ``directory`` (no second walk)."""
    return any(
        item.suffix == ".class" and directory in item.parents and (root / item).is_file()
        for item in entries
    )


def find_bytecode_roots(root: Path) -> list[Path]:
    """Compiled class directories and Java archives under ``root``, relative and sorted.

    Covers ``target/classes`` (Maven), ``build/classes/<lang>/<set>`` (Gradle),
    ``out/production/<module>`` (IntelliJ) and any ``.jar`` or ``.war``; a class directory counts
    only when it holds at least one ``.class`` file.
    """
    entries = _walk(root)
    roots: set[Path] = set()
    for relative in entries:
        full = root / relative
        if (full.is_file() and relative.suffix in ARCHIVE_SUFFIXES) or (
            full.is_dir() and _is_class_root(relative) and _holds_classes(root, relative, entries)
        ):
            roots.add(relative)
    return sorted(roots)


def find_project_files(root: Path) -> list[Path]:
    """Maven, Gradle and .NET project files under ``root``, relative and sorted."""
    return sorted(
        relative
        for relative in _walk(root)
        if (root / relative).is_file()
        and (relative.name in PROJECT_FILES or relative.suffix in PROJECT_SUFFIXES)
    )


def build_allowed(settings: Settings) -> bool:
    """True only when the configuration lets build-tier engines run (``engines.allow_build``)."""
    return settings.engines.allow_build is True
