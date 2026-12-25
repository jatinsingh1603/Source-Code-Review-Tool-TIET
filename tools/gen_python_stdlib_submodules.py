"""Regenerate ``src/codekavach/parsing/data/python_stdlib_submodules.txt``.

    python tools/gen_python_stdlib_submodules.py

The list holds the modules below the packages of the standard library of the interpreter that runs
this file. The names are read from the file names of the installation; nothing is imported.
"""

import platform
import sys
import sysconfig
from datetime import UTC, datetime
from pathlib import Path

TARGET = Path(__file__).parents[1] / "src/codekavach/parsing/data/python_stdlib_submodules.txt"
# Parts that a program does not import: tests, the editor IDLE and the samples of turtle.
LEFT_OUT = frozenset({"test", "tests", "idlelib", "turtledemo", "lib2to3", "site-packages"})
# A module that its package puts in place when it is imported, so no file has its name.
BUILT_AT_IMPORT = ("os.path",)


def submodules(root: Path) -> set[str]:
    """Every public module of ``root`` that lies below a package."""
    found = set(BUILT_AT_IMPORT)
    for path in root.rglob("*.py"):
        parts = path.relative_to(root).with_suffix("").parts
        if parts[-1] == "__init__":
            parts = parts[:-1]
        if (
            len(parts) > 1
            and parts[0] in sys.stdlib_module_names
            and LEFT_OUT.isdisjoint(parts)
            and all(part.isidentifier() and not part.startswith("_") for part in parts)
        ):
            found.add(".".join(parts))
    return found


def main() -> None:
    """Write the list."""
    names = sorted(submodules(Path(sysconfig.get_paths()["stdlib"])))
    head = (
        "# Python standard-library modules below a package, by their full name.",
        f"# language-version: Python {platform.python_version()}",
        f"# generated: {datetime.now(tz=UTC).date().isoformat()}",
        "# source: the file names of the standard library; tests, IDLE, lib2to3 and names",
        "#   with a leading underscore are left out",
        "# regenerate: python tools/gen_python_stdlib_submodules.py",
        "# one name per line, sorted, unique; lines starting with # are comments",
    )
    TARGET.write_text("\n".join((*head, *names)) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
