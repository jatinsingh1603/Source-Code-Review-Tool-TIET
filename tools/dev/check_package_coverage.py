"""Check that a package's branch coverage meets its own floor (E28-01: ``codekavach.privacy`` 95).

Usage::

    python tools/dev/check_package_coverage.py [--xml coverage.xml] [--package codekavach/privacy]
        [--floor 95]

Reads the Cobertura report that ``make cov`` writes and computes, over the files under the
package, what coverage.py's total computes: covered lines plus covered branches over lines plus
branches. The repository floor in ``pyproject.toml`` stays as it is; this floor is checked on top
of it.
"""

import argparse
import re
import sys
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

DEFAULT_PACKAGE: Final = "codekavach/privacy"
DEFAULT_FLOOR: Final = 95.0
CONDITION: Final = re.compile(r"\((\d+)/(\d+)\)")


@dataclass(frozen=True)
class Coverage:
    files: int
    lines: int
    lines_hit: int
    branches: int
    branches_hit: int

    @property
    def percent(self) -> float:
        total = self.lines + self.branches
        return 100.0 if total == 0 else 100.0 * (self.lines_hit + self.branches_hit) / total


def _under(filename: str, package: str) -> bool:
    """A file of the package itself, relative to a report source; a copy elsewhere is not one."""
    name = filename.replace("\\", "/")
    return name.startswith((f"{package}/", f"src/{package}/"))


def package_coverage(report: Path, package: str) -> Coverage:
    root = ET.parse(report).getroot()  # noqa: S314
    files = lines = lines_hit = branches = branches_hit = 0
    seen: set[str] = set()
    for klass in root.iter("class"):
        filename = klass.get("filename", "")
        if not _under(filename, package) or filename in seen:
            continue
        seen.add(filename)
        files += 1
        for line in klass.iter("line"):
            lines += 1
            lines_hit += int(line.get("hits", "0")) > 0
            found = CONDITION.search(line.get("condition-coverage", ""))
            if line.get("branch") == "true" and found:
                branches_hit += int(found[1])
                branches += int(found[2])
    return Coverage(files, lines, lines_hit, branches, branches_hit)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--xml", type=Path, default=Path("coverage.xml"))
    parser.add_argument("--package", default=DEFAULT_PACKAGE)
    parser.add_argument("--floor", type=float, default=DEFAULT_FLOOR)
    args = parser.parse_args(argv)
    if not args.xml.is_file():
        sys.stderr.write(f"{args.xml}: no coverage report; run make cov first\n")
        return 2
    found = package_coverage(args.xml, args.package)
    if found.files == 0:
        sys.stderr.write(f"{args.package}: no file of the package is in the report\n")
        return 2
    verdict = "meets" if found.percent >= args.floor else "is below"
    sys.stdout.write(
        f"{args.package}: {found.percent:.2f}% over {found.files} files "
        f"{verdict} the floor of {args.floor:g}%\n"
    )
    return 0 if found.percent >= args.floor else 1


if __name__ == "__main__":
    raise SystemExit(main())
