"""Reachability hint: is the vulnerable package imported by the code? (E19-02)

A hint, never a filter: it informs confidence and the report text, and no finding is dropped
because a package is not imported. Python imports map the distribution name to its import name
(``PyYAML`` to ``yaml``); JavaScript ``require`` and ``import`` specifiers map to the package
root.
"""

import re
from dataclasses import dataclass

from codekavach.analysis.sca.model import Dependency

_PY_ALIASES = {
    "pyyaml": "yaml", "pillow": "PIL", "beautifulsoup4": "bs4", "scikit-learn": "sklearn",
    "python-dateutil": "dateutil", "pyjwt": "jwt", "opencv-python": "cv2", "attrs": "attr",
    "protobuf": "google.protobuf", "msgpack-python": "msgpack", "psycopg2-binary": "psycopg2",
}  # fmt: skip
_PY_IMPORT = re.compile(r"^\s*(?:from\s+([\w.]+)\s+import|import\s+([\w., ]+))", re.MULTILINE)
_JS_IMPORT = re.compile(
    r"""(?:require\(\s*|from\s+|import\s+|import\(\s*)['"]((?:@[\w.-]+/)?[\w.-]+)""", re.MULTILINE
)


@dataclass(frozen=True)
class Reach:
    """``imported`` with the first import site, ``not_imported``, or ``unknown``."""

    status: str
    path: str | None = None
    line: int | None = None


def import_names(dep: Dependency) -> set[str]:
    """The module names ``dep`` is imported under (distribution name mapped to import name)."""
    if dep.ecosystem == "PyPI":
        wanted = _PY_ALIASES.get(dep.name.lower(), dep.name.replace("-", "_"))
        return {wanted, wanted.lower(), dep.name.lower().replace("-", "_")}
    return {dep.name}


def _python_sites(text: str) -> list[tuple[str, int]]:
    """``(module, offset of its import statement)`` for each module Python source imports."""
    found: list[tuple[str, int]] = []
    for m in _PY_IMPORT.finditer(text):
        at = m.start() + len(m[0]) - len(m[0].lstrip())  # ``^\s*`` can take blank lines
        if m[1]:
            found.append((m[1].split(".")[0], at))
            found.append((m[1], at))
        else:
            for part in m[2].split(","):
                token = part.strip().split(" ")[0]
                if token:
                    found.append((token.split(".")[0], at))
    return found


def python_modules(text: str) -> set[str]:
    """Top-level module names imported by Python source."""
    return {name for name, _ in _python_sites(text)}


def js_modules(text: str) -> set[str]:
    """Package names imported or required by JavaScript or TypeScript source."""
    return {m[1] for m in _JS_IMPORT.finditer(text)}


def _with_lines(text: str, sites: list[tuple[str, int]]) -> list[tuple[str, int]]:
    """Offsets turned into 1-based line numbers in one forward pass over ``text``."""
    out: list[tuple[str, int]] = []
    line, cursor = 1, 0
    for name, offset in sorted(sites, key=lambda site: site[1]):
        line += text.count("\n", cursor, offset)
        cursor = offset
        out.append((name, line))
    return out


class ReachIndex:
    """Imports of the whole project, queried per dependency."""

    def __init__(self) -> None:
        self._py: dict[str, tuple[str, int]] = {}
        self._js: dict[str, tuple[str, int]] = {}
        self._any = False

    def add_file(self, path: str, language: str, text: str) -> None:
        """Record the imports of one source file, each with the line of its first import."""
        if language == "python":
            self._any = True
            for mod, line in _with_lines(text, _python_sites(text)):
                self._py.setdefault(mod, (path, line))
        elif language in {"javascript", "typescript"}:
            self._any = True
            sites = [(m[1], m.start()) for m in _JS_IMPORT.finditer(text)]
            for mod, line in _with_lines(text, sites):
                self._js.setdefault(mod, (path, line))

    def reach(self, dep: Dependency) -> Reach:
        """The hint for ``dep``."""
        if dep.ecosystem == "PyPI":
            for name in import_names(dep):
                if name in self._py:
                    return Reach("imported", *self._py[name])
            return Reach("not_imported") if self._py else Reach("unknown")
        if dep.ecosystem == "npm":
            if dep.name in self._js:
                return Reach("imported", *self._js[dep.name])
            return Reach("not_imported") if self._js else Reach("unknown")
        return Reach("unknown")
