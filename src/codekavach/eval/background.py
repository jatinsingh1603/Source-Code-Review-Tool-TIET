"""Public code to compare with: a small background corpus and the names it uses (#282).

Owning epic: E37.

Two attacks need to know what code looks like in general. Re-identification asks whether payloads
point to one project among many, so it needs the many. The floor of the identifier attack is what a
reader guesses without the payload: the most common public name of each kind.

Both come from what is on the machine: packages of the standard library of the running Python and
the other sample projects of this repository, when they are installed. Nothing is fetched. The
corpus is small, and it is mostly Python, so a rank in it is easier to reach than one among all the
code there is; the Python version is recorded because it decides the text.
"""

import ast
import platform
import sysconfig
from collections import Counter
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path
from typing import Final

from codekavach.eval.datasets.layouts import resolve_dataset
from codekavach.eval.errors import EvaluationError

STANDARD_LIBRARY: Final = (
    "argparse", "ast", "asyncio", "base64", "calendar", "cmd", "codecs", "collections",
    "concurrent", "configparser", "csv", "ctypes", "curses", "dataclasses", "dbm", "decimal",
    "difflib", "email", "fractions", "ftplib", "getpass", "gettext", "gzip", "html", "http",
    "imaplib", "importlib", "inspect", "ipaddress", "json", "logging", "mailbox", "multiprocessing",
    "pathlib", "pickle", "poplib", "pprint", "shelve", "shutil", "smtplib", "socketserver",
    "sqlite3", "ssl", "statistics", "subprocess", "tarfile", "tempfile", "tomllib", "unittest",
    "urllib", "uuid", "wsgiref", "xml", "xmlrpc", "zipfile",
)  # fmt: skip
SAMPLES: Final = ("kavachbank", "demo-ledgerly", "demo-shopfront", "polyglot")
SUFFIXES: Final = frozenset({".py", ".js", ".ts", ".java", ".go", ".rb", ".php", ".cs", ".kt"})
MAX_FILES: Final = 60
KINDS: Final = ("function", "class", "variable", "parameter", "field", "module", "constant")
"""The kinds of name a pseudonym can stand for."""


def _sources(root: Path) -> str:
    """The code below ``root`` (or the module ``root.py``) as one text."""
    if not root.is_dir():
        module = root.with_suffix(".py")
        return module.read_text(encoding="utf-8", errors="replace") if module.is_file() else ""
    files = sorted(p for p in root.rglob("*") if p.suffix in SUFFIXES and p.is_file())
    return "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in files[:MAX_FILES])


@lru_cache(maxsize=1)
def standard_library() -> Mapping[str, str]:
    """The code of each package of ``STANDARD_LIBRARY`` that this Python has."""
    home = Path(sysconfig.get_paths()["stdlib"])
    found = {f"python/{name}": _sources(home / name) for name in STANDARD_LIBRARY}
    return {name: text for name, text in found.items() if text}


def sample_projects(besides: Path) -> dict[str, str]:
    """The code of the bundled sample projects that are installed, without the one evaluated."""
    found: dict[str, str] = {}
    for name in SAMPLES:
        try:
            root = resolve_dataset(name).root
        except EvaluationError:
            continue
        if root.resolve() != besides.resolve() and (text := _sources(root)):
            found[f"sample/{name}"] = text
    return found


def describe() -> str:
    """The corpus in a few words, for the record of a run."""
    return f"standard library of Python {platform.python_version()} and the bundled samples"


class _Names(ast.NodeVisitor):
    """Counts the names a module defines, by kind."""

    def __init__(self, counts: Mapping[str, Counter[str]]) -> None:
        self._counts = counts
        self._functions = 0

    def _add(self, kind: str, name: str) -> None:
        if not name.startswith("_") and name not in {"self", "cls"}:
            self._counts[kind][name] += 1

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self._add("function", node.name)
        for argument in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
            self._add("parameter", argument.arg)
        self._functions += 1
        self.generic_visit(node)
        self._functions -= 1

    visit_FunctionDef = _function  # noqa: N815 - the name ``ast.NodeVisitor`` looks for
    visit_AsyncFunctionDef = _function  # noqa: N815

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self._add("class", node.name)
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._add("module", alias.name.rpartition(".")[2])

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Store):
            constant = node.id.isupper() and not self._functions
            self._add("constant" if constant else "variable", node.id)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if isinstance(node.ctx, ast.Store):
            self._add("field", node.attr)
        self.generic_visit(node)


@lru_cache(maxsize=1)
def common_names() -> Mapping[str, tuple[str, ...]]:
    """The names of each kind that the standard library defines most often, commonest first."""
    home = Path(sysconfig.get_paths()["stdlib"])
    counts: dict[str, Counter[str]] = {kind: Counter() for kind in KINDS}
    for name in STANDARD_LIBRARY:
        root = home / name
        files = (
            sorted(root.rglob("*.py"))[:MAX_FILES] if root.is_dir() else [root.with_suffix(".py")]
        )
        for file in files:
            try:
                tree = ast.parse(file.read_bytes())
            except (OSError, SyntaxError, ValueError):
                continue
            _Names(counts).visit(tree)
    return {
        kind: tuple(sorted(found, key=lambda n, c=found: (-c[n], n))[:200])  # type: ignore[misc]
        for kind, found in counts.items()
    }
