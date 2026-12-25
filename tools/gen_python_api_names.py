"""Regenerate ``src/codekavach/parsing/data/python_api.txt``.

    uv run --no-project pip download --no-deps --only-binary :all: --python-version 3.12 \\
        --platform manylinux2014_x86_64 --dest WHEELS django==6.1.4 ...   (each line of ``WHEELS``)
    uv run python tools/gen_python_api_names.py --wheels WHEELS

The list holds what a program can write after ``from <package> import``: the modules, classes,
functions and constants of the standard library (from the type stubs that mypy bundles) and of the
third-party packages that ``pseudonymise/data/python.toml`` lists (from their published wheels, each
checked against its digest). The files are parsed and never run. No client code is read.
"""

import argparse
import ast
import hashlib
import zipfile
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from importlib.metadata import version
from importlib.resources import files
from pathlib import Path, PurePosixPath
from typing import Final

from codekavach.parsing.imports import python_stdlib_names

TARGET: Final = Path(__file__).parents[1] / "src/codekavach/parsing/data/python_api.txt"
MIN_LENGTH: Final = 4  # a shorter name is never searched for (invariant I6)
SKIPPED: Final = frozenset({"tests", "test", "testing_data", "conf_template"})
# Import package, distribution, version, and the digest of the wheel that was read.
WHEELS: Final = (
    (
        "Crypto",
        "pycryptodome",
        "4.8.0",
        # pragma: allowlist nextline secret
        "5e9e11bd78cd597c1b1c77097f5538c769de9fe3197619a83d089042359ba7d4",
    ),
    (
        "bcrypt",
        "bcrypt",
        "5.1.0",
        # pragma: allowlist nextline secret
        "3a6ec9d0f7252345a9eb48b6b635708171b26f20791d7ee7dc3ee958d3a3d3b0",
    ),
    (
        "cryptography",
        "cryptography",
        "51.0.1",
        # pragma: allowlist nextline secret
        "aed7bd2c5880af4e8dca50e56433c2f796a024fd6320f6eec904e228fccecae9",
    ),
    (
        "django",
        "django",
        "6.1.4",
        # pragma: allowlist nextline secret
        "941282c664a01ab88c5d895c53ddcd30bb171df880a8f21cae526823ee6ce57b",
    ),
    (
        "flask",
        "flask",
        "3.1.3",
        # pragma: allowlist nextline secret
        "f4bcbefc124291925f1a26446da31a5178f9483862233b23c0c96a20701f670c",
    ),
    (
        "httpx",
        "httpx",
        "0.29.0",
        # pragma: allowlist nextline secret
        "6734dcf742ced6e8018e45d3f9f7728975b6b3e1085a24f3e2c056069d858bd1",
    ),
    (
        "jinja2",
        "jinja2",
        "3.1.6",
        # pragma: allowlist nextline secret
        "85ece4451f492d0c13c5dd7c13a64681a86afae63a5f347908daf103ce6d2f67",
    ),
    (
        "jwt",
        "pyjwt",
        "2.15.1",
        # pragma: allowlist nextline secret
        "42d59d631f7768a1028a64c7ff581a9bf7519804daf91fc5b6c56e30eec5e193",
    ),
    (
        "marshmallow",
        "marshmallow",
        "4.4.0",
        # pragma: allowlist nextline secret
        "03a882ff2eabb9a4e24b433c2949f359ef4d172a12fdc14cde10375fd55328b4",
    ),
    (
        "nacl",
        "pynacl",
        "1.6.2",
        # pragma: allowlist nextline secret
        "22de65bb9010a725b0dac248f353bb072969c94fa8d6b1f34b87d7953cf7bbe4",
    ),
    (
        "psycopg2",
        "psycopg2-binary",
        "2.9.13",
        # pragma: allowlist nextline secret
        "e3861eba31f8ea8663fd876166b032fd89179e42aa63764d6feb281f13f9eb60",
    ),
    (
        "pydantic",
        "pydantic",
        "2.14.4",
        # pragma: allowlist nextline secret
        "653a2ad9f6d8858529c77c72717d0ea991d6c6837fe683246b2f4b2bbfc3fadc",
    ),
    (
        "pymysql",
        "pymysql",
        "1.2.4",
        # pragma: allowlist nextline secret
        "e169bed906168fffd0088925f45b3df024c2775c6fd128da0df773d47c458840",
    ),
    (
        "requests",
        "requests",
        "2.34.2",
        # pragma: allowlist nextline secret
        "2a0d60c172f83ac6ab31e4554906c0f3b3588d37b5cb939b1c061f4907e278e0",
    ),
    (
        "rest_framework",
        "djangorestframework",
        "3.18.3",
        # pragma: allowlist nextline secret
        "8544bb674846731b1e3c9b309236ee1dc412905a0aa725be2ec193ca950a7d12",
    ),
    (
        "sqlalchemy",
        "sqlalchemy",
        "2.1.10",
        # pragma: allowlist nextline secret
        "e2a8b2602a100a9c57ce82e9f346360f26348f4da1ec288f7c72b1b08c4e3ca0",
    ),
    (
        "yaml",
        "pyyaml",
        "6.0.5",
        # pragma: allowlist nextline secret
        "16aa9de7f6e3f71936a4bd131b00fe968a35c5964ae7a2af6395c69686860426",
    ),
)


def _own(module: str | None, level: int, package: str) -> bool:
    return level > 0 or (module or "").split(".")[0] == package


def _statements(body: Iterable[ast.stmt]) -> Iterator[ast.stmt]:
    """The statements of a module, with those below ``if`` and ``try``."""
    for node in body:
        yield node
        for name in ("body", "orelse", "finalbody"):
            if isinstance(node, ast.If | ast.Try):
                yield from _statements(getattr(node, name, []))


def names_of(source: str, package: str) -> set[str]:
    """What the module ``source`` of ``package`` defines or takes from its own package."""
    found: set[str] = set()
    for node in _statements(ast.parse(source).body):
        match node:
            case ast.FunctionDef() | ast.AsyncFunctionDef() | ast.ClassDef():
                found.add(node.name)
            case ast.Assign():
                found.update(
                    item.id
                    for target in node.targets
                    for item in ast.walk(target)
                    if isinstance(item, ast.Name)
                )
            case ast.AnnAssign(target=ast.Name(id=name)):
                found.add(name)
            case ast.ImportFrom():
                found.update(
                    alias.asname or alias.name
                    for alias in node.names
                    if _own(node.module, node.level, package) or alias.asname == alias.name
                )
            case _:
                pass
    return {name for name in found if _is_public(name)}


def _is_public(name: str) -> bool:
    return len(name) >= MIN_LENGTH and name.isascii() and name[0].isalpha()


def surface(modules: Iterable[tuple[str, str]]) -> dict[str, set[str]]:
    """The names of each top-level package of ``modules``, given as path and source."""
    found: dict[str, set[str]] = {}
    for path, source in modules:
        parts = PurePosixPath(path).with_suffix("").parts
        if SKIPPED.intersection(parts) or any(part.startswith("_") for part in parts[:1]):
            continue
        names = found.setdefault(parts[0], set())
        names.update(filter(_is_public, parts[1:]))
        names.update(names_of(source, parts[0]))
    return found


def wheel_modules(path: Path, package: str) -> Iterator[tuple[str, str]]:
    """The modules of ``package`` in the wheel at ``path``."""
    with zipfile.ZipFile(path) as wheel:
        for name in wheel.namelist():
            if name.startswith(f"{package}/") and name.endswith((".py", ".pyi")):
                yield name, wheel.read(name).decode("utf-8")


def stub_modules() -> Iterator[tuple[str, str]]:
    """The modules of the standard library in the stubs that mypy bundles."""
    root = Path(str(files("mypy") / "typeshed" / "stdlib"))
    for path in root.rglob("*.pyi"):
        yield path.relative_to(root).as_posix(), path.read_text(encoding="utf-8")


def find_wheel(folder: Path, digest: str) -> Path:
    """The file of ``folder`` with the SHA-256 ``digest``."""
    for path in folder.glob("*.whl"):
        if hashlib.sha256(path.read_bytes()).hexdigest() == digest:
            return path
    raise SystemExit(f"no wheel with the digest {digest} in {folder}; nothing was written")


def main() -> None:
    """Write the list."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheels", type=Path, required=True)
    options = parser.parse_args()
    kept = python_stdlib_names()  # the stubs also describe modules that are gone from Python
    found = {name: names for name, names in surface(stub_modules()).items() if name in kept}
    for package, _, _, digest in WHEELS:
        found |= surface(wheel_modules(find_wheel(options.wheels, digest), package))
    header = (
        "# What the standard library of Python and widely used packages export, by package.\n"
        f"# language-version: stubs of mypy {version('mypy')}; "
        + "; ".join(f"{name} {release}" for _, name, release, _ in WHEELS)
        + f"\n# generated: {datetime.now(UTC).date().isoformat()}\n"
        "# source: the stubs of the standard library that mypy bundles (typeshed, Apache-2.0) and\n"
        "#   the published wheels; names only\n"
        "# regenerate: python tools/gen_python_api_names.py --wheels DIR\n"
        "# one package per line with its names of four characters or more, sorted, unique; lines\n"
        "#   starting with # are comments\n"
    )
    lines = [f"{package}: {' '.join(sorted(names))}" for package, names in found.items() if names]
    TARGET.write_text(header + "\n".join(sorted(lines)) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
