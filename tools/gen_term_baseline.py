"""Generate ``src/codekavach/privacy/detect/data/term_baseline.tsv`` (E08-04).

Usage: ``uv run python tools/gen_term_baseline.py [--source DIR ...] [--out PATH] [--min-count N]``.

The table gives, for each sub-word, its share of all sub-words in general code. The domain-term
miner compares a repository's rate with it (``mine_domain_terms``). Two kinds of text are counted
together, because the miner reads names and strings:

- identifiers: names, attributes, arguments and imports;
- docstrings: the plain English that programmers write about code, so that ``recent`` or ``reason``
  is not taken for a business word.

The default sources are the standard library of the Python that runs this script and the
permissively licensed libraries of ``PACKAGES`` as ``uv.lock`` installs them. Only counts of
lower-case words of at least four letters that occur at least ``--min-count`` times are written: no
source text is copied into the table.

Limits worth knowing: the source is Python only, so a word that is common in Java or Go code but
in neither Python code nor its documentation scores higher than it deserves.

The output is deterministic apart from the ``generated`` date, which can be fixed with
``--date``. This is development tooling and is not shipped in the package.
"""

import argparse
import ast
import sys
import sysconfig
from collections import Counter
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime
from importlib.metadata import packages_distributions, version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from codekavach.parsing.subtokens import split_subtokens  # noqa: E402 - src must be importable

DEFAULT_OUT = ROOT / "src" / "codekavach" / "privacy" / "detect" / "data" / "term_baseline.tsv"
SKIPPED_DIRS = frozenset({"test", "tests", "idlelib", "lib2to3", "site-packages", "__pycache__"})
# Libraries of the locked environment, one per common purpose: web, HTTP, databases, validation,
# cryptography, templates, configuration, logging, terminals and dates.
PACKAGES = (
    "alembic", "anyio", "attr", "click", "cryptography", "dateutil", "fastapi", "filelock", "h11",
    "httpcore", "httpx", "jinja2", "jsonschema", "platformdirs", "pluggy", "pydantic",
    "pydantic_settings", "requests", "rich", "sqlalchemy", "starlette", "structlog", "typer",
    "urllib3", "uvicorn", "yaml",
)  # fmt: skip
MIN_TERM_LENGTH = 4
MIN_WORD_LENGTH = 2


def identifiers(tree: ast.AST) -> Iterator[str]:
    """Every name a module defines or uses, once per occurrence."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            yield node.id
        elif isinstance(node, ast.Attribute):
            yield node.attr
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            yield node.name
        elif isinstance(node, ast.arg | ast.keyword):
            if node.arg:
                yield node.arg
        elif isinstance(node, ast.alias):
            yield node.asname or node.name.split(".")[-1]
        elif isinstance(node, ast.Global | ast.Nonlocal):
            yield from node.names


def docstrings(tree: ast.AST) -> Iterator[str]:
    """The docstring of the module and of every class and function."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
            text = ast.get_docstring(node, clean=False)
            if text:
                yield text


def package_dirs() -> list[tuple[str, Path]]:
    """``(name and version, directory)`` of each library of ``PACKAGES``."""
    owners = packages_distributions()
    root = Path(sysconfig.get_paths()["purelib"])
    return [(f"{owners[name][0]} {version(owners[name][0])}", root / name) for name in PACKAGES]


def source_files(root: Path) -> Iterator[Path]:
    """The ``.py`` files under ``root``, in sorted order, skipping tests and vendored trees."""
    for path in sorted(root.rglob("*.py")):
        if not SKIPPED_DIRS & set(path.relative_to(root).parts):
            yield path


def count_words(root: Path) -> tuple[Counter[str], int, int]:
    """``(counts of eligible words, total alphabetic words, files read)``."""
    counts: Counter[str] = Counter()
    total = files = 0
    for path in source_files(root):
        try:
            tree = ast.parse(path.read_bytes())
        except (SyntaxError, ValueError, OSError):
            continue
        files += 1
        for name in (*identifiers(tree), *docstrings(tree)):
            for piece in split_subtokens(name):
                word = piece.lower()
                if len(word) >= MIN_WORD_LENGTH and word.isalpha() and word.isascii():
                    total += 1
                    if len(word) >= MIN_TERM_LENGTH:
                        counts[word] += 1
    return counts, total, files


def render(
    counts: Counter[str], total: int, files: int, *, sources: str, min_count: int, date: str
) -> str:
    """The table text: a header of ``# key: value`` lines, then sorted ``word<TAB>rate`` lines."""
    kept = {word: n for word, n in counts.items() if n >= min_count}
    header = [
        "# Sub-word rates in general code: the baseline of the domain-term miner (E08-04).",
        f"# source: {sources}; identifiers and docstrings",
        f"# files: {files}",
        f"# total_words: {total}",
        f"# min_count: {min_count}",
        f"# floor_rate: {1 / (2 * total):.3e}",
        f"# generated: {date}",
        "# generator: tools/gen_term_baseline.py; a rate is occurrences divided by total_words.",
        "# licence: the table holds counts of words, not source text. The sources are under",
        "#   PSF-2.0, MIT, BSD and Apache-2.0 licences.",
    ]
    rows = [f"{word}\t{kept[word] / total:.4e}" for word in sorted(kept)]
    return "\n".join([*header, *rows]) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    """Read the source tree and write the table."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else "")
    parser.add_argument("--source", type=Path, action="append", help="instead of the default")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--min-count", type=int, default=5)
    parser.add_argument("--date", default=datetime.now(UTC).date().isoformat())
    args = parser.parse_args(argv)
    python = ".".join(str(part) for part in sys.version_info[:3])
    found = [(source.name, source) for source in args.source or ()] or [
        (f"CPython standard library {python}", Path(sysconfig.get_paths()["stdlib"])),
        *package_dirs(),
    ]
    counts: Counter[str] = Counter()
    total = files = 0
    for name, root in found:
        words, seen, read = count_words(root)
        if not seen:
            print(f"no Python source found for {name}", file=sys.stderr)
            return 2
        counts += words
        total += seen
        files += read
    sources = ", ".join(name for name, _ in found)
    text = render(counts, total, files, sources=sources, min_count=args.min_count, date=args.date)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(text.encode("utf-8"))
    print(f"{len(text.splitlines())} lines from {files} files, {total} words")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
