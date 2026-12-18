"""Slice-shape uniqueness prototype (research only; E26-01, metric M5).

Usage: ``uv run python tools/research/shape_signature.py [ROOT] [--threshold T] [--json]``.

For every Python function under ``ROOT`` (default: the bundled sample application in
``fixtures/kavachbank``) the signature is the set of AST node-type 5-grams of a pre-order walk of
its body, with every leaf text removed: names, attributes, constants and comments never enter it,
so two functions that differ only in their names and literals have the same signature. A
function's ``k`` is the number of functions in the corpus (itself included) whose signature has a
Jaccard similarity of at least the threshold with its own, the k-anonymity reading of metric M5.

The corpus here is the scanned tree itself, because no public corpus is vendored (licence rules in
``docs/research/INSIGHTS.md`` section 6). So the figures say how distinctive each function is
within its own repository, which is a lower bound on how distinctive it is against public code
only if the public corpus is no more varied than the repository: the prototype is not a control.
See ``docs/research/notes/slice-shape-k-anonymity.md``.
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

N = 5
DEFAULT_THRESHOLD = 0.8
DEFAULT_ROOT = Path(__file__).resolve().parents[2] / "fixtures" / "kavachbank"
_LEAVES = (ast.Name, ast.Constant, ast.alias, ast.arg, ast.expr_context, ast.operator)


@dataclass(frozen=True, slots=True)
class Shape:
    """One function's place and its node-type 5-gram set; the place never leaves the tool."""

    where: str
    nodes: int
    grams: frozenset[tuple[str, ...]]


def _walk(node: ast.AST) -> Iterator[str]:
    yield type(node).__name__
    for child in ast.iter_child_nodes(node):
        if isinstance(child, _LEAVES):
            yield type(child).__name__  # the kind of leaf, never its text
            continue
        yield from _walk(child)


def shapes(root: Path) -> list[Shape]:
    """The shape of every function or method of the Python files under ``root``."""
    found: list[Shape] = []
    for path in sorted(root.rglob("*.py")):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                types = [t for stmt in node.body for t in _walk(stmt)]
                grams = frozenset(tuple(types[i : i + N]) for i in range(len(types) - N + 1))
                where = f"{path.relative_to(root)}:{node.lineno}"
                found.append(Shape(where, len(types), grams))
    return found


def jaccard(a: frozenset[tuple[str, ...]], b: frozenset[tuple[str, ...]]) -> float:
    """Jaccard similarity of two 5-gram sets; two empty sets are identical."""
    if not a and not b:
        return 1.0
    return len(a & b) / len(a | b)


def k_values(found: list[Shape], threshold: float) -> list[int]:
    """For each shape, how many shapes of ``found`` (itself included) are at least as similar."""
    return [sum(1 for other in found if jaccard(s.grams, other.grams) >= threshold) for s in found]


def summary(root: Path, threshold: float) -> dict[str, object]:
    """The figures the research note reports."""
    found = shapes(root)
    ks = k_values(found, threshold)
    large = [s for s in found if s.nodes >= 40]
    large_ks = [k for s, k in zip(found, ks, strict=True) if s.nodes >= 40]
    return {
        "functions": len(found),
        "threshold": threshold,
        "unique_k1": sum(1 for k in ks if k == 1),
        "k_at_most_2": sum(1 for k in ks if k <= 2),
        "max_k": max(ks, default=0),
        "functions_40_nodes_or_more": len(large),
        "unique_k1_40_nodes_or_more": sum(1 for k in large_ks if k == 1),
    }


def main(argv: list[str] | None = None) -> int:
    """Print the summary for ``ROOT``."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("root", nargs="?", type=Path, default=DEFAULT_ROOT)
    parser.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    result = summary(args.root, args.threshold)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        for key, value in result.items():
            print(f"{key}: {value}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
