"""The structure of a function as keyed fingerprints, whatever its names and layout.

Owning epic: E25.

``units_of`` reads the syntax tree of a file and gives one ``Unit`` per named function, plus one for
the code outside every function. The tokens of a unit are the leaves of the tree with

* every identifier replaced by ``I`` and every literal by ``V``,
* comments, documentation strings and import statements left out,
* commas, semicolons and the brackets around an expression left out, because a formatter adds and
  removes them.

Renaming, reformatting, another comment and another constant therefore give the same tokens. Runs of
``GRAM`` tokens are hashed with BLAKE2b under the store's key, and of every ``WINDOW`` consecutive
hashes the smallest is kept ("winnowing", Schleimer, Wilkerson and Aiken, 2003): any shared run of
``GRAM + WINDOW - 1`` tokens leaves at least one common fingerprint, wherever it sits.

A unit of fewer than ``MIN_TOKENS`` tokens (``MIN_TOKENS_OUTSIDE`` outside a function), or whose
runs are so alike that fewer than ``MIN_PRINTS`` fingerprints are left (a table of constants), has
none: a getter looks like every other getter. The hash is keyed, so the numbers say nothing to a
reader without the key.
"""

from bisect import bisect_left, bisect_right
from collections import deque
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from hashlib import blake2b
from typing import ClassVar, Final

from tree_sitter import Node

from codekavach.core.models import DataClassification
from codekavach.parsing.functions import function_ranges
from codekavach.parsing.models import ParsedFile
from codekavach.parsing.spec import REGISTRY, UnknownLanguageError

GRAM: Final = 20
WINDOW: Final = 8
MIN_TOKENS: Final = 60
MIN_TOKENS_OUTSIDE: Final = 150  # tables of constants look alike sooner than functions do
MIN_PRINTS: Final = 8
DIGEST_BYTES: Final = 8
_IDENTIFIER: Final = "I"
_VALUE: Final = "V"
_DROPPED: Final = frozenset({",", ";", ""})
_IMPORTS: Final = frozenset(
    {
        "package_clause",
        "package_declaration",
        "preproc_include",
        "using_directive",
        "namespace_use_declaration",
        "use_declaration",
    }
)
_VALUE_PARTS: Final = (
    "string",
    "char",
    "number",
    "integer",
    "float",
    "literal",
    "regex",
    "heredoc",
)


@dataclass(frozen=True, slots=True)
class Unit:
    """One function, or the code of a file outside its functions, as fingerprints."""

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    name: str  # the qualified name; "" for the code outside every function. Never stored.
    start_line: int
    end_line: int
    tokens: int
    prints: frozenset[bytes]


def _is_import(node: Node) -> bool:
    return node.is_named and ("import" in node.type or node.type in _IMPORTS)


def _is_documentation(node: Node) -> bool:
    """A statement that is a string and nothing else: documentation, not code."""
    if node.type != "expression_statement" or node.named_child_count != 1:
        return False
    only = node.named_children[0]
    return only.type in {"string", "concatenated_string"}


def _word(node: Node) -> str | None:
    """The token of ``node`` when the walk stops there, or ``None`` when it goes on below it."""
    kind = node.type
    if not node.is_named:
        return kind if node.child_count == 0 else None
    if any(part in kind for part in _VALUE_PARTS) and "list" not in kind and "type" not in kind:
        if node.child_count == 0 or "string" in kind or "char" in kind or "heredoc" in kind:
            return _VALUE
        return None  # composite_literal, literal_element: code around values
    if node.child_count:
        return None
    if "identifier" in kind or kind in {"name", "variable_name", "constant"}:
        return _IDENTIFIER
    return kind


def tokens_of(parsed: ParsedFile) -> list[tuple[str, int]]:
    """``(token, line)`` over the whole file, in source order; lines start at 1."""
    if parsed.tree is None:
        return []
    found: list[tuple[str, int]] = []
    stack = [parsed.tree.root_node]
    while stack:
        node = stack.pop()
        if "comment" in node.type or _is_import(node) or _is_documentation(node):
            continue
        word = _word(node)
        if word is None:
            bare = node.type == "parenthesized_expression"
            stack.extend(reversed(node.named_children if bare else node.children))
        elif word not in _DROPPED:
            found.append((word, node.start_point[0] + 1))
    return found


def _winnow(hashes: Sequence[bytes]) -> frozenset[bytes]:
    """The smallest hash of every ``WINDOW`` consecutive ones."""
    if len(hashes) <= WINDOW:
        return frozenset([min(hashes)] if hashes else ())
    kept: set[bytes] = set()
    queue: deque[int] = deque()
    for at, value in enumerate(hashes):
        while queue and hashes[queue[-1]] >= value:
            queue.pop()
        queue.append(at)
        if queue[0] <= at - WINDOW:
            queue.popleft()
        if at >= WINDOW - 1:
            kept.add(hashes[queue[0]])
    return frozenset(kept)


def fingerprints(tokens: Sequence[str], key: bytes, *, least: int = MIN_TOKENS) -> frozenset[bytes]:
    """The winnowed fingerprints of ``tokens`` under ``key``; none when they say too little."""
    if len(tokens) < least:
        return frozenset()
    hashes = [
        blake2b(
            "\x1f".join(tokens[at : at + GRAM]).encode("utf-8"), key=key, digest_size=DIGEST_BYTES
        ).digest()
        for at in range(len(tokens) - GRAM + 1)
    ]
    kept = _winnow(hashes)
    return kept if len(kept) >= MIN_PRINTS else frozenset()


def _spans(parsed: ParsedFile) -> Iterator[tuple[str, int, int]]:
    try:
        spec = REGISTRY.get(parsed.language)
    except UnknownLanguageError:
        spec = None
    for each in function_ranges(parsed, spec):
        yield each.qualified_name, each.full.start_line, each.full.end_line


def units_of(parsed: ParsedFile, key: bytes) -> tuple[Unit, ...]:
    """Every function of ``parsed`` and the code around them, with their fingerprints."""
    tokens = tokens_of(parsed)
    if not tokens:
        return ()
    lines = [line for _, line in tokens]
    spans = list(_spans(parsed))
    units: list[Unit] = []
    covered: set[int] = set()
    for name, start, end in spans:
        inside = [word for word, _ in tokens[bisect_left(lines, start) : bisect_right(lines, end)]]
        units.append(Unit(name, start, end, len(inside), fingerprints(inside, key)))
        covered.update(range(start, end + 1))
    rest = [word for word, line in tokens if line not in covered]
    if rest:
        prints = fingerprints(rest, key, least=MIN_TOKENS_OUTSIDE)
        units.append(Unit("", lines[0], lines[-1], len(rest), prints))
    return tuple(units)
