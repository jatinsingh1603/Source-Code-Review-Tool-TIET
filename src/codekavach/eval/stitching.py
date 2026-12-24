"""Rebuild the call graph and the files from what payloads share (#282).

Owning epic: E37.

A provider that keeps the payloads of a scan can join two of them on a name they share. This attack
does it with nothing but the text: it finds the functions a payload defines, the project functions
their bodies call and the file label they stand under, and merges the payloads on equal names.
What it rebuilt is then compared with the call graph and the symbol table of the scan.

* **call edges**: precision and recall of caller-callee pairs, against the edges between functions
  the project defines;
* **file groups**: precision and recall of pairs of functions said to be in the same file;
* **largest component**: the share of the project's functions that hang together in the largest
  piece of the rebuilt graph.

With one pseudonym per name and scan the pieces of different payloads join. With fresh pseudonyms
per request the same function has another name in each payload, nothing joins across them, and the
largest component is what one payload shows. The reader is a set of patterns, not a parser: it does
what is cheap at a large scale, so the figures are a lower bound.
"""

import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from itertools import combinations
from typing import Any, Final

from codekavach.eval.scoring import mean

_DEFINED: Final = re.compile(
    # A keyword that defines a function, or a typed method head that opens a block on its line.
    r"^[ \t]*+(?:(?:export|default|async|public|private|protected|internal|static|final|override"
    r"|suspend)[ \t]++)*+(?:"
    r"(?:def|function|func|fun|fn|sub)\b[ \t]*+(?:\([^)\n]*\)[ \t]*+)?"
    r"(?P<keyword>[^\W\d]\w*+)[ \t]*+\("
    r"|(?:const|let|var)[ \t]++(?P<bound>[^\W\d]\w*+)[ \t]*+=[ \t]*+(?:async[ \t]*+)?"
    r"(?:function\b|\([^)\n]*\)[ \t]*+=>|[^\W\d]\w*+[ \t]*+=>)"
    r"|(?:[\w<>\[\],.?]++[ \t]++)?(?P<method>[^\W\d]\w*+)[ \t]*+\([^;\n]*\)[^;=\n]*\{[ \t]*+$"
    r")",
    re.MULTILINE,
)
_CALLED: Final = re.compile(r"(?<![\w])([^\W\d]\w*+)[ \t]*+\(")
_FILE: Final = re.compile(r"^[ \t]*+(?:#|//|--|/\*|<!--)[ \t]*+(file_\d++)\b", re.MULTILINE)
_NOT_FUNCTIONS: Final = frozenset(
    {"if", "for", "while", "switch", "catch", "return", "function", "with", "elif", "and", "or"}
)

Edge = tuple[str, str]


@dataclass
class Rebuilt:
    """The graph read from the payloads, over whatever names they use."""

    functions: set[str] = field(default_factory=set)
    edges: set[Edge] = field(default_factory=set)
    files: list[set[str]] = field(default_factory=list)
    components: list[set[str]] = field(default_factory=list)
    """What hangs together by calls. Decided on the names of the payloads: two pseudonyms of one
    function are two functions to the reader, whatever the vault knows."""


def _groups(pairs: Iterable[tuple[str, str]], nodes: Iterable[str]) -> list[set[str]]:
    """The connected components of ``nodes`` joined by ``pairs``."""
    parent = {node: node for node in nodes}

    def top(node: str) -> str:
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    for left, right in pairs:
        parent[top(left)] = top(right)
    found: dict[str, set[str]] = defaultdict(set)
    for node in parent:
        found[top(node)].add(node)
    return list(found.values())


def rebuild(payloads: Sequence[str], is_name: Callable[[str], bool], *, labels: bool) -> Rebuilt:
    """The functions, calls and files the payloads show.

    ``is_name`` tells a name of the project from one of a library. ``labels`` says that a file label
    names the same file in every payload; at L1 it only numbers the files of its own payload.
    """
    found = Rebuilt()
    members: dict[str, set[str]] = defaultdict(set)
    for number, text in enumerate(payloads):
        starts = [(match.start(), match.group(1)) for match in _FILE.finditer(text)]
        heads = [
            (match.start(), match.end(), name)
            for match in _DEFINED.finditer(text)
            if (name := match["keyword"] or match["bound"] or match["method"])
            and name not in _NOT_FUNCTIONS
            and is_name(name)
        ]
        for at, (start, end, name) in enumerate(heads):
            found.functions.add(name)
            stop = heads[at + 1][0] if at + 1 < len(heads) else len(text)
            for call in _CALLED.finditer(text, end, stop):
                callee = call.group(1)
                if callee not in _NOT_FUNCTIONS and callee != name and is_name(callee):
                    found.edges.add((name, callee))
            label = next((name_ for begin, name_ in reversed(starts) if begin <= start), "file")
            members[label if labels else f"{number}/{label}"].add(name)
    found.functions |= {name for edge in found.edges for name in edge}
    if labels:
        found.files = list(members.values())
    else:
        # Without a label that holds across payloads, two that define one name are one file.
        joins = [
            (first, other)
            for names in members.values()
            for first, *rest in [sorted(names)]
            for other in rest
        ]
        found.files = _groups(joins, {name for names in members.values() for name in names})
    found.components = _groups(found.edges, found.functions)
    return found


def _quality(right: int, said: int, true: int) -> dict[str, Any]:
    precision = right / said if said else None
    recall = right / true if true else None
    both = (precision or 0.0) + (recall or 0.0)
    return {
        "said": said,
        "true": true,
        "right": right,
        "precision": None if precision is None else mean([precision]),
        "recall": None if recall is None else mean([recall]),
        "f1": round(2 * (precision or 0.0) * (recall or 0.0) / both, 4) if both else 0.0,
    }


def _pairs(groups: Iterable[Iterable[str]]) -> set[Edge]:
    return {pair for group in groups for pair in combinations(sorted(set(group)), 2)}


def score(
    found: Rebuilt,
    names: Mapping[str, str],
    edges: Iterable[Edge],
    files: Mapping[str, Iterable[str]],
) -> dict[str, Any]:
    """Compare ``found`` with the truth; ``names`` gives the original of each name it uses.

    ``edges`` are the calls between functions of the project and ``files`` the functions each file
    defines, all as simple names. What was said is counted on the names of the payloads and what is
    right on the originals, so one call found under three pseudonyms is right once and said thrice.
    """
    truth_edges = set(edges)
    functions = {name for group in files.values() for name in group}
    said, true = _pairs(found.files), _pairs(files.values())
    pairs = {tuple(sorted((names[left], names[right]))) for left, right in said}
    calls = {(names[caller], names[callee]) for caller, callee in found.edges}
    largest = max(
        (len({names[name] for name in group} & functions) for group in found.components), default=0
    )
    return {
        "call_edges": _quality(len(calls & truth_edges), len(found.edges), len(truth_edges)),
        "file_groups": _quality(len(pairs & true), len(said), len(true)),
        "largest_component": largest,
        "largest_component_share": round(largest / len(functions), 4) if functions else 0.0,
    }


def simple_name(qualified: str) -> str:
    """The last part of a qualified name (``app.Desk.rate`` or ``Desk#rate``)."""
    return re.split(r"[.#:/]", qualified)[-1]
