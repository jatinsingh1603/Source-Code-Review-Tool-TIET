"""How close rewritten code is to the original, by four separate measures (#282).

Owning epic: E37.

The components are those of CodeBLEU (Ren et al., 2020), reported one by one and never averaged: a
payload that keeps the structure and hides the names scores high on syntax and low on words, and one
number would hide exactly that.

* ``ngram``: BLEU over runs of one to four tokens, with add-one smoothing and the brevity penalty;
* ``weighted_ngram``: the same with keywords counting five times as much as other single tokens;
* ``syntax``: the share of the subtrees of the original's parse tree that the rewrite also has,
  names and literals left out; ``None`` for a language without a parser;
* ``data_flow``: the share of the original's assignments from one name to another that the rewrite
  also has, with names replaced by the order in which they appear; ``None`` when there are none.
"""

import math
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from typing import Final

from codekavach.core.models import Language
from codekavach.eval.reidentification import TOKEN
from codekavach.parsing.parser import ParseUnavailableError, SourceTooLargeError, parse

COMPONENTS: Final = ("ngram", "weighted_ngram", "syntax", "data_flow")
KEYWORD_WEIGHT: Final = 5
_ORDER: Final = 4
KEYWORDS: Final = frozenset(
    {
        "and", "as", "assert", "async", "await", "break", "case", "catch", "class", "const",
        "continue", "def", "default", "del", "do", "elif", "else", "except", "export",
        "extends", "finally", "fn", "for", "foreach", "from", "func", "function", "global",
        "go", "if", "implements", "import", "in", "instanceof", "interface", "is", "lambda",
        "let", "new", "not", "or", "package", "pass", "private", "protected", "public", "raise",
        "return", "static", "struct", "super", "switch", "this", "throw", "throws", "try",
        "type", "typeof", "use", "var", "void", "while", "with", "yield",
    }
)  # fmt: skip
_ASSIGNED: Final = re.compile(
    r"^[^\n=;(){}]*?\b([^\W\d]\w*+)[ \t]*+(?::[^=\n]{1,60})?(?::=|=(?![=>]))[ \t]*+([^\n;]++)", re.M
)
_NAME: Final = re.compile(r"(?<![\w.\"'])[^\W\d]\w*+")


def tokens_of(code: str) -> list[str]:
    """The tokens of ``code`` without comments."""
    return [m.group() for m in TOKEN.finditer(code) if m.lastgroup != "comment"]


def _grams(tokens: Sequence[str], size: int) -> Counter[tuple[str, ...]]:
    return Counter(tuple(tokens[at : at + size]) for at in range(len(tokens) - size + 1))


def bleu(rewrite: Sequence[str], original: Sequence[str], *, keyword_weight: int = 1) -> float:
    """BLEU of ``rewrite`` against ``original``; keywords may weigh more among single tokens."""
    if not rewrite or not original:
        return 0.0
    logs: list[float] = []
    for size in range(1, min(_ORDER, len(original), len(rewrite)) + 1):
        ours, theirs = _grams(rewrite, size), _grams(original, size)

        def weight(gram: tuple[str, ...], size: int = size) -> int:
            return keyword_weight if size == 1 and gram[0] in KEYWORDS else 1

        shared = sum(count * weight(gram) for gram, count in (ours & theirs).items())
        total = sum(count * weight(gram) for gram, count in ours.items())
        # Add-one smoothing from two tokens on; without one shared token the score is zero.
        if size == 1 and shared == 0:
            return 0.0
        smooth = int(size > 1)
        logs.append(math.log((shared + smooth) / (total + smooth)))
    short = min(0.0, 1 - len(original) / len(rewrite))
    return math.exp(short + math.fsum(logs) / len(logs))


def _subtrees(code: str, language: Language) -> Counter[str] | None:
    try:
        parsed = parse("rewrite", language, code)
    except (ParseUnavailableError, SourceTooLargeError):
        return None
    if parsed.tree is None:
        return None
    found: Counter[str] = Counter()
    shape: dict[int, str] = {}
    waiting = [(parsed.tree.root_node, False)]
    while waiting:
        node, ready = waiting.pop()
        children = [child for child in node.named_children if "comment" not in child.type]
        if not ready:
            waiting.append((node, True))
            waiting.extend((child, False) for child in children)
            continue
        inner = "".join(shape[child.id] for child in children)
        text = f"({node.type}{inner})"
        # A deep tree is compared by the shape of its parts, not by one ever longer text.
        shape[node.id] = text if len(text) <= 400 else f"({node.type}:{len(children)})"
        if children:
            found[shape[node.id]] += 1
    return found


def syntax_match(rewrite: str, original: str, language: Language | None) -> float | None:
    """The share of the original's subtrees that the rewrite also has."""
    if language is None:
        return None
    theirs = _subtrees(original, language)
    ours = _subtrees(rewrite, language)
    if not theirs or ours is None:
        return None
    return sum((ours & theirs).values()) / sum(theirs.values())


def data_flow(code: str) -> Counter[tuple[int, int]]:
    """``(assigned, used)`` for each assignment, names numbered in the order they appear."""
    order: dict[str, int] = {}
    edges: Counter[tuple[int, int]] = Counter()
    plain = TOKEN.sub(
        lambda m: (
            " " if m.lastgroup == "comment" else ('""' if m.lastgroup == "text" else m.group())
        ),
        code,
    )
    for match in _ASSIGNED.finditer(plain):
        used = [name for name in _NAME.findall(match.group(2)) if name not in KEYWORDS]
        for name in (*used, match.group(1)):
            order.setdefault(name, len(order))
        for name in used:
            edges[order[match.group(1)], order[name]] += 1
    return edges


def data_flow_match(rewrite: str, original: str) -> float | None:
    """The share of the original's data-flow edges that the rewrite also has."""
    theirs = data_flow(original)
    if not theirs:
        return None
    return sum((data_flow(rewrite) & theirs).values()) / sum(theirs.values())


def compare(rewrite: str, original: str, language: Language | None) -> Mapping[str, float | None]:
    """The four components of ``rewrite`` against ``original``."""
    ours, theirs = tokens_of(rewrite), tokens_of(original)
    return {
        "ngram": bleu(ours, theirs),
        "weighted_ngram": bleu(ours, theirs, keyword_weight=KEYWORD_WEIGHT),
        "syntax": syntax_match(rewrite, original, language),
        "data_flow": data_flow_match(rewrite, original),
    }
