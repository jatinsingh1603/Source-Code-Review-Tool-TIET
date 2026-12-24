"""Escapes for HTML that a project writes itself (E17-02).

Owning epic: E17. The catalogues name the escapes of libraries. Many projects have a function of
their own that replaces ``<`` by ``&lt;`` and so on. ``escaped`` reads such replacements: a text in
which every ``<`` and every ``"`` was replaced can hold no markup, whatever the function is called.
Each character is noted as a mark of its own, because the usual form is a chain of replacements.

A replacement counts only when it changes every occurrence: ``text.replace('<', '&lt;')`` changes
the first one in JavaScript and all of them in Python. One that turns ``&lt;`` back into ``<`` takes
away what was found, also what an escape of a library did.
"""

import re
from dataclasses import replace
from typing import Final

from codekavach.analysis.taint.ir import Call, Const, Expr, Op
from codekavach.analysis.taint.state import Facts, Step, with_cleared, with_step
from codekavach.analysis.taint.strings import last_segment
from codekavach.core.models import TaintRole

WITHOUT: Final[dict[str, str]] = {
    "<": "without_lt",
    '"': "without_quote",
    "'": "without_apostrophe",
}
"""What it means that a character of HTML was replaced everywhere in a text (``replaced_in``)."""

_ENTITIES: Final[dict[str, str]] = {
    "&lt;": "<",
    "&#60;": "<",
    "&#x3c;": "<",
    "&quot;": '"',
    "&#34;": '"',
    "&#x22;": '"',
    "&#39;": "'",
    "&#039;": "'",
    "&#x27;": "'",
    "&apos;": "'",
}
_CLASS: Final = re.compile(r"(\[\^?(?:\\.|[^\]\\])+\])[+*]?", re.DOTALL)
_ONE_OF: Final = re.compile(r"\\?[<>&\"'`](?:\|\\?[<>&\"'`])*")
_ONE_TIME: Final = frozenset({"replaceFirst", "substr_replace"})
_FIRST_ONLY: Final = frozenset({"javascript", "typescript"})
_BY_PATTERN: Final = frozenset({"sub", "preg_replace", "preg_replace_callback"})


def replaced_in(pattern: str, replacement: str | None, *, regex: bool) -> frozenset[str]:
    """The characters of ``WITHOUT`` that no text holds after ``pattern`` was replaced in it.

    ``replacement`` is ``None`` for a function or a table. Its text is not known, so the pattern
    has to ask for ``&``, ``<`` and ``"`` together, which only an escape for HTML does.
    """
    entity = _ENTITIES.get((replacement or "").lower())
    if entity is not None and (not regex or len(pattern.strip("\\")) <= 1):
        return frozenset({entity})
    found: frozenset[str]
    if not regex:
        found = frozenset({pattern}) if pattern in WITHOUT else frozenset()
    elif (one_class := _CLASS.fullmatch(pattern)) is not None:
        listed = one_class[1][1:-1]
        if listed.startswith("^"):
            wide = "\\S" in listed or "\\W" in listed or "\\D" in listed
            found = frozenset() if wide else frozenset(c for c in WITHOUT if c not in listed)
            found = frozenset(c for c in found if not _in_range(c, listed[1:]))
        else:
            found = frozenset(c for c in WITHOUT if c in listed)
    else:
        whole = _ONE_OF.fullmatch(pattern)
        found = frozenset(c for c in WITHOUT if whole is not None and c in pattern)
    if replacement is None:
        return found if "&" in pattern and {"<", '"'} <= found else frozenset()
    return frozenset() if any(c in replacement for c in WITHOUT) else found


def _in_range(character: str, listed: str) -> bool:
    """Whether a range of a character class holds ``character`` (``[ -~]`` does)."""
    ranges = re.findall(r"([^\\])-([^\\])", listed, re.DOTALL)
    return any(first <= character <= last for first, last in ranges)


def escaped(facts: Facts, call: Call, language: str) -> Facts:
    """``facts`` of a text after the replacement ``call``; an escape for HTML is noted as one."""
    if any(_undoes(pattern, after) for pattern, after in _pairs(call)):
        lost = {"html", "html_attr", *WITHOUT.values()}
        return {o: replace(fact, cleared=fact.cleared - lost) for o, fact in facts.items()}
    marks = frozenset(WITHOUT[each] for each in _replaced(call, language))
    if not marks:
        return facts
    step = Step(TaintRole.SANITISER, call.location, "sanitiser that replaces the marks of HTML")
    out: Facts = {}
    for origin, fact in with_cleared(facts, marks).items():
        covers: frozenset[str] = frozenset()
        if {WITHOUT["<"], WITHOUT['"']} <= fact.cleared:
            covers = frozenset({"html", "html_attr"} if WITHOUT["'"] in fact.cleared else {"html"})
        noted = covers <= fact.cleared
        out |= {origin: fact} if noted else with_step({origin: fact}, replace(step, covers=covers))
    return out


def _undoes(pattern: Expr, after: Expr) -> bool:
    if not isinstance(pattern, Const) or not isinstance(after, Const) or after.kind != "str":
        return False
    text = (pattern.shape or "").strip("/g").lower()
    return text in _ENTITIES and after.shape == _ENTITIES[text]


def _replaced(call: Call, language: str) -> frozenset[str]:
    """The characters of ``WITHOUT`` that the result of ``call`` surely does not hold."""
    method = last_segment(call.callee.text)
    if method in _ONE_TIME or not _everywhere(call, method, language):
        return frozenset()
    found: set[str] = set()
    for pattern, after in _pairs(call):
        if not isinstance(pattern, Const) or pattern.shape is None:
            continue
        text = pattern.shape
        regex = method in _BY_PATTERN or (method == "replaceAll" and language == "java")
        if pattern.kind == "regex" or method.startswith("preg_"):
            text, _, flags = text[1:].rpartition(text[:1])
            if pattern.kind == "regex" and "g" not in flags:
                continue
            regex = True
        elif language in _FIRST_ONLY and method == "replace":
            continue
        if not isinstance(after, Const) or after.kind not in {"str", "function"}:
            continue
        found |= replaced_in(
            text, (after.shape or "") if after.kind == "str" else None, regex=regex
        )
    return frozenset(found)


def _everywhere(call: Call, method: str, language: str) -> bool:
    """Whether no argument says how many occurrences are replaced."""
    if any(name in {"count", "limit"} for name, _ in call.kwargs):
        return False
    if language == "python":
        return len(call.args) <= (3 if method == "sub" else 2)
    if method.startswith("preg_"):
        return len(call.args) <= 3
    # ``strings.Replace(s, old, new, -1)``: a number written without a sign is a limit
    return language != "go" or len(call.args) < 4 or not isinstance(call.args[3], Const)


def _pairs(call: Call) -> list[tuple[Expr, Expr]]:
    """What a call replaces, each with what by; several for lists and tables."""
    for at, pattern in enumerate(call.args[:2]):
        after = call.args[at + 1] if at + 1 < len(call.args) else None
        if isinstance(pattern, Const) and pattern.kind in {"str", "regex"} and after is not None:
            return [(pattern, after)]
        if not isinstance(pattern, Op) or pattern.style != "collection":
            continue
        rows = [each for each in pattern.operands if isinstance(each, Op)]
        if rows and all(row.operator == "pair" and len(row.operands) == 2 for row in rows):
            return [(row.operands[0], row.operands[1]) for row in rows]  # ``strtr($s, [...])``
        if isinstance(after, Op) and len(after.operands) == len(pattern.operands):
            return list(zip(pattern.operands, after.operands, strict=True))
        return [(each, after) for each in pattern.operands if isinstance(after, Const)]
    return []
