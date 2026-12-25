"""Which arguments of a database call select the record, and which are only stored in it (E17).

Owning epic: E17. ``UPDATE orders SET seen_by = ? WHERE id = ?`` names the caller and still changes
the order of anybody, because the caller is a value that is written. ``selecting`` leaves such
values out: the part of an SQL text before its ``WHERE``, the ``data`` of an object with a
``where``, what is given to ``update`` at the end of a query, and the ``defaults`` of Django.
What cannot be told apart, such as parameters kept in a variable, is kept.
"""

import re
from collections.abc import Callable
from typing import Final

from codekavach.analysis.authz import words
from codekavach.analysis.authz.values import member_of
from codekavach.analysis.taint.ir import Call, Const, Expr, Op, Place

CHANGES: Final = frozenset({"update", "replace", "modify", "patch"})
SELECTORS: Final = frozenset({"where", "filter", "key", "id", "pk"})
STORED: Final = frozenset({"defaults", "create_defaults"})
_VERB: Final = re.compile(r"\s*(insert|update|replace|merge)\b", re.IGNORECASE)
_WHERE: Final = re.compile(r"\bwhere\b", re.IGNORECASE)
_QUOTED: Final = re.compile(r"'[^']*'")
_PLACEHOLDER: Final = re.compile(r"\$\d+|%\(\w+\)s|%s|\?|(?<![:\w]):\w+|@\w+")

Made = Callable[[str], Call | None]


def selecting(call: Call, made: Made) -> list[Expr]:
    """The arguments of ``call`` that decide which records it reaches; all when it is not known.

    ``made`` gives the call behind a temporary name, for ``execute(text("UPDATE ..."))``.
    """
    every = [*call.args, *(value for name, value in call.kwargs if name not in STORED)]
    pieces = _sql(call.args[0], made) if call.args else None
    if pieces is not None:
        return _of_statement(call, pieces, every)
    if not CHANGES & set(words.words(call.callee.text)):
        return every
    for value in call.args:
        where = member_of(value, "where") if isinstance(value, Op) else None
        if where is not None:
            return [where]
    named = [value for name, value in call.kwargs if name.lower() in SELECTORS]
    if named or len(call.args) > 1:
        return [*call.args[:1], *named]
    if call.receiver is not None and call.receiver.base.startswith("$"):
        return []  # ``Order.objects.filter(id=order_id).update(seen_by=user)``
    return every


def _sql(value: Expr, made: Made) -> list[Expr] | None:
    """The pieces of an SQL text that writes; ``None`` for any other value."""
    if isinstance(value, Place):
        inner = made(value.text) if value.base.startswith("$") else None
        return _sql(inner.args[0], made) if inner is not None and inner.args else None
    pieces = _flat(value)
    first = pieces[0] if pieces else None
    text = first.shape if isinstance(first, Const) and first.kind == "str" else None
    return pieces if text and _VERB.match(text) else None


def _flat(value: Expr) -> list[Expr]:
    if isinstance(value, Op) and value.is_string:
        return [piece for operand in value.operands for piece in _flat(operand)]
    return [value]


def _of_statement(call: Call, pieces: list[Expr], every: list[Expr]) -> list[Expr]:
    before, after, inside = _split(pieces)
    if not _WHERE.search(_text(pieces)):
        return []  # it adds a row, or changes all of them
    given = call.args[1] if len(call.args) > 1 else None
    listed = isinstance(given, Op) and given.operator in {"array", "list", "tuple"}
    items = given.operands if isinstance(given, Op) and listed else call.args[1:]
    marks = _PLACEHOLDER.findall(after)
    if any(mark.startswith("$") for mark in marks):
        wanted = [int(mark[1:]) - 1 for mark in marks if mark.startswith("$")]
        return [*inside, *(items[at] for at in wanted if at < len(items))]
    names = {mark[2:-2] if mark.startswith("%(") else mark[1:] for mark in marks}
    if isinstance(given, Op) and given.operator in {"dictionary", "object"}:
        return [*inside, *(v for name in sorted(names) if (v := member_of(given, name)))]
    if call.kwargs and not call.args[1:]:
        return [*inside, *(value for name, value in call.kwargs if name in names)]
    skipped = sum(mark in {"?", "%s"} for mark in _PLACEHOLDER.findall(before))
    total = skipped + sum(mark in {"?", "%s"} for mark in marks)
    if total != len(items):  # the parameters are in a variable
        return [*inside, *every[1:]]
    return [*inside, *items[skipped:]]


def _text(pieces: list[Expr]) -> str:
    """The fixed text of the statement, without what stands in quotes."""
    text = " ".join(p.shape or "" for p in pieces if isinstance(p, Const) and p.kind == "str")
    return _QUOTED.sub("''", text)


def _split(pieces: list[Expr]) -> tuple[str, str, list[Expr]]:
    """The text before and after the first ``WHERE``, and the values written in after it."""
    before = ""
    for at, piece in enumerate(pieces):
        if not (isinstance(piece, Const) and piece.kind == "str"):
            continue
        text = _QUOTED.sub("''", piece.shape or "")
        found = _WHERE.search(text)
        if found is not None:
            rest = pieces[at + 1 :]
            values: list[Expr] = [item for item in rest if not isinstance(item, Const)]
            return before + text[: found.start()], f"{text[found.start() :]} {_text(rest)}", values
        before += f"{text} "
    return before, "", []


__all__ = ["selecting"]
