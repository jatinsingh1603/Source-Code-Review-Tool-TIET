"""How the text of a query ends, also when it is put together in several statements (E17-02).

Owning epic: E17. An escape such as ``mysqli_real_escape_string`` protects a value that stands
between quotes and no other, so the engine has to know the text in front of the value. That text
is often written by an earlier statement: ``$sql = "... WHERE id = "; $sql .= $id;``.

For each place that holds a text the state keeps how that text can end, as one of a few short
texts that ``stands_in_quotes`` answers for as for the whole one. There are only a few of them, so
a loop that makes a query longer settles after a few passes. Nothing here is a reason to clear a
value: the answer only takes away what an escape of quotes had cleared.
"""

from collections.abc import Iterable, Sequence
from typing import Final

from codekavach.analysis.taint.ir import MAX_SHAPE, Const, Expr, Op, Place
from codekavach.analysis.taint.state import NOT_READ, TaintState
from codekavach.analysis.taint.strings import UNREAD, quote_state, stands_in_quotes

MAX_VARIANTS: Final = 8
"""Most ways a text can read before only the endings are kept."""
NO_TEXT: Final = frozenset({""})


def ending(text: str) -> str:
    """The short text that stands for ``text`` when more is put behind it."""
    blank = UNREAD if "?" in text else ""
    shown = text.strip(" ?\\")
    if shown in {"", "'", '"'}:  # a lone quote ends a value or begins one: what follows says it
        return blank + shown
    closing, opening = quote_state(text)
    if opening:
        return f"={opening}"
    start = f"{closing} and " if closing else ""
    return f"{start}=" if stands_in_quotes(text) is False else f"{start}x "


def endings(texts: frozenset[str]) -> frozenset[str]:
    """The endings of all of ``texts``: what is worth keeping of them."""
    return frozenset(map(ending, texts))


def followed(before: frozenset[str], after: frozenset[str]) -> frozenset[str]:
    """Every text of ``before`` with every one of ``after`` behind it."""
    found = frozenset(first + second for first in before for second in after)
    return endings(found) if len(found) > MAX_VARIANTS else found


def texts_of(value: Expr, state: TaintState) -> frozenset[str]:
    """What the text of ``value`` can be; ``UNREAD`` stands for one the code does not show."""
    if isinstance(value, Place):
        return state.text_of(value)
    if isinstance(value, Const) and value.kind == "str" and value.shape is not None:
        return NOT_READ if len(value.shape) >= MAX_SHAPE else frozenset({value.shape})
    if isinstance(value, Op) and (value.is_string or value.operator == "+"):
        return joined(value.operands, state)
    if isinstance(value, Op) and value.style == "bool" and value.operands:  # one or the other
        return frozenset().union(*(texts_of(operand, state) for operand in value.operands))
    return NOT_READ


def joined(
    parts: Sequence[Expr], state: TaintState, before: frozenset[str] = NO_TEXT
) -> frozenset[str]:
    """The texts of ``parts`` one behind the other, all of them behind ``before``."""
    for part in parts:
        before = followed(before, texts_of(part, state))
    return before


def quoted_behind(texts: Iterable[str]) -> bool | None:
    """Whether a value behind one of ``texts`` stands between quotes; ``None`` if it is not said.

    Where one way through the code opens a quote and another does not, the program decides itself
    whether the value needs one (``$quote = is_numeric($id) ? '' : "'"``).
    """
    answers = {stands_in_quotes(text) for text in texts}
    if True in answers:
        return True if len(answers) == 1 else None
    return False if False in answers else None


__all__ = ["NO_TEXT", "ending", "endings", "followed", "joined", "quoted_behind", "texts_of"]
