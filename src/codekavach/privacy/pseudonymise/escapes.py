r"""Characters written as a number or a name inside a string: ``\u0041``, ``\x41``, ``\101``.

Owning epic: E09. Normative layout: docs/ARCHITECTURE.md section 3.

A client's text can stand in a literal as escape sequences: a file kept in ASCII writes every
Hindi, Arabic or accented word that way, and a key is often a row of ``\x`` bytes. An escape that
names a letter, a digit or any other byte of such text is replaced by the escape of ``x`` in the
same form. What stays is what a reviewer reads as syntax: the control characters of the C escapes,
ASCII punctuation, and the spaces, separators and direction marks of Unicode (invariant I6).
"""

import re
import unicodedata
from collections.abc import Iterator
from typing import Final

from codekavach.parsing.escapes import ESCAPE

_FILLER_CODE: Final = 0x78  # x
_CONTROLS: Final = frozenset({0x00, *range(0x07, 0x0E), 0x1B, 0x20, 0x7F})
_ASCII_END: Final = 0x80
_LAST: Final = 0x10FFFF
_KEPT_CATEGORIES: Final = ("P", "S", "Z")
_ONE_BYTE_OCTAL: Final = 3


def _is_syntax(code: int, *, unicode: bool) -> bool:
    """Whether the character ``code`` is no part of a word, a number or a key."""
    if code < _ASCII_END:
        return code in _CONTROLS or not (chr(code).isalnum() or code < 0x20)
    if not unicode or code > _LAST:
        return False  # a byte of an encoding or of a key
    category = unicodedata.category(chr(code))
    return category.startswith(_KEPT_CATEGORIES) or category == "Cf"


def _filled(digits: str) -> str:
    return format(_FILLER_CODE, "x").zfill(len(digits)) if len(digits) > 1 else "1"


def _hide_braced(name: str, body: str) -> str:
    r"""``\u{61 62}``: every code point of the braces."""
    codes = [code for code in re.split(r"[ \t_]+", body) if code]
    if all(_is_syntax(int(code, 16), unicode=True) for code in codes):
        return f"\\{name}{{{body}}}"
    return f"\\{name}{{" + " ".join(_filled(code) for code in codes) + "}"


def hide_escape(escape: str) -> str:  # noqa: PLR0911 - one return for each form of escape
    """``escape`` as it may be shown: itself when it is syntax, else the escape of ``x``."""
    mark, digits = escape[1], escape[2:]
    if mark == "N" and digits:
        try:
            code = ord(unicodedata.lookup(digits.strip("{}")))
        except (KeyError, TypeError):
            return r"\u0078"
        return escape if _is_syntax(code, unicode=True) else r"\u0078"
    if mark in "xuU" and digits.startswith("{"):
        return _hide_braced(mark, digits[1:-1])
    if mark in "xuU" and digits:
        if _is_syntax(int(digits, 16), unicode=mark != "x"):
            return escape
        return f"\\{mark}{_filled(digits)}"
    if mark.isdigit():
        octal = escape[1:]
        if mark in "89" or _is_syntax(int(octal, 8), unicode=False):
            return escape
        return "\\170" if len(octal) == _ONE_BYTE_OCTAL else "\\" + "60"[-len(octal) :]
    return escape


def hide_escapes(text: str) -> str:
    """``text`` with every escape sequence in it hidden as ``hide_escape`` does."""
    return ESCAPE.sub(lambda match: hide_escape(match.group(0)), text)


def split_escapes(text: str) -> Iterator[tuple[str, bool]]:
    """The pieces of ``text`` in order, each with whether it is an escape sequence."""
    position = 0
    for match in ESCAPE.finditer(text):
        if match.start() > position:
            yield text[position : match.start()], False
        yield match.group(0), True
        position = match.end()
    if position < len(text):
        yield text[position:], False


__all__ = ["hide_escape", "hide_escapes", "split_escapes"]
