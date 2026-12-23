r"""Escape sequences inside string literals: where they are, and what a literal says without them.

Owning epic: E07.

Most grammars give an escape sequence a node of its own, so the pieces of a string between two
escapes are plain text. Python and Kotlin give one content node that holds the escapes as written.
A reader of that text has to know that ``"a\tword"`` holds a tab and ``word``, not ``tword``, and
that its backslash is no path separator. ``ESCAPE`` finds the sequences and ``without_escapes``
gives a text of the same words to classify by.
"""

import re
from typing import Final

from tree_sitter import Node as TSNode

# A character written as a number or a name, a line continuation, or one escaped character.
ESCAPE: Final = re.compile(
    r"\\(?:x\{[0-9A-Fa-f]*\}|x[0-9A-Fa-f]+|u\{[0-9A-Fa-f \t_]*\}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}"
    r"|N\{[^}]*\}|[0-7]{1,3}|\r?\n|.)",
    re.DOTALL,
)
_PHP_INTERPOLATED: Final = frozenset({"encapsed_string", "heredoc_body"})
_SPACES: Final = frozenset("abfnrtv\n\r")


def _plain(match: re.Match[str]) -> str:
    mark = match.group(0)[1]
    if mark in "xuUN" or mark.isdigit():
        return "x"
    return " " if mark in _SPACES else mark


def without_escapes(text: str) -> str:
    """``text`` with each escape read: a control character as a space, a coded one as ``x``."""
    return ESCAPE.sub(_plain, text)


def holds_escapes(node: TSNode) -> bool:
    """Whether the text of the content node ``node`` holds escape sequences as written."""
    if any(child.type in ("escape_sequence", "\\") for child in node.children):
        return True  # Python, whose grammar also marks the backslash of an unknown escape (``\M``)
    text, literal = node.text or b"", node.parent
    if node.type != "string_content" or b"\\" not in text or literal is None:
        return False
    if literal.type in _PHP_INTERPOLATED:
        return True  # PHP keeps the backslash of an unknown escape: ``"C:\Marigold"``
    # Kotlin. The content node of C, C++ and Ruby ends at an escape sequence, so it holds none.
    return literal.type == "string_literal" and not (literal.text or b"").startswith(b'"""')
