"""Where a piece of a PHP file is code and where it is the page around the code.

Owning epic: E11.

A PHP file is a page: text outside ``<?php ... ?>`` is output as it is. A slice cut from the
middle of a class holds no opening tag, so on its own it would parse, without an error, as one
long piece of page text, and nothing in it would be renamed or shaped. The payload therefore opens
(or closes) a tag of its own where a segment starts in the other mode than the text before it.

``starts_in_code`` decides the mode a segment starts in: a file starts as a page, so a segment
from its first line does too; any other segment starts as code unless it begins with ``<`` or an
opening tag follows that code could not hold. ``ends_in_code`` is a small scan that skips strings
and comments, in which a tag means nothing (except ``?>`` after ``//`` or ``#``, which does end
the code). A wrong guess cannot leak: the text of a page is shaped like any literal, and a slice
that does not parse is refused.
"""

import re
from typing import Final

OPEN_TAG: Final = "<?php"
CLOSE_TAG: Final = "?>"

_CODE: Final = re.compile(
    r"'(?:[^'\\]|\\.)*'"
    r'|"(?:[^"\\]|\\.)*"'
    r"|`(?:[^`\\]|\\.)*`"
    r"|/\*.*?\*/"
    r"|(?://|#(?!\[))(?:(?!\?>)[^\n])*"
    r"|<<<[ \t]*(?P<quote>[\"']?)(?P<tag>[A-Za-z_]\w*)(?P=quote)\r?\n.*?\n[ \t]*(?P=tag)\b"
    r"|(?P<open><\?(?:php\b|=))"
    r"|(?P<close>\?>)",
    re.DOTALL,
)
_PAGE_OPEN: Final = re.compile(r"<\?(?:php\b|=)")


def _scan(text: str, *, in_code: bool) -> tuple[bool, bool]:
    """``(mode at the end, whether an opening tag was met while already in code)``."""
    position, stray = 0, False
    while True:
        if not in_code:
            opened = _PAGE_OPEN.search(text, position)
            if opened is None:
                return False, stray
            position, in_code = opened.end(), True
            continue
        found = _CODE.search(text, position)
        if found is None:
            return True, stray
        position = found.end()
        if found.group("close") is not None:
            in_code = False
        elif found.group("open") is not None:
            stray = True


def starts_in_code(text: str, first_line: int) -> bool:
    """Whether the segment ``text``, which starts on line ``first_line`` of its file, is code."""
    head = text.lstrip()
    if first_line == 1 or head.startswith("<"):
        return head.startswith("<<<")
    return not _scan(text, in_code=True)[1]


def ends_in_code(text: str, *, in_code: bool) -> bool:
    """Whether the text after ``text`` is code, when ``text`` starts as ``in_code`` says."""
    return _scan(text, in_code=in_code)[0]
