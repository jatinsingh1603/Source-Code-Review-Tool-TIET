"""String skeletons: the shape of a literal on the path, never its text (E27-01).

Owning epic: E27.

``classify_skeleton`` reads a literal's text on the trusted side and answers with one
``SkeletonClass``. An SQL literal records its statement kind, never its table; a path records only
that it is one; anything unclassifiable is ``opaque``, which is the honest answer rather than a
reason to include the string.
"""

import re
from collections import Counter
from collections.abc import Callable, Sequence
from typing import Final

from codekavach.parsing.models import LiteralSpan
from codekavach.privacy.ir.schema import Fact, FactKind
from codekavach.privacy.ir.vocab import CLAMP, SkeletonClass

_SQL: Final = (
    (re.compile(r"^(select|with)\b"), SkeletonClass.SQL_SELECT),
    (re.compile(r"^insert\b"), SkeletonClass.SQL_INSERT),
    (re.compile(r"^(update|merge|replace)\b"), SkeletonClass.SQL_UPDATE),
    (re.compile(r"^delete\b"), SkeletonClass.SQL_DELETE),
    (re.compile(r"^(create|alter|drop|truncate)\b"), SkeletonClass.SQL_DDL),
)
_URL: Final = re.compile(r"^[a-z][a-z0-9+.-]{1,15}://", re.IGNORECASE)
_HTML: Final = re.compile(r"<\s*(?:/\s*)?[a-z][a-z0-9-]*(?:\s[^<>]*)?>", re.IGNORECASE)
_SHELL: Final = re.compile(
    r"^(sh|bash|cmd|powershell|ls|cat|rm|cp|mv|tar|zip|unzip|curl|wget|ping|grep|find|"
    r"git|python|node|echo|chmod|chown|kill|ps|nslookup|dig)(\s|$)|[|;&]\s*\w|\$\(|`"
)
_PATH: Final = re.compile(r"^(~?/|\.{1,2}/|[a-z]:\\)|(\.\./|\.\.\\)|^[\w.-]+/[\w./-]*$", re.I)
_FORMAT: Final = re.compile(r"%[sdifr]|%\(\w+\)[sdif]|\{\w*\}|\$\{[^}]*\}")
_REGEX: Final = re.compile(r"^\^|\$$|\\[dwsb]|\[[^\]]+\][*+?]|\(\?[:=!]|\.\*")
_WORDS: Final = re.compile(r"[A-Za-z]+")
_PROSE_WORDS: Final = 3


def _is_path(text: str) -> bool:
    return bool(_PATH.search(text)) and " " not in text


def _is_prose(text: str) -> bool:
    return len(_WORDS.findall(text)) >= _PROSE_WORDS and " " in text


# Checked in order after SQL; the first that holds names the class.
_CHECKS: Final[tuple[tuple[Callable[[str], bool], SkeletonClass], ...]] = (
    (lambda text: bool(_URL.search(text)), SkeletonClass.URL),
    (lambda text: bool(_HTML.search(text)), SkeletonClass.HTML),
    (lambda text: bool(_SHELL.search(" ".join(text.lower().split()))), SkeletonClass.SHELL_COMMAND),
    (_is_path, SkeletonClass.FILESYSTEM_PATH),
    (lambda text: bool(_REGEX.search(text)), SkeletonClass.REGULAR_EXPRESSION),
    (lambda text: bool(_FORMAT.search(text)), SkeletonClass.FORMAT_STRING),
    (_is_prose, SkeletonClass.NATURAL_LANGUAGE),
)


def classify_skeleton(literal: LiteralSpan) -> SkeletonClass:
    """The shape of one literal; its text is read here and goes no further."""
    text = literal.raw_text.strip().strip("'\"`").strip()
    folded = " ".join(text.lower().split())
    sql = next((kind for pattern, kind in _SQL if pattern.search(folded)), None)
    if sql is not None:
        return sql
    return next((kind for check, kind in _CHECKS if text and check(text)), SkeletonClass.OPAQUE)


def skeleton_counts(literals: Sequence[LiteralSpan]) -> list[tuple[SkeletonClass, int]]:
    """Each distinct skeleton class among ``literals`` with its clamped count, in first-seen order.

    ``opaque`` literals are counted too: their presence is a fact, their content is not.
    """
    counts = Counter(classify_skeleton(literal) for literal in literals)
    return [(kind, min(count, CLAMP)) for kind, count in counts.items()]


def skeleton_facts(literals: Sequence[LiteralSpan]) -> tuple[Fact, ...]:
    """One ``literal_shape`` fact per distinct skeleton class, numbered ``f1``, ``f2``, ...

    The extractor renumbers them in its own order; this is the standalone form.
    """
    return tuple(
        Fact(
            id=f"f{number}",
            kind=FactKind.LITERAL_SHAPE,
            value=kind.value,
            attributes=(("occurrences", count),),
        )
        for number, (kind, count) in enumerate(skeleton_counts(literals), start=1)
    )
