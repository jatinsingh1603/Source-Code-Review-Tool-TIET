"""String-operation propagation and narrowing conversions, as data (E17-02).

Owning epic: E17. Taint propagates through every operation that builds a string from its operands:
concatenation, formatted string literals, ``format`` calls, percent formatting, ``join``, template
literals and replacement functions. The tables below say which, so adding an operation is a data
change with a reason, not a new branch. The method names are those of Python and JavaScript;
``vocabulary.py`` has the words of the other languages.

*Narrowing.* A conversion to a number or a boolean cannot carry an injection payload into a query,
a script or a command line, so it clears taint for the ``sql``, ``nosql``, ``js`` and ``shell``
contexts. It does not clear it for ``path`` or ``url``: ``int(x)`` of ``"-1"`` still walks out of a
directory in some APIs, and a number still selects which resource a URL fetches. The rule is per
context, which is why a cleared value flows on and is only dropped at a sink of a cleared context.
"""

import re
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Final

from codekavach.analysis.rules.pack import CONTEXTS
from codekavach.analysis.taint.ir import Op

ANY_CONTEXT: Final = "*"
"""Stands for every sink context in what a conversion or a check clears."""

MARK: Final = "decision:"
"""Starts the note that a value went through a function a team decision is about, before the id of
the decision. It is kept among the cleared contexts because it is lost in the same way, when a value
can also come by another way. It clears no context."""

STRING_STYLES: Final[dict[str, str]] = {
    "concat": "concat",
    "fstring": "fstring",
    "format": "format",
    "template": "template",
}
"""Operator style of the IR to the operation name recorded on a step."""

OTHER_STYLES: Final[dict[str, str]] = {
    "binary": "arithmetic",
    "unary": "unary",
    "bool": "select",
    "collection": "collection",
}
"""Operations that carry their operands' taint without building a string. ``compare`` is absent
on purpose: a comparison yields a boolean."""

STRING_METHODS: Final[dict[str, str]] = {
    "format": "format",
    "format_map": "format",
    "join": "join",
    "replace": "replace",
    "replaceAll": "replace",
    "sub": "replace",
    "strip": "strip",
    "lstrip": "strip",
    "rstrip": "strip",
    "trim": "strip",
    "trimStart": "strip",
    "trimEnd": "strip",
    "lower": "case",
    "upper": "case",
    "title": "case",
    "capitalize": "case",
    "toLowerCase": "case",
    "toUpperCase": "case",
    "encode": "encode",
    "decode": "encode",
    "concat": "concat",
    "padStart": "pad",
    "padEnd": "pad",
    "ljust": "pad",
    "rjust": "pad",
    "repeat": "repeat",
    "substring": "slice",
    "substr": "slice",
    "slice": "slice",
    "split": "split",
    "splitlines": "split",
    "str": "convert",
    "String": "convert",
    "bytes": "convert",
    "bytearray": "convert",
    "toString": "convert",
    "dumps": "serialise",
    "stringify": "serialise",
}
"""Methods and conversions whose result is a string derived from the receiver and the arguments."""

READ_METHODS: Final[dict[str, str]] = {
    "get": "read",
    "getlist": "read",
    "pop": "read",
    "popitem": "read",
    "setdefault": "read",
    "items": "read",
    "values": "read",
    "keys": "read",
    "copy": "read",
    "__getitem__": "read",
    "getAll": "read",
    "getHeader": "read",
    "header": "read",
    "param": "read",
    "query": "read",
}
"""Container reads: the result holds what the receiver held."""

ELEMENT_READS: Final = frozenset(
    {"__getitem__", "get", "Get", "getParameter", "getHeader", "header", "param", "input", "query"}
)
"""Reads of the element that a name or a number says, which return the same one each time."""

TEXT_CLEARS: Final = frozenset({"nosql"})
"""What it means that a value is text: an operator such as ``{"$ne": null}`` needs an object."""

FIXED_HOST: Final = "fixed_host"
"""What it means that a text begins with the address it leads to: a redirect stays on that site."""

KNOWN_HOST: Final = "known_host"
"""What it means that the host of an address is on a list: it says where a request goes."""

RESOLVED_PATH: Final = "resolved_path"
"""What it means that no ``..`` is left in a path that could lead out of the directory it begins
with: only then does a test of how it begins say where it leads."""

ESCAPED_QUOTES: Final = "escaped_quotes"
"""What it means that only the quotation marks in a text were escaped, and nobody has seen yet
whether it stands between quotes."""

UNREAD: Final = " ? "
"""Stands in the text of a query for a part that the code does not show, such as a value."""

UNQUOTED_PLACE: Final = re.compile(
    r"(?:[=<>(,+*/`-]"
    r"|\b(?:limit|offset|by|and|or|not|in|like|between|where|select|from|join|into|set|asc|desc))"
    r"\Z",
    re.IGNORECASE,
)
"""How the text of a query ends where a value, a name or a number follows."""

_GOES_ON: Final = re.compile(
    r"(?<!\s)\s*+(?:[,)]|(?:and|or|where|order|group|having|limit|on|set)\b)", re.IGNORECASE
)
"""How a query goes on behind a quote that ends a value: ``$sql .= "' AND id = " . $id``. It is read
from that quote on, so no white space stands before it."""

FILE_CONTENT_CLEARS: Final = frozenset(CONTEXTS) - {"xml", "deserialisation"}
"""What the content of a file is harmless for when only its name came from outside. Whoever picks
the file may pick one a parser runs into trouble with, so those contexts stay."""

CLOSED_PREFIX: Final = re.compile(r"\A[^.].*[/\\]", re.DOTALL)
"""A directory with the separator behind it: ``/data`` is also how ``/data-old`` begins."""

SEPARATORS: Final = frozenset(
    {
        "DIRECTORY_SEPARATOR",
        "DirectorySeparatorChar",
        "PathSeparator",
        "Separator",
        "sep",
        "separator",
        "separatorChar",
    }
)
"""The names the languages give the character between two directories."""

SAME_TEXT: Final = frozenset(
    (  # noqa: SIM905 - a list of forty words reads better as words
        "strip lstrip rstrip trim trimStart trimEnd ltrim rtrim stripLeading stripTrailing "
        "Trim TrimStart TrimEnd TrimSpace lower upper casefold toLowerCase toUpperCase ToLower "
        "ToUpper ToLowerInvariant ToUpperInvariant strtolower strtoupper mb_strtolower "
        "mb_strtoupper str String toString ToString strval"
    ).split()
)
"""Functions and methods that, without a further argument, return the same text but for its case
and the spaces around it: a list that holds the result vouches for what they were given.
``strip_tags`` is not one, nor is ``TrimPrefix``: the text they take away was not looked at."""

SAME_SITE: Final = re.compile(
    r"\A(?:location:\s*)?(?:/[^/\\]|https?://[^/?#]+[/?#]|[\w./-]*\.(?:php|html?)\b|[?#])",
    re.IGNORECASE,
)
"""How a text begins that names its host, or that is a path on the host it is sent from."""

TEXT_STYLES: Final = frozenset({*STRING_STYLES, "binary", "unary"})
"""Operator styles whose result is text or a number whatever the operands were."""

TEXT_OPERATIONS: Final = frozenset(
    {"format", "join", "replace", "strip", "case", "convert", "pad", "repeat", "serialise"}
)
"""Operations of ``STRING_METHODS`` that return text; ``slice`` and ``concat`` also take lists."""

OBJECT_PARSERS: Final = frozenset({"parse", "loads", "decode"})
"""Methods that can turn text back into an object, which undoes ``TEXT_CLEARS``."""


@dataclass(frozen=True, slots=True)
class Narrowing:
    """A conversion that clears taint for some contexts, with the reason it is safe there."""

    clears: frozenset[str]
    reason: str


_NUMERIC: Final = Narrowing(
    frozenset({"sql", "shell", "nosql", "js"}),
    "a number or a boolean cannot carry quotes, shell metacharacters or a query operator",
)

NARROWING: Final[dict[str, Narrowing]] = {
    "int": _NUMERIC,
    "float": _NUMERIC,
    "bool": _NUMERIC,
    "len": _NUMERIC,
    "ord": _NUMERIC,
    "Number": _NUMERIC,
    "parseInt": _NUMERIC,
    "parseFloat": _NUMERIC,
    "Boolean": _NUMERIC,
    "isNaN": _NUMERIC,
}
"""Callee name (last segment, unqualified or ``builtins``/``globalThis``) to its narrowing."""

CLOSED: Final = Narrowing(
    frozenset({ANY_CONTEXT}), "one of the values the program itself lists, whatever was sent"
)

NARROWING_TYPES: Final[dict[str, Narrowing]] = dict.fromkeys(
    (
        "int",
        "float",
        "bool",
        "complex",
        "Decimal",
        "UUID",
        "UUID1",
        "UUID3",
        "UUID4",
        "UUID5",
        "date",
        "datetime",
        "time",
        "timedelta",
        "PositiveInt",
        "NonNegativeInt",
        "NegativeInt",
        "PositiveFloat",
        "NonNegativeFloat",
    ),
    _NUMERIC,
) | {"Literal": CLOSED}
"""Parameter types a framework converts to before it calls the handler. A declared type counts only
where the framework enforces it (FastAPI, Typer); a plain TypeScript annotation does not."""

CONVERTERS: Final[dict[str, Narrowing]] = {
    "int": _NUMERIC,
    "float": _NUMERIC,
    "uuid": _NUMERIC,
    **dict.fromkeys(("long", "decimal", "double", "bool", "guid", "datetime"), _NUMERIC),  # C#
    "slug": Narrowing(_NUMERIC.clears, "only letters, digits, hyphens and underscores"),
    "any": CLOSED,  # Flask's <any(new, sale):kind>
}
"""Route converters (``<int:id>``, ``{id:int}``) that reject any other text before the handler."""

PIPES: Final[dict[str, Narrowing]] = dict.fromkeys(
    ("ParseIntPipe", "ParseFloatPipe", "ParseBoolPipe", "ParseUUIDPipe"), _NUMERIC
)
"""NestJS pipes that reject a value of another type before the handler is called."""


def operation_of(op: Op) -> str | None:
    """The step note for an operator node, or ``None`` when it carries no taint (a comparison)."""
    if op.style in STRING_STYLES:
        return STRING_STYLES[op.style]
    return OTHER_STYLES.get(op.style)


CONVERSION: Final = re.compile(
    r"%%|%(?:(?P<at>\d{1,3})\$)?(?:[-+ 0#]|'.){0,16}+\d{0,9}+(?:\.\d{0,9}+)?+(?P<kind>[a-zA-Z])"
)


def conversions(text: str) -> Iterator[tuple[str, str, int]]:
    """Each conversion of a ``printf`` format: the text before it, its letter and its argument.

    The argument is counted with the format as number 0.
    """
    following = 1
    for match in CONVERSION.finditer(text):
        if match["kind"] is None:  # ``%%``
            continue
        yield text[: match.start()], match["kind"], int(match["at"] or following)
        following += 0 if match["at"] else 1


BRACES: Final = re.compile(r"\{\{|\}\}|\{(?P<at>\d{1,3})[^{}]*+\}")


def places_of(text: str, *, braces: bool) -> Iterator[tuple[str, int]]:
    """Where a format puts each argument: the text before the place and the argument.

    ``braces`` is for the ``{0}`` of .NET; the other form is that of ``printf``.
    """
    if not braces:
        yield from ((before, at) for before, _, at in conversions(text))
        return
    for match in BRACES.finditer(text):
        if match["at"] is not None:
            yield text[: match.start()], int(match["at"]) + 1


def unquoted_place(before: str) -> bool:
    """Whether a query ends where a value, a name or a number follows, spaces or not."""
    return UNQUOTED_PLACE.search(before.rstrip()[-32:]) is not None


def _quote_left_open(text: str) -> tuple[str, int]:
    """The quote ``text`` does not close and where it stands."""
    quote, opened = "", 0
    for at, char in enumerate(text):
        if char in "'\"" and quote in {"", char}:
            quote, opened = ("", at) if quote else (char, at)
    return quote, opened


def quote_state(text: str) -> tuple[str, str]:
    """The quote that ends a value ``text`` did not begin, and the one it leaves open.

    ``' AND id = `` is the first kind: a quote with nothing before it and a query going on behind.
    """
    quote, opened = _quote_left_open(text)
    if quote and text[:opened].strip(" ?\\") == "" and _GOES_ON.match(text, opened + 1):
        return quote, ""
    return "", quote


def stands_in_quotes(before: str) -> bool | None:
    """Whether what follows ``before`` in a query is between quotes; ``None`` if it does not say.

    A backslash is not looked at: the text is source code, where it belongs to the literal.
    """
    if quote_state(before)[1]:
        return True
    return False if unquoted_place(before) else None


def last_segment(callee_text: str) -> str:
    """The method or function name of a callee: ``a.b.format`` is ``format``."""
    return callee_text.rsplit(".", 1)[-1].removeprefix("new ")


_LABEL: Final = re.compile(
    r"(?:new )?(?:'\.{3}'\Z|(?:'\.{3}')?"
    r"(?:[\w$@!]|\??\.#?|\((?:\.{3})?\)|\[(?:\*|\.{3})?\])+)"
)
_NAME: Final = re.compile(r"[^\W\d][\w$]*|\$[\w$]*")
_METHOD: Final = re.compile(r"\.([^\W\d][\w$]*)\Z")
_CLOSING: Final = {"(": ")", "[": "]", "{": "}"}
_NOT_CODE: Final = re.compile(
    r"/\*.*?(?:\*/|\Z)|//[^\n]*|(?<!\.)#[^\n]*"
    r"|(?:\b[A-Za-z]{1,2})?(?:\"{3}.*?(?:\"{3}|\Z)|'{3}.*?(?:'{3}|\Z))"
    r"|(?:\b[A-Za-z]{1,2})?(?:\"(?:\\(?:.|\Z)|[^\"\\])*(?:\"|\Z)|'(?:\\(?:.|\Z)|[^'\\])*(?:'|\Z)|`(?:\\(?:.|\Z)|[^`\\])*(?:`|\Z))",
    re.DOTALL,
)


def callee_label(callee_text: str) -> str:
    """A callee as summaries and step notes name it: names only, no literal and no comment.

    A callee is kept as source text for matching, and that text can hold a whole expression:
    ``connect("db.example.test").execute`` becomes ``connect(...).execute``. A text that is still
    not a chain of names is reduced to its last name, or to ``function`` when it has none that is
    surely code.
    """
    if _LABEL.fullmatch(callee_text):
        return callee_text
    code = _NOT_CODE.sub(lambda m: "" if m[0][0] in "/#" else "'...'", callee_text)
    kept: list[str] = []
    open_brackets: list[str] = []
    for char in code:
        if open_brackets:
            if char == open_brackets[-1]:
                open_brackets.pop()
                if not open_brackets:
                    kept.append(f"...{char}")
            elif char in _CLOSING:
                open_brackets.append(_CLOSING[char])
            continue
        if char in "([":
            open_brackets.append(_CLOSING[char])
        if not char.isspace() or "".join(kept) == "new":
            kept.append(char)
    label = "".join(kept)
    if _LABEL.fullmatch(label):
        return label
    if "'" in label:  # quotes that did not pair up: a bare word may come from inside a literal
        method = _METHOD.search(label)
        return method[1] if method else "function"
    return _last_name(label)


def _last_name(label: str) -> str:
    found = _NAME.findall(label)
    return found[-1] if found else "function"


def method_label(callee_text: str) -> str:
    """The method name step notes use: the last name of ``callee_label``."""
    return _last_name(callee_label(callee_text))
