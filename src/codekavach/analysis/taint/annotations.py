"""Reading a type annotation as far as taint analysis needs it (E17-03).

Owning epic: E17. An annotation is kept as the text the author wrote. Two questions are asked of
it: which class is the value an instance of (to resolve a method call on it), and can the value
carry an injection payload at all (a parameter a framework converts to ``int`` cannot). Both read
through the wrappers that do not change the answer, such as ``Optional`` and ``Annotated``.
"""

from collections.abc import Mapping
from typing import Final

from codekavach.analysis.taint.strings import NARROWING_TYPES, Narrowing

WRAPPERS: Final = frozenset(
    {"Optional", "Union", "Final", "ClassVar", "Mapped", "Readonly", "NonNullable", "Promise",
     "Awaited", "Awaitable", "Nullable"}
)  # fmt: skip
CONTAINERS: Final = frozenset(
    {"list", "List", "set", "Set", "frozenset", "FrozenSet", "tuple", "Tuple", "Sequence",
     "Iterable", "Array", "ReadonlyArray", "IEnumerable", "ICollection", "IList", "HashSet",
     "ISet", "IReadOnlyList", "IReadOnlyCollection"}
)  # fmt: skip
EMPTY: Final = frozenset({"None", "null", "undefined", "..."})
_OPEN: Final = "[<({"
_CLOSE: Final = "]>)}"


def _split(text: str, separator: str) -> list[str]:
    """``text`` cut at every ``separator`` that is not inside brackets or quotes."""
    parts, depth, start, quote = [], 0, 0, ""
    for index, char in enumerate(text):
        if quote:
            quote = "" if char == quote else quote
        elif char in "'\"":
            quote = char
        elif char in _OPEN:
            depth += 1
        elif char in _CLOSE:
            depth -= 1
        elif char == separator and depth == 0:
            parts.append(text[start:index])
            start = index + 1
    parts.append(text[start:])
    return [part.strip() for part in parts if part.strip()]


def type_names(
    annotation: str, *, inside: frozenset[str] = frozenset(), depth: int = 0
) -> tuple[str, ...]:
    """The types a value of ``annotation`` can have, as written, without wrappers and ``None``.

    ``inside`` names further generic types whose arguments are wanted instead of themselves.
    """
    text = annotation.strip().strip("?")  # ``int?`` in C# and ``?int`` in PHP
    if len(text) > 1 and text[0] == text[-1] and text[0] in "'\"":
        text = text[1:-1].strip()  # a forward reference
    if depth > 8:
        return ()
    options = _split(text, "|")
    if len(options) > 1:
        found = [type_names(o, inside=inside, depth=depth + 1) for o in options]
        return tuple(name for names in found for name in names)
    opening = min((i for i in (text.find("["), text.find("<")) if i > 0), default=-1)
    if opening < 0 or text[-1:] not in "]>":
        return () if not text or text in EMPTY else (text,)
    head, arguments = text[:opening].strip(), _split(text[opening + 1 : -1], ",")
    name = head.rsplit(".", 1)[-1]
    if name == "Annotated":
        arguments = arguments[:1]
    elif name not in WRAPPERS and name not in inside:
        return (head,)
    found = [type_names(a, inside=inside, depth=depth + 1) for a in arguments]
    return tuple(name for names in found for name in names)


def narrowed_contexts(
    annotation: str, types: Mapping[str, Narrowing] = NARROWING_TYPES
) -> frozenset[str]:
    """The sink contexts a value converted to ``annotation`` is harmless in, by ``types``."""
    names = [name.rsplit(".", 1)[-1] for name in type_names(annotation, inside=CONTAINERS)]
    if not names or any(name not in types for name in names):
        return frozenset()
    return frozenset.intersection(*(types[name].clears for name in names))
