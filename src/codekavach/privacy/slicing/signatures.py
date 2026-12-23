"""Callees and signatures in the languages that declare their functions with types.

Owning epic: E11.

``codekavach.privacy.slicing.stubs`` builds the signature stubs of a slice. For Python, JavaScript
and TypeScript it rebuilds the header piece by piece and reads the body for an effect summary. For
the languages in ``DECLARED`` the header is already the whole contract (names, parameter types,
return type), so the stub is that header with an empty body: comments, attributes and annotations
are dropped and every string is replaced, because a stub is built from source that has not been
through redaction. A stub that does not parse on its own is not sent (``fit_stubs``).

``callee_of`` names what a call calls. A call on an arbitrary object needs types to resolve, so
only a plain name, or a member of the object the method itself belongs to, is followed.
"""

from collections import deque
from dataclasses import dataclass
from typing import Final

from tree_sitter import Node

from codekavach.core.models import Language
from codekavach.privacy.slicing.languages import Closing, shape_of
from codekavach.privacy.slicing.shape import body_of

DECLARED: Final = frozenset(
    {
        Language.JAVA,
        Language.GO,
        Language.CSHARP,
        Language.C,
        Language.CPP,
        Language.PHP,
        Language.KOTLIN,
        Language.RUBY,
    }
)
"""Languages whose stub is the declared header; the slicer takes their import lines as they are."""

_STRINGS: Final = frozenset(
    {
        "string",
        "string_literal",
        "encapsed_string",
        "heredoc",
        "interpreted_string_literal",
        "raw_string_literal",
        "verbatim_string_literal",
        "interpolated_string_expression",
        "concatenated_string",
        "char_literal",
        "character_literal",
    }
)
_DROPPED: Final = frozenset(
    {
        "comment",
        "line_comment",
        "block_comment",
        "multiline_comment",
        "annotation",
        "marker_annotation",
        "attribute_list",
        "attribute_declaration",
    }
)
# A method keyword that means nothing outside its class, so a stub that kept it would not parse.
_CLASS_ONLY: Final = frozenset(
    {
        "visibility_modifier",
        "abstract_modifier",
        "final_modifier",
        "static_modifier",
        "explicit_function_specifier",
        "virtual",
        "override",
    }
)
_NEUTRAL: Final = "0"
_NAMES: Final = frozenset({"identifier", "simple_identifier", "name", "field_identifier"})
_MEMBER_ACCESS: Final = {
    # node type: (the object, the member)
    "selector_expression": ("operand", "field"),
    "member_access_expression": ("expression", "name"),
    "field_expression": ("argument", "field"),
    "qualified_identifier": ("scope", "name"),
}
_OWN: Final = frozenset({"this", "self", "$this", "static"})


@dataclass(frozen=True, slots=True)
class Callee:
    """The name a call calls and the object it is called on, as nodes."""

    name: Node | None
    receiver: Node | None = None


def _text(node: Node | None) -> str:
    return "" if node is None else (node.text or b"").decode("utf-8", errors="replace")


def _member(target: Node) -> Callee:
    fields = _MEMBER_ACCESS.get(target.type)
    if fields is not None:
        return Callee(target.child_by_field_name(fields[1]), target.child_by_field_name(fields[0]))
    if target.type == "navigation_expression" and len(target.named_children) == 2:  # Kotlin
        suffix = target.named_children[1]
        return Callee(
            next((c for c in suffix.named_children if c.type in _NAMES), None),
            target.named_children[0],
        )
    return Callee(target if target.type in _NAMES else None)


def callee_of(call: Node, language: Language) -> Callee:
    """What ``call`` calls; an empty ``Callee`` for a constructor or a computed target."""
    del language
    target = call.child_by_field_name("function")
    if target is not None:
        found = _member(target)
    elif call.type in {"object_creation_expression", "new_expression"}:
        found = Callee(None)
    else:
        name = call.child_by_field_name("name") or call.child_by_field_name("method")
        receiver = (
            call.child_by_field_name("object")
            or call.child_by_field_name("scope")
            or call.child_by_field_name("receiver")
        )
        if name is not None:
            found = Callee(name, receiver)
        else:
            found = _member(call.named_children[0]) if call.named_children else Callee(None)
    if found.name is not None and found.name.type not in _NAMES:
        return Callee(None)
    return found


def _go_receiver(node: Node) -> str:
    """The name of the receiver of the Go method around ``node``."""
    current = node.parent
    while current is not None and current.type != "method_declaration":
        current = current.parent
    receiver = None if current is None else current.child_by_field_name("receiver")
    for parameter in receiver.named_children if receiver is not None else ():
        return _text(parameter.child_by_field_name("name"))
    return ""


def is_own_receiver(receiver: Node, language: Language) -> bool:
    """Whether ``receiver`` is the object the calling method belongs to."""
    written = _text(receiver)
    if language is Language.GO:
        return written != "" and written == _go_receiver(receiver)
    return written in _OWN


def declared_signature(node: Node, source: bytes, language: Language) -> str:
    """The header of a function with an empty body, on one line."""
    body = body_of(node, language)
    end = body.start_byte if body is not None else node.end_byte
    start = node.start_byte
    replaced: list[tuple[int, int, str]] = []
    stack = deque(child for child in node.children if child.start_byte < end)
    while stack:
        current = stack.pop()
        if current.type == "field_initializer_list":  # C++: the members, before the body
            end = min(end, current.start_byte)
        elif current.type in _DROPPED or current.type in _CLASS_ONLY:
            replaced.append((current.start_byte, current.end_byte, ""))
        elif current.is_named and current.type in _STRINGS:
            replaced.append((current.start_byte, current.end_byte, _NEUTRAL))
        else:
            stack.extend(current.children)
    pieces: list[bytes] = []
    cursor = start
    for begin, stop, text in sorted(replaced):
        if begin < cursor or begin >= end:
            continue
        pieces.append(source[cursor:begin])
        pieces.append(text.encode())
        cursor = stop
    pieces.append(source[cursor:end])
    header = " ".join(b"".join(pieces).decode("utf-8", errors="replace").split())
    header = header.rstrip(" =:")
    return f"{header}; end" if shape_of(language).closing is Closing.END else f"{header} {{}}"
