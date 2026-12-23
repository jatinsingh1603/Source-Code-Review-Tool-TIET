"""String-literal context shared by the C-family specs (E07-05).

Owning epic: E07.

The Java and Go specs both classify a string by what builds it: the arguments of a call
(``stmt.executeQuery("...")``), the right-hand side of an assignment, and the pieces of a ``+``
chain. The grammar's node-type names differ, so a small ``Shapes`` record names them and one
function does the walk; the Python and JavaScript specs keep their own, longer variants.
"""

from dataclasses import dataclass

from tree_sitter import Node as TSNode

from codekavach.parsing.literals import LiteralContext


@dataclass(frozen=True, slots=True)
class Shapes:
    """The node types of one grammar that the context walk needs."""

    literals: frozenset[str]
    content: frozenset[str]
    binary: str
    parenthesised: str
    call: str
    callee_field: str
    arguments: str
    assignments: frozenset[str]
    # Additions for the grammars of E07-05b: the concatenation token, argument wrapper nodes
    # (``argument`` in C# and PHP), further call node types and a receiver field.
    plus: str = "+"
    wrappers: frozenset[str] = frozenset()
    extra_calls: frozenset[str] = frozenset()
    creations: frozenset[str] = frozenset()  # ``new Regex("...")``: the callee is ``new Regex``
    argument_suffix: str = ""  # the node between a call and its arguments (Kotlin)
    regex: str = ""  # the literal of a regular expression, whose content is a pattern (Ruby)
    regex_conversion: str = ""  # the end of ``"[a-z]+".toRegex``, which reads a pattern (Kotlin)


def _text(node: TSNode | None) -> str | None:
    if node is None or node.text is None:
        return None
    return node.text.decode("utf-8", errors="replace")


def _is_plus(node: TSNode, shapes: Shapes) -> bool:
    if node.type != shapes.binary:
        return False
    operator = node.child_by_field_name("operator")
    if operator is None:  # grammars without field names (Kotlin): look at the anonymous token
        return any(not child.is_named and child.type == shapes.plus for child in node.children)
    return operator.type == shapes.plus


def _pieces(literal: TSNode, shapes: Shapes) -> list[str]:
    return [
        text
        for child in literal.children
        if child.type in shapes.content and (text := _text(child)) is not None
    ]


def _collect(node: TSNode, shapes: Shapes, found: list[TSNode]) -> None:
    """The literals of a ``+`` chain in source order; calls and names are not entered."""
    if node.type in shapes.literals:
        found.append(node)
    elif node.type == shapes.parenthesised or _is_plus(node, shapes):
        for child in node.children:
            _collect(child, shapes, found)


def _top_of_chain(literal: TSNode, shapes: Shapes) -> TSNode:
    top = literal
    while top.parent is not None:
        parent = top.parent
        if _is_plus(parent, shapes):
            top = parent
        elif (
            parent.type == shapes.parenthesised
            and parent.parent is not None
            and _is_plus(parent.parent, shapes)
        ):
            top = parent.parent
        else:
            break
    return top


def _enclosing(start: TSNode, shapes: Shapes) -> tuple[str | None, str | None]:
    ancestor = start.parent
    while ancestor is not None and (
        ancestor.type == shapes.parenthesised
        or ancestor.type in shapes.wrappers
        or _is_plus(ancestor, shapes)
    ):
        ancestor = ancestor.parent
    if ancestor is None:
        return None, None
    if ancestor.type == shapes.arguments:
        call = ancestor.parent
        if call is not None and call.type == shapes.argument_suffix:
            call = call.parent
        if call is not None and call.type in shapes.creations:
            created = _text(call.child_by_field_name("type"))
            return (f"new {created}" if created else None), None
        if call is not None and (call.type == shapes.call or call.type in shapes.extra_calls):
            return _callee_text(call, shapes), None
    elif ancestor.type in shapes.assignments:
        return None, _assignment_target(ancestor)
    return None, None


def _callee_text(call: TSNode, shapes: Shapes) -> str | None:
    callee = call.child_by_field_name(shapes.callee_field)
    if callee is None:
        for fallback in ("function", "method", "name"):
            callee = call.child_by_field_name(fallback)
            if callee is not None:
                break
    if callee is None and shapes.argument_suffix and call.named_children:
        callee = call.named_children[0]  # a grammar without field names
    text = _text(callee)
    owner = call.child_by_field_name("object") or call.child_by_field_name("receiver")
    if owner is not None and (owner_text := _text(owner)) is not None and text is not None:
        return f"{owner_text}.{text}"  # Java: the receiver and the method name are separate fields
    return text


def _assignment_target(node: TSNode) -> str | None:
    for field in ("name", "left"):
        target = node.child_by_field_name(field)
        if target is not None and target.type in ("identifier", "expression_list", "variable_name"):
            if target.type == "expression_list" and target.named_child_count == 1:
                target = target.named_children[0]
            if target.type in ("identifier", "variable_name"):
                return _text(target)
    return None


def literal_context(node: TSNode, shapes: Shapes) -> LiteralContext:
    """The classifier context for ``node``, a string-content node of one literal."""
    if shapes.regex and node.parent is not None and node.parent.type == shapes.regex:
        return LiteralContext(is_regex_literal=True)
    literal = (
        node.parent if node.parent is not None and node.parent.type in shapes.literals else node
    )
    if shapes.regex_conversion and literal.parent is not None:
        member = literal.parent
        converted = (_text(member) or "").endswith(shapes.regex_conversion)
        if converted and member.children[0] == literal:
            return LiteralContext(is_regex_literal=True)
    top = _top_of_chain(literal, shapes)
    joined: str | None = None
    if top is not literal:
        literals: list[TSNode] = []
        _collect(top, shapes, literals)
        pieces = [piece for item in literals for piece in _pieces(item, shapes)]
        if len(pieces) >= 2:
            joined = "".join(pieces)
    callee, target = _enclosing(top, shapes)
    return LiteralContext(callee_text=callee, assignment_target=target, joined_text=joined)
