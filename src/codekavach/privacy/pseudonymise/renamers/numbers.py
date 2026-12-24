"""Numeric literals in code: where each one sits, and the edit that generalises it.

Owning epic: E26. Issue E26-02 (wires the E09-03 number generaliser into code).

``generalise_number`` was only reached from SQL strings, so a business threshold written as code
(``if amount > 50000``) went to the provider verbatim at L2 and L3. ``number_edits``
takes the numeric literals of the parse tree, works out its site from the parent node (a
comparison, an argument of a call, an assignment or declaration, an index) and the name that
goes with it, and returns one edit per literal that ``generalise_literal`` changes.

The site is read from the shape of the tree, not from a per-language table: an operator among
the parent's anonymous children marks a comparison; a parent whose type names an argument list
and a call above it marks an argument; an ``=`` or a declarator marks an assignment; a subscript
marks an index. The name is never written anywhere; it only decides whether the value is kept.

A literal inside a string, a template substitution or a redaction placeholder is left alone: the
string shaper owns those bytes, and two edits on the same bytes would fail the plan.
"""

import re
from bisect import bisect_left
from collections.abc import Iterable, Iterator
from itertools import accumulate
from typing import Final

from tree_sitter import Node

from codekavach.privacy.pseudonymise.numbers import (
    NumberContext,
    NumberSite,
    generalise_literal,
)
from codekavach.privacy.pseudonymise.plan import EditReason, RenameEdit

NUMBER_NODES: Final = frozenset(
    {
        "integer",
        "float",
        "number",
        "number_literal",
        "int_literal",
        "float_literal",
        "imaginary_literal",
        "integer_literal",
        "real_literal",
        "long_literal",
        "hex_literal",
        "bin_literal",
        "decimal_integer_literal",
        "hex_integer_literal",
        "octal_integer_literal",
        "binary_integer_literal",
        "decimal_floating_point_literal",
        "hex_floating_point_literal",
    }
)
_COMPARISON: Final = frozenset({"<", ">", "<=", ">=", "==", "!=", "===", "!==", "<>", "<=>"})
_EQUALITY: Final = frozenset({"==", "!=", "===", "!==", "<>"})
_WRAPPERS: Final = frozenset(
    {
        "unary_expression",
        "unary_operator",
        "prefix_expression",
        "prefix_unary_expression",
        "unary",
        "parenthesized_expression",
        "expression_list",
        "equals_value_clause",
        "literal",
        "rational",
        "value_argument",
        "conditional",
        "conditional_expression",
        "ternary_expression",
    }
)
# A pair or a list of values passed on as one argument: ``bind(("0.0.0.0", 8443))``.
_COLLECTIONS: Final = frozenset({"tuple", "list", "array", "array_creation_expression", "hash"})
_RETURNS: Final = frozenset({"return_statement", "return_expression", "return", "jump_expression"})
_CASES: Final = frozenset(
    {
        "case_clause",
        "case_pattern",
        "case_statement",
        "case_switch_label",
        "constant_pattern",
        "expression_case",
        "pattern",
        "switch_case",
        "switch_label",
        "when_condition",
    }
)
_ARGUMENTS: Final = frozenset(
    {"argument_list", "arguments", "value_arguments", "call_suffix", "argument"}
)
_ASSIGNMENTS: Final = frozenset(
    {
        "assignment",
        "assignment_expression",
        "assignment_statement",
        "augmented_assignment",
        "array_element_initializer",
        "short_var_declaration",
        "variable_declarator",
        "init_declarator",
        "const_spec",
        "var_spec",
        "property_declaration",
        "keyword_argument",
        "named_argument",
        "element_value_pair",
        "pair",
        "keyed_element",
        "enum_assignment",
        "default_parameter",
        "optional_parameter",
    }
)
_INDEXES: Final = frozenset(
    {
        "subscript",
        "subscript_expression",
        "index_expression",
        "element_reference",
        "element_access_expression",
        "bracketed_argument_list",
        "indexing_suffix",
        "array_access",
    }
)
_CALL_MARKS: Final = ("call", "invocation", "method_reference", "creation", "new_expression")
_RECEIVER_FIELDS: Final = ("object", "receiver", "scope")
_CALLEE_FIELDS: Final = ("function", "name", "method", "constructor", "type")
_NOT_A_NAME: Final = re.compile(r"[^A-Za-z0-9_.]+")


def _text(node: Node) -> str:
    return node.text.decode("utf-8", "replace") if node.text is not None else ""


def _name(node: Node | None) -> str | None:
    if node is None:
        return None
    return _NOT_A_NAME.sub(" ", _text(node)).strip() or None


def _left_of(parent: Node, child: Node) -> Node | None:
    """The last named node before ``child``: the target of an assignment or a declaration."""
    found = None
    for node in parent.named_children:
        if node.start_byte >= child.start_byte:
            break
        found = node
    return found


def _callee(node: Node) -> str | None:
    """The callee of the nearest call above ``node`` with its receiver, or ``None``."""
    current = node.parent
    while current is not None:
        if current.type != "call_suffix" and any(m in current.type for m in _CALL_MARKS):
            parts = [
                _name(part)
                for fields in (_RECEIVER_FIELDS, _CALLEE_FIELDS)
                for part in [_first_field(current, fields)]
            ]
            named = ".".join(part for part in parts if part)
            return named or _name(current.named_children[0] if current.named_children else None)
        current = current.parent
    return None


def _first_field(node: Node, fields: tuple[str, ...]) -> Node | None:
    for field in fields:
        found = node.child_by_field_name(field)
        if found is not None:
            return found
    return None


def number_context(node: Node) -> NumberContext:
    """Where the numeric literal ``node`` sits, and the name that goes with it."""
    child, parent, listed = node, node.parent, False
    while parent is not None and (parent.type in _WRAPPERS or parent.type in _COLLECTIONS):
        listed = listed or parent.type in _COLLECTIONS
        child, parent = parent, parent.parent
    if parent is None:
        return NumberContext()
    if parent.type in _ARGUMENTS:
        return NumberContext(NumberSite.PUBLIC_ARGUMENT, _callee(parent))
    if listed and parent.type not in _RETURNS:
        return NumberContext()  # one of several values: no name goes with it
    return _expression_context(child, parent)


def _expression_context(child: Node, parent: Node) -> NumberContext:
    """The context of ``child``, a number or the expression around one, from its parent."""
    operators = {item.type for item in parent.children if not item.is_named}
    if operators & _COMPARISON:
        others = [item for item in parent.named_children if item.id != child.id]
        site = NumberSite.EQUALITY if operators & _EQUALITY else NumberSite.COMPARISON
        return NumberContext(site, _name(others[0] if others else None))
    for types, site in (
        (_RETURNS, NumberSite.RETURNED),
        (_INDEXES, NumberSite.INDEX),
        (_CASES, NumberSite.CASE_LABEL),
    ):
        if parent.type in types:
            return NumberContext(site)
    if parent.type in _ASSIGNMENTS or "=" in operators:
        return NumberContext(NumberSite.CONSTANT_ASSIGNMENT, _name(_left_of(parent, child)))
    return NumberContext()


class _Spans:
    """Byte ranges, asked many times whether a range overlaps one of them."""

    __slots__ = ("_ends", "_starts")

    def __init__(self, spans: Iterable[tuple[int, int]]) -> None:
        ordered = sorted(spans)
        self._starts = [start for start, _ in ordered]
        self._ends = list(accumulate((end for _, end in ordered), max))  # the furthest end so far

    def overlaps(self, start: int, end: int) -> bool:
        before = bisect_left(self._starts, end)
        return before > 0 and self._ends[before - 1] > start


def _outermost(nodes: Iterable[Node]) -> Iterator[Node]:
    """``nodes`` in source order, without one that is part of another."""
    reached = -1
    for node in sorted(nodes, key=lambda node: (node.start_byte, -node.end_byte)):
        if node.end_byte > reached:
            reached = node.end_byte
            yield node


def number_edits(nodes: Iterable[Node], protected: Iterable[tuple[int, int]]) -> list[RenameEdit]:
    """One edit for each numeric literal that ``generalise_literal`` changes.

    ``nodes`` are the nodes of the kinds ``NUMBER_NODES``; ``protected`` holds byte ranges
    (strings, placeholders) whose numbers are left alone.
    """
    spans = _Spans(protected)
    edits: list[RenameEdit] = []
    for node in _outermost(nodes):
        start, end = node.start_byte, node.end_byte
        if spans.overlaps(start, end):
            continue
        original = _text(node)
        shaped = generalise_literal(original, number_context(node))
        if shaped != original:
            edits.append(RenameEdit(start, end, shaped, EditReason.LITERAL))
    return edits
