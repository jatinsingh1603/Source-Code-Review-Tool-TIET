"""Reading the structure of a parsed file: statements, containers and what must stay together.

Owning epic: E11.

The slicer needs a handful of structural facts that the symbol table does not carry: which lines
make up the statement around a location, which classes and functions enclose it, where a block
opens and closes, and which compound statements must be kept whole because cutting them would
leave code that does not parse (a ``try`` without its ``except``, a ``switch`` without its cases,
an ``else`` without its ``if``). All of it is read from the tree-sitter tree of the file, in lines
(1-based, inclusive) because slices are made of whole lines.

The node types come from ``codekavach.privacy.slicing.languages``, one table per language. For a
language without a table the slicer refuses (``unsupported_language``) rather than guess. A node
is compared by type only when it is named: in some grammars a keyword token has the type of the
statement it opens (Ruby's ``if`` and ``class``).
"""

from collections.abc import Collection
from dataclasses import dataclass
from typing import Final

from tree_sitter import Node

from codekavach.core.models import Language
from codekavach.parsing.functions import FunctionRange
from codekavach.parsing.models import ParsedFile
from codekavach.privacy.slicing.languages import (
    HEREDOC_BODY,
    SHAPES,
    Closing,
    LanguageShape,
    shape_of,
)

SUPPORTED: Final = frozenset(SHAPES)
# Members of a statement list that are no statement: the page around PHP code and its tags, and
# the text of a Ruby heredoc, which belongs to the statement that opens it.
_NO_STATEMENT: Final = frozenset(
    {"text_interpolation", "text", "php_tag", "php_end_tag", HEREDOC_BODY}
)


def is_a(node: Node | None, types: Collection[str]) -> bool:
    """Whether ``node`` is a named node of one of ``types``."""
    return node is not None and node.is_named and node.type in types


def first(node: Node) -> int:
    """The 1-based line a node starts on."""
    return int(node.start_point[0]) + 1


def last(node: Node) -> int:
    """The 1-based line a node ends on."""
    end_row, end_col = node.end_point
    # A node that ends at column 0 ends on the previous line (a block that swallowed the newline).
    return int(end_row) + (1 if end_col > 0 else 0)


@dataclass(frozen=True, slots=True)
class Lines:
    """An inclusive, 1-based range of whole lines."""

    start: int
    end: int

    def __post_init__(self) -> None:
        if self.start < 1 or self.end < self.start:
            raise ValueError("a line range is 1-based and not empty")

    def contains(self, line: int) -> bool:
        """Whether ``line`` is inside the range."""
        return self.start <= line <= self.end


def span(node: Node) -> Lines:
    """The lines of ``node``."""
    return Lines(first(node), max(first(node), last(node)))


def node_for_lines(parsed: ParsedFile, start: int, end: int) -> Node | None:
    """The smallest node that covers the text of lines ``start`` to ``end``, or ``None``."""
    if parsed.tree is None:
        return None
    root = parsed.tree.root_node
    lines = parsed.parsed_text().encode("utf-8").split(b"\n")  # from byte 0, not the root's
    if not 1 <= start <= end <= len(lines):
        return None
    first_text = lines[start - 1]
    begin = len(first_text) - len(first_text.lstrip())
    stop = len(lines[end - 1].rstrip())
    if start == end and stop <= begin:
        return None
    return root.descendant_for_point_range((start - 1, begin), (end - 1, max(stop, 0)))


def _inside_function(node: Node, shape: LanguageShape) -> bool:
    current = node.parent
    while current is not None:
        if is_a(current, shape.functions):
            return True
        current = current.parent
    return False


def is_list(node: Node | None, shape: LanguageShape) -> bool:
    """Whether the named children of ``node`` are statements or declarations of their own.

    A preprocessor conditional counts as a list only around whole definitions: inside a function
    (or inside a declaration such as a ``struct``) it is a part of the code around it.
    """
    if node is None or not node.is_named:
        return False
    if node.type in shape.lists:
        return True
    if node.type not in shape.directives:
        return False
    return is_list(node.parent, shape) and not _inside_function(node, shape)


def is_root(node: Node | None, shape: LanguageShape) -> bool:
    """Whether ``node`` is the statement list of the file itself."""
    return is_a(node, shape.roots)


def members_of(root: Node, shape: LanguageShape) -> list[Node]:
    """The top-level statements of a file, looking inside preprocessor conditionals."""
    found: list[Node] = []
    stack = list(reversed(root.named_children))
    while stack:
        node = stack.pop()
        if is_a(node, shape.directives):
            stack.extend(reversed(node.named_children))
        else:
            found.append(node)
    return found


def statement_of(node: Node | None, language: Language) -> Node | None:
    """The statement around ``node``: the nearest ancestor-or-self that sits in a statement list.

    ``None`` when ``node`` is itself a statement list, or has no statement around it.
    """
    shape = shape_of(language)
    current = node
    while current is not None:
        parent = current.parent
        if parent is None:
            return None
        if is_list(parent, shape):
            while current.type == HEREDOC_BODY and current.prev_named_sibling is not None:
                current = current.prev_named_sibling  # the text belongs to what opens it
            return None if is_list(current, shape) else current
        current = parent
    return None


def statements_at(parsed: ParsedFile, start: int, end: int) -> tuple[Node, ...]:
    """The statements on lines ``start`` to ``end``, in source order; empty when there is none.

    A line often holds more than one statement: ``run(x)  # why``, ``a(); b();`` or
    ``<p><?php echo $a; ?></p>``. The smallest node around such a line is the list that holds them,
    which is no statement, so the list is searched. A comment and the page around PHP code are left
    out. Outside any function the answer also has every statement that shares a line with one of
    these: a slice is made of whole lines and must not cut a statement in two. Inside a function,
    lines with several statements that no single line holds give the statement around them.
    """
    language = parsed.language
    shape = shape_of(language)
    node = node_for_lines(parsed, start, end)
    around = statement_of(node, language)
    if node is None or not is_list(node, shape):
        return () if around is None else (around,)
    inside = _between(node, start, end, shape)
    if around is not None:  # a list inside a function or a class
        return inside[:1] if len(inside) == 1 or (inside and start == end) else (around,)
    while inside:
        low, high = min(start, first(inside[0])), max(end, *(last(each) for each in inside))
        if (low, high) == (start, end):
            break
        start, end = low, high
        inside = _between(node, start, end, shape)
    return inside


def _between(node: Node, start: int, end: int, shape: LanguageShape) -> tuple[Node, ...]:
    """The statements of the list ``node`` that touch lines ``start`` to ``end``."""
    found: list[Node] = []
    for child in node.named_children:
        if last(child) < start:
            continue
        if first(child) > end:
            break
        if is_list(child, shape):  # the imports of a Kotlin file
            found.extend(_between(child, start, end, shape))
        elif child.type not in shape.comments and child.type not in _NO_STATEMENT:
            found.append(child)
    return tuple(found)


def statement_span(node: Node, language: Language) -> Lines:
    """The lines of a statement, with the text of the heredocs it opens."""
    lines = span(node)
    if language is not Language.RUBY:
        return lines
    end, after = lines.end, node.next_named_sibling
    while after is not None and after.type == HEREDOC_BODY:
        end = max(end, last(after))
        after = after.next_named_sibling
    return Lines(lines.start, end)


def with_heredocs(file: ParsedFile, lines: set[int]) -> set[int]:
    """``lines`` with every Ruby heredoc they cut into completed, from its opener to its end.

    The opener and the text are nodes apart, so a set of statements can hold one without the
    other, and either alone does not parse.
    """
    if file.language is not Language.RUBY or file.tree is None:
        return lines
    result = set(lines)
    stack = [file.tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == HEREDOC_BODY:
            opener = node.prev_named_sibling
            while opener is not None and opener.type == HEREDOC_BODY:
                opener = opener.prev_named_sibling
            begin = first(node) if opener is None else last(opener)
            whole = range(begin, last(node) + 1)
            if not result.isdisjoint(whole):
                result.update(whole)
        else:
            stack.extend(node.named_children)
    return result


def signature_lines(node: Node, function: FunctionRange, language: Language) -> Lines:
    """The header of a function, with the line of its ``{`` when that stands on its own line."""
    start, end = function.full.start_line, function.header.end_line
    body = body_of(node, language)
    if body is not None and shape_of(language).closing is Closing.BRACE:
        opened = next((first(child) for child in body.children if child.type == "{"), end)
        end = max(end, opened)
    return Lines(start, end)


def is_function_of(
    node: Node, language: Language, *, start: int, header_start: int, end: int
) -> bool:
    """Whether ``node`` is the function whose full range is ``start..end``."""
    return (
        is_a(node, shape_of(language).functions)
        and start <= first(node) <= header_start
        and last(node) == end
    )


def function_node(file: ParsedFile, function: FunctionRange) -> Node | None:
    """The tree node of ``function`` (the definition itself, without its decorators).

    The smallest node covering the lines is usually the function or something inside it, so the
    search climbs; for ``export function f`` it is the export statement around the function, so
    the search then descends.
    """
    start, header, end = (
        function.full.start_line,
        function.header.start_line,
        function.full.end_line,
    )

    def wanted(candidate: Node) -> bool:
        return is_function_of(candidate, file.language, start=start, header_start=header, end=end)

    found = node_for_lines(file, start, end)
    node = found
    while node is not None and not wanted(node):
        node = node.parent
    if node is not None or found is None:
        return node
    stack = [found]
    while stack:
        current = stack.pop()
        if wanted(current):
            return current
        stack.extend(
            child
            for child in reversed(current.children)
            if first(child) <= end and last(child) >= start
        )
    return None


def body_of(node: Node, language: Language) -> Node | None:
    """The body of a function, class or compound statement."""
    body = node.child_by_field_name("body")
    if body is not None:
        return body
    shape = shape_of(language)
    return next((c for c in node.children if is_list(c, shape) or is_a(c, shape.wrappers)), None)


# --- what opens and what closes a block -------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Frame:
    """The lines around a statement list: what owns it, what opens it and what closes it."""

    owner: Node
    opening: Lines
    closing: Lines | None


def _token_line(node: Node, token: str) -> int | None:
    """The line of the last child of ``node`` that is the token ``token``."""
    for child in reversed(node.children):
        if child.type == token and not child.is_named:
            return first(child)
    return None


def _brace_holder(block: Node, shape: LanguageShape) -> Node | None:
    """The node that has the braces of ``block``: the list, or a wrapper around it."""
    current: Node | None = block
    while current is not None:
        if any(child.type == "{" for child in current.children):
            return current
        current = current.parent
        if not (is_a(current, shape.wrappers) or is_a(current, shape.functions)):
            return None
    return None


def _owner(block: Node, shape: LanguageShape) -> Node | None:
    """The definition or statement a list belongs to, past the wrappers between them."""
    owner = block.parent
    while owner is not None and is_a(owner, shape.wrappers):
        owner = owner.parent
    return owner


def _directive_frame(block: Node) -> Frame:
    """The directive line of a conditional and, on the one that opens it, its ``#endif``."""
    condition = block.child_by_field_name("condition") or block.child_by_field_name("name")
    end = first(block) if condition is None else last(condition)
    closing = _token_line(block, "#endif")
    return Frame(
        block, Lines(first(block), end), None if closing is None else Lines(closing, closing)
    )


def frame_of(block: Node, language: Language) -> Frame | None:
    """The frame of the statement list ``block``; ``None`` for the file's own list."""
    shape = shape_of(language)
    if is_a(block, shape.directives):
        return _directive_frame(block)
    owner = _owner(block, shape)
    if owner is None:
        return None
    start = first(owner)
    if owner.parent is not None and is_a(owner.parent, shape.prefixes):
        start = first(owner.parent)
    if shape.closing is Closing.INDENT:
        return Frame(owner, Lines(start, max(start, first(block) - 1)), None)
    if shape.closing is Closing.END:
        before = block.prev_sibling
        end = max(start, last(before) if before is not None else start)
        line = _token_line(block, "end") or _token_line(owner, "end")
        return Frame(owner, Lines(start, end), None if line is None else Lines(line, line))
    holder = _brace_holder(block, shape)
    if holder is None:
        return Frame(owner, Lines(start, max(start, first(block))), None)
    opened = next(first(child) for child in holder.children if child.type == "{")
    if block.children and block.children[0].type == ";":
        opened = first(block)  # an ``enum``: its constants end at the ``;`` before the members
    line = _token_line(holder, "}") or last(holder)
    return Frame(owner, Lines(start, max(start, opened)), Lines(line, line))


def closer_line(block: Node, language: Language) -> Lines | None:
    """The line that closes a block, or ``None`` for an indentation-based language."""
    if shape_of(language).closing is Closing.INDENT:
        return None
    frame = frame_of(block, language)
    return None if frame is None else frame.closing


def unit_of(statement: Node, language: Language) -> Node:
    """The member of the top-level statement list that holds ``statement``.

    The list is the file's own, or the body of a class. A window of code outside any function is
    cut from the members of that list, so an ``if`` at module level is taken whole.
    """
    shape = shape_of(language)
    current = statement
    while True:
        parent = current.parent
        if parent is None:
            return current
        if is_root(parent, shape) or (is_a(parent, shape.directives) and is_list(parent, shape)):
            return current
        if is_list(parent, shape) and is_a(_owner(parent, shape), shape.classes):
            return current
        current = parent


def _add(keep: set[int], node: Node) -> None:
    keep.update(range(first(node), max(first(node), last(node)) + 1))


def _add_lines(keep: set[int], lines: Lines) -> None:
    keep.update(range(lines.start, lines.end + 1))


def _continues_on(block: Node, owner: Node, line: int) -> bool:
    """Whether ``owner`` goes on after ``block`` on the line that closes it (``} else {``)."""
    current: Node | None = block
    while current is not None and current != owner:
        after = current.next_sibling
        while after is not None and after.type == "}":  # the braces of a wrapper (Kotlin)
            after = after.next_sibling
        if after is not None:
            return first(after) == line and after.type not in {";", ")"}
        current = current.parent
    return False


def _outside_list(node: Node, parent: Node, shape: LanguageShape, keep: set[int]) -> Node:
    """A move through a node that is not a statement list: a clause, a condition, a call."""
    whole = (
        is_a(node, shape.clauses)
        or is_a(parent, shape.wholes)
        or is_a(parent, shape.guards)
        or is_a(parent, shape.loops)
        or is_a(parent, shape.directives)
    )
    if whole:
        _add(keep, parent)
    return parent


def _through_frame(
    block: Node, frame: Frame, unit: Node, language: Language, *, to_unit: bool, keep: set[int]
) -> Node | None:
    """A move out of a statement list, to the statement or definition that owns it."""
    shape = shape_of(language)
    owner, closing = frame.owner, frame.closing
    if to_unit and owner == unit:
        if closing is not None:
            _add_lines(keep, closing)
        return None
    if is_a(owner, shape.clauses) or is_a(owner, shape.wholes):
        # The clause's own lines now; the next step keeps the whole statement it belongs to.
        _add(keep, owner)
        return owner
    if closing is None:
        _add_lines(keep, frame.opening)
        return owner
    if is_a(owner, shape.guards) and _continues_on(block, owner, closing.start):
        _add(keep, owner)  # ``} else {`` closes one branch and opens the next: keep both
        return owner
    _add_lines(keep, frame.opening)
    _add_lines(keep, closing)
    around = statement_of(owner, language) if is_a(owner, shape.functions) else None
    if around is not None and around != owner:
        # A callback: the call it is passed to starts before it and ends after it.
        _add_lines(keep, Lines(min(first(around), frame.opening.start), frame.opening.end))
        _add_lines(keep, Lines(closing.start, max(closing.start, last(around))))
    return owner


def _step(
    node: Node, unit: Node, language: Language, *, to_unit: bool, keep: set[int]
) -> Node | None:
    """One move from ``node`` towards ``unit``, keeping what the move passes; ``None`` stops.

    ``to_unit`` says that the unit is a function whose signature is already kept.
    """
    shape = shape_of(language)
    parent = node.parent
    if parent is None:
        return None
    if not is_list(parent, shape):
        return _outside_list(node, parent, shape, keep)
    for member in parent.named_children:
        if is_a(member, shape.companions):
            _add(keep, member)
    frame = None if is_root(parent, shape) else frame_of(parent, language)
    if frame is None:
        return None
    return _through_frame(parent, frame, unit, language, to_unit=to_unit, keep=keep)


def kept_lines(
    unit: Node, statement: Node, language: Language, *, signature: Lines | None
) -> set[int]:
    """Lines of ``unit`` that must survive when its interior is elided around ``statement``.

    Always kept: the lines of ``statement`` (the candidate's own), the unit's signature (for a
    function), and for every compound statement between the two the lines that open it and, in
    languages that close a block, the line that closes it (a guard that dominates the candidate is
    exactly the context whose absence makes a false positive). A compound statement that the
    candidate sits in a later part of, or that cannot be cut (``try``, ``match``, ``switch``, a
    preprocessor conditional inside a function), is kept whole.
    """
    keep: set[int] = set()
    _add(keep, statement)
    if signature is not None:
        keep.update(range(signature.start, signature.end + 1))
    if statement != unit and is_a(statement, shape_of(language).functions):
        around = statement_of(statement, language)
        if around is not None and around != statement:
            # A callback: the call it is passed to starts before it and ends after it.
            _add_lines(keep, Lines(first(around), first(statement)))
            _add_lines(keep, Lines(last(statement), last(around)))
    node: Node | None = statement
    while node is not None and node != unit:
        node = _step(node, unit, language, to_unit=signature is not None, keep=keep)
    return keep


def runs(lines: set[int]) -> list[Lines]:
    """Maximal runs of consecutive line numbers, in order."""
    ordered = sorted(lines)
    result: list[Lines] = []
    for number in ordered:
        if result and number == result[-1].end + 1:
            result[-1] = Lines(result[-1].start, number)
        else:
            result.append(Lines(number, number))
    return result
