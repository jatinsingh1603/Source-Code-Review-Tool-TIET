"""Structure perturbations after pseudonymisation, each behind its own flag (E26-02).

Owning epic: E26.

Pseudonymisation removes names; the shape of the code can still be matched against a public
corpus (layout, statement order, the pattern of small helpers). ``docs/research/INSIGHTS.md``
section 3.1 finds layout-level changes mostly benign for detection and control-flow
transformations destructive, so no control-flow transformation exists here at any setting.

**Order.** Pseudonymise, assert AST isomorphism (``validate``), then perturb, then run each
perturbation's own ``check``. A failed check raises ``PseudonymError`` and aborts preparation for
that candidate, which is the fail-closed rule of the engine. A perturbation that does not apply
(another language, nothing to change) returns its input unchanged.

**Line numbers.** Every perturbation keeps the number of lines, so a model citing payload line
``n`` still names a line of the payload; one that moves a line updates the line map, so restoration
still maps each payload line to the file line it came from.

**Coverage.** ``NormaliseLayout`` covers every language; the other four are Python only and
return other languages unchanged. The candidate's path is read from the slice: the payload lines
of its primary and taint-step segments, and every name written on them. ``ElideDeadContext``,
``InlineNeutralHelper`` and ``OutlineNeutralHelper`` touch only code off that path whose names
the path never uses, refuse anything inside a ``try``, loop, ``with``, class or decorator, and
share one post-condition (``_path_kept``): the line count and line map are unchanged, the payload
still parses and every path line is byte-for-byte what it was. All five are off by default and
none is recommended before the technique report has measured it.
"""

import itertools
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Protocol

from codekavach.core.log import get_logger
from codekavach.core.models import Language, LineMapEntry, SanitisedPayload
from codekavach.core.models.canonical import sha256_hex
from codekavach.core.models.enums import SegmentRole
from codekavach.core.models.slice import CodeSlice
from codekavach.core.models.text import SanitisedText, split_lines
from codekavach.parsing import REGISTRY
from codekavach.privacy.errors import PseudonymError
from codekavach.privacy.pseudonymise.validate import assert_same_shape, bare_root

if TYPE_CHECKING:
    from tree_sitter import Node

    from codekavach.privacy.pseudonymise.engine import PseudonymisationResult

_log = get_logger(__name__)
INDENT: Final = "    "
_LEADING: Final = re.compile(r"^[ \t]*")


@dataclass(frozen=True, slots=True)
class Perturbed:
    """The payload text and line map after one perturbation."""

    text: str
    line_map: tuple[LineMapEntry, ...]


class Perturbation(Protocol):
    """One structure perturbation: ``apply`` then ``check`` its own proof obligation."""

    id: str
    flag: str

    def apply(self, current: Perturbed, slice_: CodeSlice) -> Perturbed:
        """The perturbed text and line map; the input unchanged when it does not apply."""
        ...

    def check(self, before: Perturbed, after: Perturbed, slice_: CodeSlice) -> None:
        """Raise ``PseudonymError`` when ``after`` breaks the perturbation's obligation."""
        ...


def _same_line_count(before: Perturbed, after: Perturbed) -> None:
    if len(split_lines(before.text)) != len(split_lines(after.text)):
        raise PseudonymError("a perturbation changed the number of payload lines")


class NormaliseLayout:
    """Strip trailing space, expand tabs and re-indent by nesting depth at four spaces.

    The distinct indentation widths of the payload, in ascending order, become depths 0, 1, 2 and
    so on, so indentation keeps its order and equality (block structure is unchanged) and loses
    the author's style. Blank lines are kept, so line numbers do not move. Check: the re-parsed
    tree has the same node types as before.
    """

    id = "normalise_layout"
    flag = "privacy.perturb.normalise_layout"

    def apply(self, current: Perturbed, slice_: CodeSlice) -> Perturbed:
        """The payload re-indented by depth, with trailing space removed."""
        lines = split_lines(current.text)
        widths: set[int] = set()
        for line in lines:
            if line.strip():
                widths.add(len(_LEADING.match(line).group(0).expandtabs(4)))  # type: ignore[union-attr]
        depth = {width: index for index, width in enumerate(sorted(widths))}
        out = []
        for line in lines:
            body = line.rstrip()
            if not body.strip():
                out.append("")
                continue
            lead = _LEADING.match(body).group(0)  # type: ignore[union-attr]
            out.append(INDENT * depth[len(lead.expandtabs(4))] + body[len(lead) :])
        text = "\n".join(out) + ("\n" if current.text.endswith("\n") else "")
        return Perturbed(text, current.line_map)

    def check(self, before: Perturbed, after: Perturbed, slice_: CodeSlice) -> None:
        """The line count and the node types are unchanged."""
        _same_line_count(before, after)
        assert_same_shape(before.text, after.text, REGISTRY.get(slice_.language))


_ASSIGNMENT_RIGHT: Final = frozenset(
    {"identifier", "integer", "float", "string", "true", "false", "none"}
)


def _simple_assignment(node: "Node") -> tuple[str, frozenset[str]] | None:
    """``(target, names read)`` of a one-line ``name = name-or-literal`` statement, else None."""
    if node.type != "expression_statement" or node.named_child_count != 1:
        return None
    inner = node.named_children[0]
    if inner.type != "assignment" or inner.start_point[0] != inner.end_point[0]:
        return None
    left, right = inner.child_by_field_name("left"), inner.child_by_field_name("right")
    if left is None or right is None or left.type != "identifier":
        return None
    if right.type not in _ASSIGNMENT_RIGHT:
        return None
    read = (
        frozenset({right.text.decode()})
        if right.type == "identifier" and right.text
        else frozenset()
    )
    return (left.text or b"").decode(), read


def _single_line_map(line_map: Sequence[LineMapEntry]) -> dict[int, tuple[int, int]]:
    return {
        line: (entry.segment_index, entry.file_start_line + line - entry.payload_start_line)
        for entry in line_map
        for line in range(entry.payload_start_line, entry.payload_end_line + 1)
    }


def _runs(mapping: dict[int, tuple[int, int]]) -> tuple[LineMapEntry, ...]:
    """Linear runs of a per-line map, in payload order."""
    entries: list[LineMapEntry] = []
    run: list[int] = []  # first payload line, last, segment, first file line
    for line in sorted(mapping):
        segment, file_line = mapping[line]
        if run and run[1] == line - 1 and run[2] == segment and run[3] + line - run[0] == file_line:
            run[1] = line
            continue
        if run:
            entries.append(
                LineMapEntry(
                    payload_start_line=run[0],
                    payload_end_line=run[1],
                    segment_index=run[2],
                    file_start_line=run[3],
                )
            )
        run = [line, line, segment, file_line]
    if run:
        entries.append(
            LineMapEntry(
                payload_start_line=run[0],
                payload_end_line=run[1],
                segment_index=run[2],
                file_start_line=run[3],
            )
        )
    return tuple(entries)


class ReorderIndependentStatements:
    """Swap adjacent one-line assignments that do not depend on each other (Python only).

    A pair is swapped when both are ``name = name-or-literal`` in the same block on consecutive
    lines, the two targets differ, neither reads the other's target, nothing is called, and
    neither line is on the candidate's path (its primary or taint-step segments). The line map
    follows the swap. Check: the line count is unchanged and only whole lines moved.
    """

    id = "reorder_independent_statements"
    flag = "privacy.perturb.reorder_independent_statements"

    def _pairs(self, text: str, line_map: Sequence[LineMapEntry], slice_: CodeSlice) -> list[int]:
        """The 1-based first lines of the pairs to swap, without overlaps."""
        root = bare_root(text, REGISTRY.get(Language.PYTHON))
        if root.has_error:
            return []
        primary = _path_lines(line_map, slice_)
        firsts: list[int] = []
        stack = [root]
        while stack:
            node = stack.pop()
            children = node.named_children
            index = 0
            while index + 1 < len(children):
                a, b = children[index], children[index + 1]
                first, second = _simple_assignment(a), _simple_assignment(b)
                line = a.start_point[0] + 1
                if (
                    first is not None
                    and second is not None
                    and b.start_point[0] == a.start_point[0] + 1
                    and first[0] != second[0]
                    and first[0] not in second[1]
                    and second[0] not in first[1]
                    and line not in primary
                    and line + 1 not in primary
                ):
                    firsts.append(line)
                    index += 2
                    continue
                index += 1
            stack.extend(child for child in children if child.named_child_count)
        return sorted(firsts)

    def apply(self, current: Perturbed, slice_: CodeSlice) -> Perturbed:
        """The payload with each independent pair swapped, and the line map following it."""
        if slice_.language is not Language.PYTHON:
            return current
        lines = split_lines(current.text)
        firsts = self._pairs(current.text, current.line_map, slice_)
        if not firsts:
            return current
        mapping = _single_line_map(current.line_map)
        for first in firsts:
            a, b = first - 1, first
            lines[a], lines[b] = lines[b], lines[a]
            if first in mapping and first + 1 in mapping:
                mapping[first], mapping[first + 1] = mapping[first + 1], mapping[first]
        text = "\n".join(lines) + ("\n" if current.text.endswith("\n") else "")
        return Perturbed(text, _runs(mapping))

    def check(self, before: Perturbed, after: Perturbed, slice_: CodeSlice) -> None:
        """The line count is unchanged, the text still parses and only whole lines moved."""
        _same_line_count(before, after)
        root = bare_root(after.text, REGISTRY.get(Language.PYTHON))
        if root.has_error and not bare_root(before.text, REGISTRY.get(Language.PYTHON)).has_error:
            raise PseudonymError("a reordered payload no longer parses")
        if sorted(split_lines(before.text)) != sorted(split_lines(after.text)):
            raise PseudonymError("a reorder changed a line instead of moving it")


_PATH_ROLES: Final = frozenset({SegmentRole.PRIMARY, SegmentRole.TAINT_STEP})
"""Segments that carry the candidate's own path: its code and the taint steps leading to it."""

_REFUSED_ANCESTORS: Final = frozenset(
    {
        "try_statement",
        "for_statement",
        "while_statement",
        "with_statement",
        "class_definition",
        "decorated_definition",
        "lambda",
    }
)
"""Constructs a helper perturbation never works inside: non-local control flow, a loop body the
path may re-enter, a class body whose names are attributes, and decorated code."""

_IMPURE: Final = frozenset(
    {
        "call",
        "await",
        "yield",
        "named_expression",
        "lambda",
        "list_comprehension",
        "set_comprehension",
        "dictionary_comprehension",
        "generator_expression",
        "subscript",
        "attribute",
    }
)
"""Node types that can run code or bind a name, so an expression holding one is not neutral."""


def _path_lines(line_map: Sequence[LineMapEntry], slice_: CodeSlice) -> frozenset[int]:
    """Payload lines of the primary and taint-step segments: the candidate's path."""
    path = {i for i, seg in enumerate(slice_.segments) if seg.role in _PATH_ROLES}
    return frozenset(
        line
        for entry in line_map
        if entry.segment_index in path
        for line in range(entry.payload_start_line, entry.payload_end_line + 1)
    )


def _walk(node: "Node") -> "Iterator[Node]":
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        stack.extend(reversed(current.children))


def _names(node: "Node") -> list[str]:
    return [(n.text or b"").decode() for n in _walk(node) if n.type == "identifier"]


def _name_counts(root: "Node") -> dict[str, int]:
    counts: dict[str, int] = {}
    for name in _names(root):
        counts[name] = counts.get(name, 0) + 1
    return counts


def _path_names(root: "Node", path: frozenset[int]) -> frozenset[str]:
    """Every identifier written on a path line: the names the candidate's evidence uses."""
    return frozenset(
        (n.text or b"").decode()
        for n in _walk(root)
        if n.type == "identifier" and n.start_point[0] + 1 in path
    )


def _inside_refused(node: "Node") -> bool:
    parent = node.parent
    while parent is not None:
        if parent.type in _REFUSED_ANCESTORS:
            return True
        parent = parent.parent
    return False


def _neutral(node: "Node") -> bool:
    return not any(n.type in _IMPURE for n in _walk(node))


def _one_line(node: "Node") -> bool:
    return node.start_point[0] == node.end_point[0]


def _python_root(text: str) -> "Node | None":
    root = bare_root(text, REGISTRY.get(Language.PYTHON))
    return None if root.has_error else root


def _join(lines: Sequence[str], like: str) -> str:
    return "\n".join(lines) + ("\n" if like.endswith("\n") else "")


def _indent(line: str) -> str:
    return _LEADING.match(line).group(0)  # type: ignore[union-attr]


def _path_kept(before: Perturbed, after: Perturbed, slice_: CodeSlice) -> None:
    """The shared post-condition: same line count, still parses, the path untouched.

    Every path line is byte-for-byte what it was at the same payload line and the line map is
    unchanged, so every location the candidate references is still present and the node types
    on the candidate's own path are the same.
    """
    _same_line_count(before, after)
    if _python_root(before.text) is not None and _python_root(after.text) is None:
        raise PseudonymError("a perturbed payload no longer parses")
    if after.line_map != before.line_map:
        raise PseudonymError("a helper perturbation moved the line map")
    old, new = split_lines(before.text), split_lines(after.text)
    for line in _path_lines(before.line_map, slice_):
        if 0 < line <= len(old) and old[line - 1] != new[line - 1]:
            raise PseudonymError("a perturbation changed a line on the candidate's path")


def _dead_stores(text: str, line_map: Sequence[LineMapEntry], slice_: CodeSlice) -> list[int]:
    """1-based lines holding a neutral store that nothing reads and the path never names."""
    root = _python_root(text)
    if root is None:
        return []
    path = _path_lines(line_map, slice_)
    on_path = _path_names(root, path)
    counts = _name_counts(root)
    found = []
    for node in _walk(root):
        target = _simple_assignment(node)
        if target is None or node.start_point[0] + 1 in path:
            continue
        name, read = target
        if counts.get(name, 0) != 1 or name in on_path or read & on_path:
            continue
        if node.parent is None or node.parent.type != "block":
            continue  # a module-level name may be read by another file
        found.append(node.start_point[0] + 1)
    return sorted(found)


class ElideDeadContext:
    """Replace dead neutral stores outside the path with ``pass`` (Python only).

    A statement goes when it is a one-line ``name = name-or-literal`` inside a function, the
    name it writes is read nowhere in the payload, neither name appears on the candidate's path
    (primary and taint-step segments), and it is not a guard (an ``if``, ``assert``, ``raise`` or
    call is never touched). ``pass`` keeps the block valid and the line in place. Check: the shared
    post-condition, and every replaced line held a statement that passes the same test.
    """

    id = "elide_dead_context"
    flag = "privacy.perturb.elide_dead_context"

    def apply(self, current: Perturbed, slice_: CodeSlice) -> Perturbed:
        """The payload with each dead store replaced by ``pass`` at its indentation."""
        if slice_.language is not Language.PYTHON:
            return current
        dead = _dead_stores(current.text, current.line_map, slice_)
        if not dead:
            return current
        lines = split_lines(current.text)
        for line in dead:
            lines[line - 1] = _indent(lines[line - 1]) + "pass"
        return Perturbed(_join(lines, current.text), current.line_map)

    def check(self, before: Perturbed, after: Perturbed, slice_: CodeSlice) -> None:
        """The shared post-condition, and only dead stores became ``pass``."""
        _path_kept(before, after, slice_)
        dead = set(_dead_stores(before.text, before.line_map, slice_))
        for index, (old, new) in enumerate(
            zip(split_lines(before.text), split_lines(after.text), strict=True), start=1
        ):
            if old != new and (index not in dead or new.strip() != "pass"):
                raise PseudonymError("an elision removed a statement that is not dead context")


@dataclass(frozen=True, slots=True)
class _Inline:
    def_lines: tuple[int, int]
    call_line: int
    call_columns: tuple[int, int]
    replacement: str


def _substitute(body: "Node", params: Sequence[str], args: Sequence[str]) -> str:
    """The body's text with each parameter identifier replaced by its argument in parentheses."""
    text = (body.text or b"").decode()
    start = body.start_byte
    edits = sorted(
        (n.start_byte - start, n.end_byte - start, args[params.index((n.text or b"").decode())])
        for n in _walk(body)
        if n.type == "identifier" and (n.text or b"").decode() in params
    )
    out, cursor = [], 0
    raw = text.encode()
    for begin, end, arg in edits:
        out.append(raw[cursor:begin].decode())
        out.append(f"({arg})")
        cursor = end
    out.append(raw[cursor:].decode())
    return "(" + "".join(out) + ")"


@dataclass(frozen=True, slots=True)
class _Helper:
    name: str
    params: tuple[str, ...]
    expression: "Node"
    lines: tuple[int, int]


def _neutral_helper(
    node: "Node", path: frozenset[int], on_path: frozenset[str], counts: dict[str, int]
) -> _Helper | None:
    """The helper ``node`` defines when it is a qualifying two-line pure helper, else None."""
    name_node = node.child_by_field_name("name")
    params_node = node.child_by_field_name("parameters")
    body = node.child_by_field_name("body")
    if (
        node.type != "function_definition"
        or _inside_refused(node)
        or name_node is None
        or params_node is None
        or body is None
        or any(child.type != "identifier" for child in params_node.named_children)
    ):
        return None  # defaults, *args, **kwargs and annotations are refused
    name = (name_node.text or b"").decode()
    lines = (node.start_point[0] + 1, node.end_point[0] + 1)
    params = tuple((c.text or b"").decode() for c in params_node.named_children)
    statements = body.named_children
    if (
        lines[1] - lines[0] != 1
        or name in on_path
        or counts.get(name, 0) != 2  # its definition and its one call
        or any(line in path for line in lines)
        or len(set(params)) != len(params)
        or set(params) & on_path
        or len(statements) != 1
        or statements[0].type != "return_statement"
        or len(statements[0].named_children) != 1
    ):
        return None
    expression = statements[0].named_children[0]
    if (
        not _one_line(expression)
        or not _neutral(expression)
        or not set(_names(expression)) <= set(params)  # a free name could resolve elsewhere
    ):
        return None
    return _Helper(name, params, expression, lines)


def _only_call(root: "Node", helper: _Helper, path: frozenset[int]) -> "Node | None":
    """The helper's one call when it is a plain, neutral, positional call off the path."""
    call = next(
        (
            n
            for n in _walk(root)
            if n.type == "call"
            and (fn := n.child_by_field_name("function")) is not None
            and fn.type == "identifier"
            and (fn.text or b"").decode() == helper.name
        ),
        None,
    )
    if call is None or not _one_line(call) or _inside_refused(call):
        return None
    line = call.start_point[0] + 1
    if line in path or helper.lines[0] <= line <= helper.lines[1]:
        return None
    arguments = call.child_by_field_name("arguments")
    if arguments is None or arguments.type != "argument_list":
        return None
    args = arguments.named_children
    if len(args) != len(helper.params) or any(
        a.type in {"keyword_argument", "list_splat", "dictionary_splat"} or not _neutral(a)
        for a in args
    ):
        return None
    return call


def _inline_candidates(
    text: str, line_map: Sequence[LineMapEntry], slice_: CodeSlice
) -> list[_Inline]:
    root = _python_root(text)
    if root is None:
        return []
    path = _path_lines(line_map, slice_)
    on_path = _path_names(root, path)
    counts = _name_counts(root)
    plans: list[_Inline] = []
    used: set[int] = set()
    for node in _walk(root):
        helper = _neutral_helper(node, path, on_path, counts)
        call = None if helper is None else _only_call(root, helper, path)
        if helper is None or call is None:
            continue
        arguments = call.child_by_field_name("arguments")
        args = [] if arguments is None else arguments.named_children
        lines = {*helper.lines, call.start_point[0] + 1}
        if lines & used:
            continue
        used |= lines
        plans.append(
            _Inline(
                def_lines=helper.lines,
                call_line=call.start_point[0] + 1,
                call_columns=(call.start_point[1], call.end_point[1]),
                replacement=_substitute(
                    helper.expression, helper.params, [(a.text or b"").decode() for a in args]
                ),
            )
        )
    return plans


class InlineNeutralHelper:
    """Substitute a single-use, single-expression, side-effect-free helper's body (Python only).

    A helper qualifies when it is a two-line ``def h(a, b):`` / ``return <expr>`` outside any
    class, decorator, ``try``, loop or ``with``; its parameters are plain names; the expression
    is one line, calls nothing, reads only its parameters and binds nothing; it is called exactly
    once, with plain positional arguments that are neutral themselves; and neither the helper,
    its parameters nor the call site are on the candidate's path. The call becomes the
    parenthesised body and the definition's two lines become ``pass``, so the number, arity and
    call pattern of small helpers stop showing. Check: the shared post-condition, the helper's
    name is gone, and only the planned lines changed.
    """

    id = "inline_neutral_helpers"
    flag = "privacy.perturb.inline_neutral_helpers"

    def apply(self, current: Perturbed, slice_: CodeSlice) -> Perturbed:
        """The payload with each qualifying helper inlined at its one call."""
        if slice_.language is not Language.PYTHON:
            return current
        plans = _inline_candidates(current.text, current.line_map, slice_)
        if not plans:
            return current
        lines = split_lines(current.text)
        for plan in plans:
            row = lines[plan.call_line - 1].encode()
            begin, end = plan.call_columns
            lines[plan.call_line - 1] = row[:begin].decode() + plan.replacement + row[end:].decode()
            for line in range(plan.def_lines[0], plan.def_lines[1] + 1):
                lines[line - 1] = _indent(lines[plan.def_lines[0] - 1]) + "pass"
        return Perturbed(_join(lines, current.text), current.line_map)

    def check(self, before: Perturbed, after: Perturbed, slice_: CodeSlice) -> None:
        """The shared post-condition, and only the planned definition and call lines changed."""
        _path_kept(before, after, slice_)
        planned = {
            line
            for plan in _inline_candidates(before.text, before.line_map, slice_)
            for line in (*range(plan.def_lines[0], plan.def_lines[1] + 1), plan.call_line)
        }
        for index, (old, new) in enumerate(
            zip(split_lines(before.text), split_lines(after.text), strict=True), start=1
        ):
            if old != new and index not in planned:
                raise PseudonymError("an inlining changed a line it did not plan")


_SIMPLE_STATEMENTS: Final = frozenset({"expression_statement", "pass_statement"})
_HELPER_NAME: Final = re.compile(r"\bfn_(\d+)\b")


def _outline_runs(text: str, line_map: Sequence[LineMapEntry], slice_: CodeSlice) -> list[range]:
    """1-based line ranges of runs of neutral statements that can move into a helper."""
    root = _python_root(text)
    if root is None:
        return []
    path = _path_lines(line_map, slice_)
    counts = _name_counts(root)
    runs: list[range] = []
    for block in (n for n in _walk(root) if n.type == "block"):
        owner = block.parent
        if owner is None or owner.type != "function_definition" or _inside_refused(owner):
            continue
        members: list[list[Node]] = [[]]
        for statement in block.named_children:
            if _outline_member(statement, path):
                members[-1].append(statement)
            elif members[-1]:
                members.append([])
        for group in members:
            runs.extend(_closed_runs(group, counts))
    return runs


def _outline_member(statement: "Node", path: frozenset[int]) -> bool:
    if statement.type not in _SIMPLE_STATEMENTS or not _one_line(statement):
        return False
    if statement.start_point[0] + 1 in path:
        return False
    return all(
        n.type not in {"yield", "await", "named_expression", "lambda"} for n in _walk(statement)
    )


def _closed_runs(group: Sequence["Node"], counts: dict[str, int]) -> list[range]:
    """The longest closed runs of two or more statements in ``group``, left to right."""
    found: list[range] = []
    start = 0
    while start < len(group) - 1:
        end = next(
            (
                stop
                for stop in range(len(group), start + 1, -1)
                if _closed_run(group[start:stop], counts)
            ),
            None,
        )
        if end is None:
            start += 1
            continue
        found.append(range(group[start].start_point[0] + 1, group[end - 1].start_point[0] + 2))
        start = end
    return found


def _closed_run(run: Sequence["Node"], counts: dict[str, int]) -> bool:
    """Every name the run touches is used only inside the run, and the lines are consecutive."""
    for a, b in itertools.pairwise(run):
        if b.start_point[0] != a.start_point[0] + 1:
            return False
    inside: dict[str, int] = {}
    for statement in run:
        for name in _names(statement):
            inside[name] = inside.get(name, 0) + 1
    return all(counts.get(name, 0) == seen for name, seen in inside.items())


class OutlineNeutralHelper:
    """Lift a run of neutral statements into a generated ``fn_n`` helper (Python only).

    A run is two or more consecutive one-line expression statements inside a function (not in
    a class, decorator, ``try``, loop or ``with``) that yield, await, bind with ``:=`` or define
    a lambda nowhere, sit off the candidate's path, and touch only names that no other code in
    the payload reads or writes. The run's first line becomes ``def fn_n(): s1; s2; ...``, its
    second line calls ``fn_n()`` and the rest become blank, so the block's shape stops being a
    fingerprint while every line keeps its place. A model citing a line of the moved run is
    mapped to the run's first file line. Check: the shared post-condition, only planned lines
    changed and the helper name was unused before.
    """

    id = "outline_neutral_blocks"
    flag = "privacy.perturb.outline_neutral_blocks"

    def apply(self, current: Perturbed, slice_: CodeSlice) -> Perturbed:
        """The payload with each qualifying run moved into a new helper."""
        if slice_.language is not Language.PYTHON:
            return current
        runs = _outline_runs(current.text, current.line_map, slice_)
        if not runs:
            return current
        taken = [int(m.group(1)) for m in _HELPER_NAME.finditer(current.text)]
        number = max(taken, default=0)
        lines = split_lines(current.text)
        for run in runs:
            number += 1
            lead = _indent(lines[run.start - 1])
            body = "; ".join(lines[line - 1].strip() for line in run)
            lines[run.start - 1] = f"{lead}def fn_{number}(): {body}"
            lines[run.start] = f"{lead}fn_{number}()"
            for line in range(run.start + 2, run.stop):
                lines[line - 1] = ""
        return Perturbed(_join(lines, current.text), current.line_map)

    def check(self, before: Perturbed, after: Perturbed, slice_: CodeSlice) -> None:
        """The shared post-condition, only planned lines changed and the helper names are new."""
        _path_kept(before, after, slice_)
        planned = {
            line for run in _outline_runs(before.text, before.line_map, slice_) for line in run
        }
        for index, (old, new) in enumerate(
            zip(split_lines(before.text), split_lines(after.text), strict=True), start=1
        ):
            if old != new and index not in planned:
                raise PseudonymError("an outlining changed a line it did not plan")
        old_names = set(_HELPER_NAME.findall(before.text))
        new_names = set(_HELPER_NAME.findall(after.text)) - old_names
        for name in new_names:
            if f"fn_{name}" in before.text:
                raise PseudonymError("an outlining reused a helper name")


PERTURBATIONS: Final[dict[str, Perturbation]] = {
    "normalise_layout": NormaliseLayout(),
    "reorder_independent_statements": ReorderIndependentStatements(),
    "elide_dead_context": ElideDeadContext(),
    "inline_neutral_helpers": InlineNeutralHelper(),
    "outline_neutral_blocks": OutlineNeutralHelper(),
}
"""Every perturbation by its ``privacy.perturb`` key, in the order they run."""


def enabled_perturbations(settings: object) -> tuple[str, ...]:
    """The keys of ``privacy.perturb`` that are switched on, in running order."""
    return tuple(name for name in PERTURBATIONS if getattr(settings, name, False))


def apply_perturbations(
    result: "PseudonymisationResult", names: Sequence[str], slice_: CodeSlice
) -> "PseudonymisationResult":
    """``result`` with each named perturbation applied and checked, in ``PERTURBATIONS`` order.

    Raises:
        PseudonymError: a perturbation's own check failed; the candidate is not prepared.
    """
    payload = result.payload
    current = Perturbed(payload.text.expose(), payload.line_map)
    for name in (key for key in PERTURBATIONS if key in names):
        perturbation = PERTURBATIONS[name]
        after = perturbation.apply(current, slice_)
        perturbation.check(current, after, slice_)
        current = after
    if current.text == payload.text.expose():
        return result
    _log.debug("payload_perturbed", perturbations=[key for key in PERTURBATIONS if key in names])
    changed: SanitisedPayload = payload.model_copy(
        update={
            "text": SanitisedText(current.text),
            "payload_hash": sha256_hex(current.text),
            "line_map": current.line_map,
        }
    )
    return type(result)(payload=changed, batch=result.batch, provenance=result.provenance)
