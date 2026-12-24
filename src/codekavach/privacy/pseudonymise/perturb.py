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

**Coverage.** ``NormaliseLayout`` covers every language with a syntax tree. The other four read
one table per language (``perturb_syntax``): Python, JavaScript, TypeScript, Java, C# and Go for
all four, C and C++ for reordering and dead context, where nothing below a preprocessor
conditional is touched. A language without a table is returned unchanged, and ``not_covered``
names each perturbation that was asked for and does not know the language of a payload, so that
the scan and its attestation can say it.

**The path.** The candidate's path is read from the slice: the payload lines of its primary and
taint-step segments, and every word written on them. ``ElideDeadContext``, ``InlineNeutralHelper``
and ``OutlineNeutralHelper`` touch only code off that path whose names the path never uses. The
last two refuse anything inside a loop or a handler of errors. The three share one post-condition
(``_path_kept``): the line count and line map are unchanged, the payload still parses and every
path line is byte-for-byte what it was. All five are off by default and none is recommended
before the technique report has measured it.
"""

import itertools
import re
from collections.abc import Collection, Mapping, Sequence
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
from codekavach.privacy.pseudonymise.perturb_syntax import (
    SYNTAX,
    PerturbSyntax,
    alone_on_lines,
    conditional,
    declared_type,
    enclosing_type,
    inside_refused,
    is_local,
    is_private,
    neutral,
    one_line,
    one_type,
    text_of,
    variables,
    walk,
    word_counts,
)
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

    def covers(self, language: Language) -> bool:
        """Whether it can change code of ``language`` at all."""
        ...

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
    the author's style. Blank lines are kept, so line numbers do not move, and so is the style of
    the quotes, which is a part of the syntax in most languages. Check: the re-parsed tree has the
    same node types as before.
    """

    id = "normalise_layout"
    flag = "privacy.perturb.normalise_layout"

    def covers(self, language: Language) -> bool:
        """Every language: indentation is all it reads."""
        return True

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


_PATH_ROLES: Final = frozenset({SegmentRole.PRIMARY, SegmentRole.TAINT_STEP})
"""Segments that carry the candidate's own path: its code and the taint steps leading to it."""


@dataclass(frozen=True, slots=True)
class _View:
    """One payload parsed for a perturbation: its tree, its words and the candidate's path."""

    root: "Node"
    syntax: PerturbSyntax
    lines: list[str]
    counts: Mapping[str, int]
    path: frozenset[int]
    on_path: frozenset[str]
    """Every word on a path line: the names the candidate's evidence uses are among them."""

    @classmethod
    def of(cls, current: Perturbed, slice_: CodeSlice) -> "_View | None":
        """The view of ``current``; ``None`` for a language without a table or a broken parse."""
        syntax = SYNTAX.get(slice_.language)
        if syntax is None:
            return None
        root = bare_root(current.text, REGISTRY.get(slice_.language))
        if root.has_error:
            return None
        lines = split_lines(current.text)
        path = _path_lines(current.line_map, slice_)
        written = "\n".join(lines[line - 1] for line in path if 0 < line <= len(lines))
        return cls(
            root=root,
            syntax=syntax,
            lines=lines,
            counts=word_counts(current.text),
            path=path,
            on_path=frozenset(word_counts(written)),
        )

    def off_path(self, node: "Node") -> bool:
        """Whether no line of ``node`` is on the candidate's path."""
        return self.path.isdisjoint(range(node.start_point[0] + 1, node.end_point[0] + 2))


def _path_lines(line_map: Sequence[LineMapEntry], slice_: CodeSlice) -> frozenset[int]:
    """Payload lines of the primary and taint-step segments: the candidate's path."""
    path = {i for i, seg in enumerate(slice_.segments) if seg.role in _PATH_ROLES}
    return frozenset(
        line
        for entry in line_map
        if entry.segment_index in path
        for line in range(entry.payload_start_line, entry.payload_end_line + 1)
    )


def _join(lines: Sequence[str], like: str) -> str:
    return "\n".join(lines) + ("\n" if like.endswith("\n") else "")


def _indent(line: str) -> str:
    return _LEADING.match(line).group(0)  # type: ignore[union-attr]


def _still_parses(before: Perturbed, after: Perturbed, slice_: CodeSlice) -> None:
    spec = REGISTRY.get(slice_.language)
    if bare_root(after.text, spec).has_error and not bare_root(before.text, spec).has_error:
        raise PseudonymError("a perturbed payload no longer parses")


def _path_kept(before: Perturbed, after: Perturbed, slice_: CodeSlice) -> None:
    """The shared post-condition: same line count, still parses, the path untouched.

    Every path line is byte-for-byte what it was at the same payload line and the line map is
    unchanged, so every location the candidate references is still present and the node types
    on the candidate's own path are the same.
    """
    _same_line_count(before, after)
    _still_parses(before, after, slice_)
    if after.line_map != before.line_map:
        raise PseudonymError("a helper perturbation moved the line map")
    old, new = split_lines(before.text), split_lines(after.text)
    for line in _path_lines(before.line_map, slice_):
        if 0 < line <= len(old) and old[line - 1] != new[line - 1]:
            raise PseudonymError("a perturbation changed a line on the candidate's path")


def _swap_pairs(view: _View) -> list[int]:
    """The 1-based first lines of the pairs of independent stores to swap, without overlaps."""
    firsts: list[int] = []
    for parent in walk(view.root):
        children = parent.named_children
        index = 0
        while index + 1 < len(children):
            a, b = children[index], children[index + 1]
            index += 1
            first, second = view.syntax.store(a), view.syntax.store(b)
            if (
                first is not None
                and second is not None
                and b.start_point[0] == a.start_point[0] + 1
                and first[0] != second[0]
                and first[0] not in second[1]
                and second[0] not in first[1]
                and view.off_path(a)
                and view.off_path(b)
                and alone_on_lines(a, view.lines)
                and alone_on_lines(b, view.lines)
                and text_of(a).endswith(";") == text_of(b).endswith(";")  # or it joins the next
                and not conditional(a)
            ):
                firsts.append(a.start_point[0] + 1)
                index += 1
    return sorted(firsts)


class ReorderIndependentStatements:
    """Swap adjacent one-line stores that do not depend on each other.

    A pair is swapped when both write one name from a name or a literal (outside Python: declare
    one local variable) in the same block, each alone on its line and the lines consecutive, the
    two targets differ, neither reads the other's target, nothing is called, and neither line is
    on the candidate's path (its primary or taint-step segments). The line map follows the swap.
    Check: the line count is unchanged and only whole lines moved.
    """

    id = "reorder_independent_statements"
    flag = "privacy.perturb.reorder_independent_statements"

    def covers(self, language: Language) -> bool:
        """The languages with a table."""
        return language in SYNTAX

    def apply(self, current: Perturbed, slice_: CodeSlice) -> Perturbed:
        """The payload with each independent pair swapped, and the line map following it."""
        view = _View.of(current, slice_)
        firsts = [] if view is None else _swap_pairs(view)
        if not firsts:
            return current
        lines = split_lines(current.text)
        mapping = _single_line_map(current.line_map)
        for first in firsts:
            a, b = first - 1, first
            lines[a], lines[b] = lines[b], lines[a]
            if first in mapping and first + 1 in mapping:
                mapping[first], mapping[first + 1] = mapping[first + 1], mapping[first]
        return Perturbed(_join(lines, current.text), _runs(mapping))

    def check(self, before: Perturbed, after: Perturbed, slice_: CodeSlice) -> None:
        """The line count is unchanged, the text still parses and only whole lines moved."""
        _same_line_count(before, after)
        _still_parses(before, after, slice_)
        if sorted(split_lines(before.text)) != sorted(split_lines(after.text)):
            raise PseudonymError("a reorder changed a line instead of moving it")


def _dead_stores(view: _View) -> list[int]:
    """1-based lines holding a neutral store that nothing reads and the path never names."""
    found = []
    for node in walk(view.root):
        target = view.syntax.store(node)
        if target is None or not view.off_path(node):
            continue
        name, read = target
        if view.counts.get(name, 0) != 1 or name in view.on_path or read & view.on_path:
            continue
        if not is_local(node, view.syntax) or conditional(node):
            continue  # a name of a module may be read by another file
        if alone_on_lines(node, view.lines):
            found.append(node.start_point[0] + 1)
    return sorted(found)


class ElideDeadContext:
    """Take away dead neutral stores outside the path.

    A statement goes when it is a one-line store of a name or a literal inside a function, the
    name it writes is a word that stands nowhere else in the payload, neither name appears on the
    candidate's path (primary and taint-step segments), and it is not a guard (an ``if``,
    ``assert``, ``raise`` or call is never touched). The line stays: with ``pass`` in Python and
    ``;`` in JavaScript and TypeScript, empty elsewhere. Check: the shared post-condition, and
    every line that changed held a statement that passes the same test.
    """

    id = "elide_dead_context"
    flag = "privacy.perturb.elide_dead_context"

    def covers(self, language: Language) -> bool:
        """The languages with a table."""
        return language in SYNTAX

    def apply(self, current: Perturbed, slice_: CodeSlice) -> Perturbed:
        """The payload without its dead stores."""
        view = _View.of(current, slice_)
        dead = [] if view is None else _dead_stores(view)
        if view is None or not dead:
            return current
        lines = split_lines(current.text)
        for line in dead:
            lines[line - 1] = _filler(view.syntax, lines[line - 1])
        return Perturbed(_join(lines, current.text), current.line_map)

    def check(self, before: Perturbed, after: Perturbed, slice_: CodeSlice) -> None:
        """The shared post-condition, and only dead stores went."""
        _path_kept(before, after, slice_)
        view = _View.of(before, slice_)
        dead = frozenset() if view is None else frozenset(_dead_stores(view))
        old, new = split_lines(before.text), split_lines(after.text)
        for number in _changed(before, after):
            line = new[number - 1]
            if view is None or number not in dead or line != _filler(view.syntax, old[number - 1]):
                raise PseudonymError("an elision removed a statement that is not dead context")


def _filler(syntax: PerturbSyntax, like: str) -> str:
    """What stands on a line whose statement went."""
    return _indent(like) + syntax.filler if syntax.filler else ""


def _changed(before: Perturbed, after: Perturbed) -> list[int]:
    """The 1-based lines that differ; both texts have the same number of lines."""
    pairs = zip(split_lines(before.text), split_lines(after.text), strict=True)
    return [number for number, (old, new) in enumerate(pairs, start=1) if old != new]


@dataclass(frozen=True, slots=True)
class _Inline:
    def_lines: tuple[int, int]
    call_line: int
    call_columns: tuple[int, int]
    replacement: str


@dataclass(frozen=True, slots=True)
class _Helper:
    name: str
    params: tuple[str, ...]
    expression: "Node"
    lines: tuple[int, int]
    kind: str | None
    """The one type of the helper in a language that converts values, else ``None``."""
    owner: int | None
    """The class it is a method of."""


def _substitute(body: "Node", params: Sequence[str], args: Sequence[str]) -> str:
    """The body's text with each parameter identifier replaced by its argument in parentheses."""
    raw = body.text or b""
    start = body.start_byte
    out, cursor = [], 0
    for node in walk(body):
        name = text_of(node)
        if node.type != "identifier" or name not in params:
            continue
        out.append(raw[cursor : node.start_byte - start].decode())
        out.append(f"({args[params.index(name)]})")
        cursor = node.end_byte - start
    out.append(raw[cursor:].decode())
    return "(" + "".join(out) + ")"


def _returned(body: "Node", syntax: PerturbSyntax) -> "Node | None":
    """The expression of a body that is one ``return`` on one line."""
    statements = body.named_children
    if (
        body.type not in syntax.blocks
        or len(statements) != 1
        or statements[0].type != "return_statement"
        or statements[0].named_child_count != 1
    ):
        return None
    expression = statements[0].named_children[0]
    if expression.type == "expression_list":  # Go can return more than one value
        if expression.named_child_count != 1:
            return None
        expression = expression.named_children[0]
    return expression if one_line(expression) and neutral(expression, syntax) else None


def _neutral_helper(node: "Node", view: _View) -> _Helper | None:
    """The helper ``node`` defines when it is a qualifying small pure helper, else None."""
    syntax = view.syntax
    if node.type != syntax.definition or inside_refused(node, syntax):
        return None
    name_node, params_node, body = (
        node.child_by_field_name(field) for field in ("name", "parameters", "body")
    )
    if name_node is None or params_node is None or body is None:
        return None
    declared = syntax.parameters(params_node)
    expression = _returned(body, syntax)
    if (
        declared is None  # defaults, rest parameters and patterns are refused
        or expression is None
        or node.child_by_field_name("type_parameters") is not None
        or any(child.type in {"async", "throws"} for child in node.children)
        or not is_private(node, syntax)
        or not alone_on_lines(node, view.lines)
        or not view.off_path(node)
    ):
        return None
    name, params = text_of(name_node), tuple(param for param, _ in declared)
    kind = one_type(node, declared) if syntax.typed else None
    free = variables(expression)
    if (
        node.end_point[0] - node.start_point[0] > syntax.lines
        or name in view.on_path
        or view.counts.get(name, 0) != 2  # its definition and its one call
        or len(set(params)) != len(params)
        or set(params) & view.on_path
        or not free <= set(params)  # a free name could resolve elsewhere
        or (syntax.typed and (kind is None or not free))
    ):
        return None
    lines = (node.start_point[0] + 1, node.end_point[0] + 1)
    return _Helper(name, params, expression, lines, kind, enclosing_type(node, syntax))


_STATEMENTS: Final = frozenset(
    {"expression_statement", "go_statement", "defer_statement", "decorator"}
)
"""What has to hold a call: the value of an expression in parentheses cannot stand there."""


def _only_call(helper: _Helper, view: _View) -> "Node | None":
    """The helper's one call when it is a plain, neutral, positional call off the path."""
    syntax = view.syntax
    call = next(
        (
            node
            for node in walk(view.root)
            if node.type == syntax.call
            and (named := node.child_by_field_name("function") or node.child_by_field_name("name"))
            is not None
            and named.type == "identifier"
            and text_of(named) == helper.name
            and node.child_by_field_name("object") is None
        ),
        None,
    )
    if call is None or not one_line(call) or inside_refused(call, syntax):
        return None
    line = call.start_point[0] + 1
    if line in view.path or helper.lines[0] <= line <= helper.lines[1]:
        return None
    if enclosing_type(call, syntax) != helper.owner:
        return None
    if syntax.filler != "pass" and (
        (call.parent is not None and call.parent.type in _STATEMENTS)
        or not view.lines[line - 1].encode()[: call.start_point[1]].strip()
    ):
        return None  # a line that starts with a parenthesis can continue the line before it
    return call if _arguments(call, helper, view) is not None else None


def _arguments(call: "Node", helper: _Helper, view: _View) -> list[str] | None:
    """The texts of the arguments, when each one can stand in place of its parameter."""
    syntax = view.syntax
    node = call.child_by_field_name("arguments")
    if node is None or node.type != syntax.arguments:
        return None
    values = [
        child.named_children[0] if child.type == "argument" and child.child_count == 1 else child
        for child in node.named_children
    ]
    refused = {"keyword_argument", "list_splat", "dictionary_splat", "argument"}
    if len(values) != len(helper.params) or any(
        value.type in refused or not neutral(value, syntax) for value in values
    ):
        return None
    if helper.kind is not None:
        for value in values:
            names = variables(value)
            if any(declared_type(name, call, syntax) != helper.kind for name in names):
                return None
            if not names and helper.kind != "int":
                return None  # a literal alone is an ``int`` and would be calculated as one
    return [text_of(value) for value in values]


def _inline_candidates(view: _View) -> list[_Inline]:
    plans: list[_Inline] = []
    used: set[int] = set()
    for node in walk(view.root):
        helper = _neutral_helper(node, view)
        call = None if helper is None else _only_call(helper, view)
        args = None if helper is None or call is None else _arguments(call, helper, view)
        if helper is None or call is None or args is None:
            continue
        call_line = call.start_point[0] + 1
        lines = {*range(helper.lines[0], helper.lines[1] + 1), call_line}
        if lines & used:
            continue
        used |= lines
        plans.append(
            _Inline(
                def_lines=helper.lines,
                call_line=call_line,
                call_columns=(call.start_point[1], call.end_point[1]),
                replacement=_substitute(helper.expression, helper.params, args),
            )
        )
    return plans


class InlineNeutralHelper:
    """Substitute a single-use, single-expression, side-effect-free helper's body.

    A helper qualifies when its body is one ``return`` of an expression on one line, outside any
    loop or handler of errors; its parameters are plain names; the expression calls nothing, reads
    only its parameters and binds nothing; it is called exactly once, with plain positional
    arguments that are neutral themselves; and neither the helper, its parameters nor the call
    site are on the candidate's path. In Java, C# and Go the parameters, the result and the
    variables of the call must have one whole-number type besides, because a declared type
    converts the value it is given, and a method must be ``private static``. The call becomes the
    parenthesised body and the lines of the definition go, so the number, arity and call pattern
    of small helpers stop showing. Check: the shared post-condition, and only the planned lines
    changed.
    """

    id = "inline_neutral_helpers"
    flag = "privacy.perturb.inline_neutral_helpers"

    def covers(self, language: Language) -> bool:
        """The languages whose table names a definition; a macro can change one in C and C++."""
        return language in SYNTAX and SYNTAX[language].definition is not None

    def apply(self, current: Perturbed, slice_: CodeSlice) -> Perturbed:
        """The payload with each qualifying helper inlined at its one call."""
        view = _View.of(current, slice_)
        plans = [] if view is None else _inline_candidates(view)
        if view is None or not plans:
            return current
        lines = split_lines(current.text)
        for plan in plans:
            row = lines[plan.call_line - 1].encode()
            begin, end = plan.call_columns
            lines[plan.call_line - 1] = row[:begin].decode() + plan.replacement + row[end:].decode()
            first = lines[plan.def_lines[0] - 1]
            for line in range(plan.def_lines[0], plan.def_lines[1] + 1):
                lines[line - 1] = _filler(view.syntax, first)
        return Perturbed(_join(lines, current.text), current.line_map)

    def check(self, before: Perturbed, after: Perturbed, slice_: CodeSlice) -> None:
        """The shared post-condition, and only the planned definition and call lines changed."""
        _path_kept(before, after, slice_)
        view = _View.of(before, slice_)
        planned = {
            line
            for plan in ([] if view is None else _inline_candidates(view))
            for line in (*range(plan.def_lines[0], plan.def_lines[1] + 1), plan.call_line)
        }
        if not planned.issuperset(_changed(before, after)):
            raise PseudonymError("an inlining changed a line it did not plan")


_HELPER_NAME: Final = re.compile(r"\bfn_(\d+)\b")


def _outline_runs(view: _View) -> list[range]:
    """1-based line ranges of runs of neutral statements that can move into a helper."""
    syntax = view.syntax
    runs: list[range] = []
    for block in (node for node in walk(view.root) if node.type in syntax.blocks):
        owner = block.parent
        if owner is None or owner.type not in syntax.functions or inside_refused(owner, syntax):
            continue
        members: list[list[Node]] = [[]]
        for statement in block.named_children:
            if _outline_member(statement, view):
                members[-1].append(statement)
            elif members[-1]:
                members.append([])
        for group in members:
            runs.extend(_closed_runs(group, view.counts))
    return runs


def _outline_member(statement: "Node", view: _View) -> bool:
    syntax = view.syntax
    if statement.type not in syntax.movable or not alone_on_lines(statement, view.lines):
        return False
    if not one_line(statement) or not view.off_path(statement):
        return False
    if syntax.neutral_runs and syntax.store(statement) is None:
        return False
    if [child.type for child in statement.named_children] == ["string"]:
        return False  # a docstring or a directive says something about the function it opens
    return all(node.type not in syntax.unmovable for node in walk(statement))


def _closed_runs(group: Sequence["Node"], counts: Mapping[str, int]) -> list[range]:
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


def _closed_run(run: Sequence["Node"], counts: Mapping[str, int]) -> bool:
    """Every name the run touches is used only inside the run, and the lines are consecutive."""
    for a, b in itertools.pairwise(run):
        if b.start_point[0] != a.start_point[0] + 1:
            return False
    inside = word_counts("\n".join(map(text_of, run)))
    names: frozenset[str] = frozenset().union(*map(variables, run))
    return all(counts.get(name, 0) == inside[name] for name in names)


class OutlineNeutralHelper:
    """Lift a run of neutral statements into a generated ``fn_n`` helper.

    A run is two or more consecutive one-line statements inside a function (not in a loop or a
    handler of errors) that neither suspend nor bind a name outside themselves, sit off the
    candidate's path, and touch only names that no other code in the payload reads or writes. In
    Java, C# and Go only declarations of neutral values are taken: a call could throw what the
    helper does not declare. The run's first line becomes the helper, its second line the call
    and the rest become blank, so the block's shape stops being a fingerprint while every line
    keeps its place. A model citing a line of the moved run is mapped to the run's first file
    line. Check: the shared post-condition, only planned lines changed and the helper name was
    unused before.
    """

    id = "outline_neutral_blocks"
    flag = "privacy.perturb.outline_neutral_blocks"

    def covers(self, language: Language) -> bool:
        """The languages with a function inside a function; C has none."""
        return language in SYNTAX and bool(SYNTAX[language].movable)

    def apply(self, current: Perturbed, slice_: CodeSlice) -> Perturbed:
        """The payload with each qualifying run moved into a new helper."""
        view = _View.of(current, slice_)
        runs = [] if view is None else _outline_runs(view)
        if view is None or not runs:
            return current
        taken = [int(m.group(1)) for m in _HELPER_NAME.finditer(current.text)]
        number = max(taken, default=0)
        lines = split_lines(current.text)
        helper, call = view.syntax.outline
        for run in runs:
            number += 1
            lead = _indent(lines[run.start - 1])
            body = "; ".join(lines[line - 1].strip().rstrip("; ") for line in run)
            lines[run.start - 1] = lead + helper.format(name=f"fn_{number}", body=body)
            lines[run.start] = lead + call.format(name=f"fn_{number}")
            for line in range(run.start + 2, run.stop):
                lines[line - 1] = ""
        return Perturbed(_join(lines, current.text), current.line_map)

    def check(self, before: Perturbed, after: Perturbed, slice_: CodeSlice) -> None:
        """The shared post-condition, only planned lines changed and the helper names are new."""
        _path_kept(before, after, slice_)
        view = _View.of(before, slice_)
        planned = {line for run in ([] if view is None else _outline_runs(view)) for line in run}
        if not planned.issuperset(_changed(before, after)):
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


def not_covered(
    names: Collection[str], language: Language, *, structured: bool = False
) -> tuple[str, ...]:
    """The perturbations of ``names`` that cannot change a payload in ``language``.

    ``structured`` is a configuration file or SQL: it has no syntax tree, so none of them can.
    """
    return tuple(
        name
        for name, perturbation in PERTURBATIONS.items()
        if name in names and (structured or not perturbation.covers(language))
    )


def apply_perturbations(
    result: "PseudonymisationResult", names: Sequence[str], slice_: CodeSlice
) -> "PseudonymisationResult":
    """``result`` with each named perturbation applied and checked, in ``PERTURBATIONS`` order.

    Raises:
        PseudonymError: a perturbation's own check failed; the candidate is not prepared.
    """
    payload = result.payload
    if payload.structured:
        return result
    current = Perturbed(payload.text.expose(), payload.line_map)
    unknown = not_covered(names, slice_.language)
    for name in (key for key in PERTURBATIONS if key in names and key not in unknown):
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
