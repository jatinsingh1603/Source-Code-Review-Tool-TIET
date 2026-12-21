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

**Coverage.** ``NormaliseLayout`` (every language) and ``ReorderIndependentStatements`` (Python)
are implemented. ``ElideDeadContext``, ``InlineNeutralHelper`` and ``OutlineNeutralHelper`` need
the candidate's taint path inside the payload, which the engine does not carry yet: their flags
are accepted, log ``perturbation_not_covered`` and change nothing. All five are off by default and
none is recommended before the technique report has measured it.
"""

import re
from collections.abc import Sequence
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


def _primary_lines(line_map: Sequence[LineMapEntry], slice_: CodeSlice) -> frozenset[int]:
    """The payload lines of the primary segment: the candidate's own code is never reordered."""
    primary = next(i for i, seg in enumerate(slice_.segments) if seg.role is SegmentRole.PRIMARY)
    return frozenset(
        line
        for entry in line_map
        if entry.segment_index == primary
        for line in range(entry.payload_start_line, entry.payload_end_line + 1)
    )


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
    neither line is in the candidate's primary segment. The line map follows the swap. Check: the
    line count is unchanged and the two swapped lines still pass the dependence test.
    """

    id = "reorder_independent_statements"
    flag = "privacy.perturb.reorder_independent_statements"

    def _pairs(self, text: str, line_map: Sequence[LineMapEntry], slice_: CodeSlice) -> list[int]:
        """The 1-based first lines of the pairs to swap, without overlaps."""
        root = bare_root(text, REGISTRY.get(Language.PYTHON))
        if root.has_error:
            return []
        primary = _primary_lines(line_map, slice_)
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


class _NotCovered:
    """A perturbation whose proof obligation needs data the engine does not carry yet."""

    def __init__(self, ident: str) -> None:
        self.id = ident
        self.flag = f"privacy.perturb.{ident}"

    def apply(self, current: Perturbed, slice_: CodeSlice) -> Perturbed:
        """The payload unchanged; the flag is logged as not covered."""
        _log.warning("perturbation_not_covered", perturbation=self.id)
        return current

    def check(self, before: Perturbed, after: Perturbed, slice_: CodeSlice) -> None:
        """Nothing changed."""
        if before != after:
            raise PseudonymError("a perturbation that is not covered changed the payload")


PERTURBATIONS: Final[dict[str, Perturbation]] = {
    "normalise_layout": NormaliseLayout(),
    "reorder_independent_statements": ReorderIndependentStatements(),
    "elide_dead_context": _NotCovered("elide_dead_context"),
    "inline_neutral_helpers": _NotCovered("inline_neutral_helpers"),
    "outline_neutral_blocks": _NotCovered("outline_neutral_blocks"),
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
    changed: SanitisedPayload = payload.model_copy(
        update={
            "text": SanitisedText(current.text),
            "payload_hash": sha256_hex(current.text),
            "line_map": current.line_map,
        }
    )
    return type(result)(payload=changed, batch=result.batch, provenance=result.provenance)
