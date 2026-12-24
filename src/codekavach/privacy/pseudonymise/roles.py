"""Which names of a finding play which part, for ``privacy.pseudonym.role_hints`` (E09-01).

Owning epic: E09.

With the setting on, ``var_3`` is shown as ``var_3_tainted`` when the local analysis says that the
variable carries the untrusted value. The part comes from the candidate alone:

* ``sink_arg``: a variable in the argument of the sink that the taint path ends in;
* ``tainted``: a variable that a source is stored in, or that is handed on in the argument the path
  goes through;
* ``sanitised``: a variable that the result of a sanitiser on the path is stored in;
* ``cred``: the variable that holds the value of a finding about a built-in credential;
* ``authz``: a function that the access map has read and found to turn requests away.

The result maps a name to a member of a closed set, never to text, so a hint cannot carry a word of
the client (``SecurityRole``). What cannot be read exactly gets no hint: a wrong one would mislead
the review. A variable that is both tainted and sanitised has none, because which of the two it is
depends on the line, and neither has a name that is both a value of the flow and an access check.
A part belongs to a name: another variable of the payload with the same name shows it as well, as
it has the same stand-in.
"""

import re
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Final

from tree_sitter import Node

from codekavach.core.models import Candidate, Location, TaintRole
from codekavach.core.models.access import AccessMap
from codekavach.core.models.payload import PLACEHOLDER_PATTERN
from codekavach.parsing.models import ParsedFile
from codekavach.privacy.pseudonymise.generator import (
    PseudonymGenerator,
    PseudonymKind,
    SecurityRole,
)

Files = Callable[[str], ParsedFile | None]
"""The parsed file at a path, or ``None`` when the scan did not parse it."""

VALUES: Final = frozenset(
    {PseudonymKind.VAR, PseudonymKind.PARAM, PseudonymKind.FIELD, PseudonymKind.CONST}
)
_CHECKS: Final = VALUES | {PseudonymKind.FN, PseudonymKind.CLS}
_CREDENTIAL: Final = frozenset({259, 321, 798})  # a built-in password, key or credential
_TOKENS: Final = re.compile(rf"{PLACEHOLDER_PATTERN}|[A-Za-z_][A-Za-z0-9_]*")
_ARGUMENT: Final = re.compile(r"(?:^|\s)arg (\d+)$")
_NAMES: Final = frozenset({"identifier", "variable_name", "simple_identifier"})
_COMPARED: Final = frozenset({"==", "!=", "===", "!==", "<", ">", "<=", ">=", "in", "is"})
_ASSIGNED: Final = (("left", "right"), ("name", "value"), ("pattern", "value"),
                    ("declarator", "value"))  # fmt: skip
_MEMBER: Final = ("attribute", "property", "field")
_CALLEE: Final = ("function", "name", "method", "constructor")


@dataclass(frozen=True, slots=True)
class RoleSource:
    """What the roles of a scan are read from: its parsed files and its access map."""

    files: Files
    guards: frozenset[str] = frozenset()

    def __call__(self, candidate: Candidate) -> dict[str, SecurityRole]:
        """The part of each name of ``candidate``."""
        return roles_of(candidate, self.files, self.guards)


def verified_guards(routes: AccessMap) -> frozenset[str]:
    """The names of the project's own functions that were read and turn a request away."""
    return frozenset(
        guard.name.rsplit(".", 1)[-1]
        for endpoint in routes.endpoints
        for guard in endpoint.guards
        if guard.status == "verified"
    )


def with_roles(
    text: str,
    assignments: Iterable[tuple[PseudonymKind, str, str]],
    generator: PseudonymGenerator,
    roles: Mapping[str, SecurityRole],
) -> str:
    """``text`` with the role of a name written behind its stand-in, when role hints are on.

    ``assignments`` are the stand-ins of ``text``. A placeholder is never touched.
    """
    shown = {
        token: hinted
        for kind, original, token in assignments
        if (role := hint_for(kind, original, roles)) is not None
        and (hinted := generator.token(kind, original, role)) != token
    }
    if not shown:
        return text
    return _TOKENS.sub(lambda match: shown.get(match.group(), match.group()), text)


def roles_of(
    candidate: Candidate, files: Files, guards: Collection[str] = ()
) -> dict[str, SecurityRole]:
    """The part of each name of ``candidate``; ``guards`` are the functions that check access."""
    found: dict[SecurityRole, set[str]] = {role: set() for role in SecurityRole}
    for step in candidate.taint_path.steps if candidate.taint_path is not None else ():
        node = _node(step.location, files)
        if node is None:
            continue
        argument = _argument(node, step.note or "")
        if step.role is TaintRole.SINK:
            found[SecurityRole.SINK_ARG].update(_carriers(argument))
        elif step.role is TaintRole.SANITISER:
            found[SecurityRole.SANITISED].update(_target(node))
        elif argument is not None:  # handed on to a function
            found[SecurityRole.TAINTED].update(_carriers(argument))
        else:
            found[SecurityRole.TAINTED].update(_target(node))
    if _CREDENTIAL & set(candidate.cwe):
        node = _node(candidate.locations[0], files)
        found[SecurityRole.CRED].update(() if node is None else _target(node))
    flow = {
        name: role
        for role in (SecurityRole.TAINTED, SecurityRole.SANITISED, SecurityRole.CRED)
        for name in found[role]
        if name not in found[SecurityRole.TAINTED] & found[SecurityRole.SANITISED]
    }
    flow.update(dict.fromkeys(found[SecurityRole.SINK_ARG], SecurityRole.SINK_ARG))
    values = set().union(*found.values())
    checks = {name: SecurityRole.AUTHZ for name in guards if name not in values}
    return {name: role for name, role in flow.items() if name not in guards} | checks


def hint_for(
    kind: PseudonymKind, original: str, roles: Mapping[str, SecurityRole]
) -> SecurityRole | None:
    """The part of ``original`` when a name of ``kind`` can play it.

    A check whose definition the payload does not hold is numbered as a variable or a class, so
    ``authz`` is taken for them too; every other part is that of a value, never of a function.
    """
    role = roles.get(original.lstrip("$"))  # ``$`` belongs to a variable in PHP
    checks = role is SecurityRole.AUTHZ and kind in _CHECKS
    return role if checks or (role is not SecurityRole.AUTHZ and kind in VALUES) else None


def _node(location: Location, files: Files) -> Node | None:
    """The node that is exactly the region of ``location``."""
    file, region = files(location.path), location.region
    if file is None or file.tree is None or region.start_col is None or region.end_col is None:
        return None
    lines = file.parsed_text().split("\n")
    if region.end_line > len(lines):
        return None
    start = _point(lines, region.start_line, region.start_col)
    end = _point(lines, region.end_line, region.end_col)
    node = file.tree.root_node.descendant_for_point_range(start, end)
    exact = node is not None and tuple(node.start_point) == start and tuple(node.end_point) == end
    return node if exact else None


def _point(lines: list[str], line: int, column: int) -> tuple[int, int]:
    """The place in a tree, which counts bytes, of a place in the text, which counts characters."""
    return line - 1, len(lines[line - 1][: column - 1].encode("utf-8"))


def _argument(node: Node, note: str) -> Node | None:
    """The argument of the call ``node`` that ``note`` names (``cursor.execute arg 0``)."""
    named, arguments = _ARGUMENT.search(note), node.child_by_field_name("arguments")
    if named is None or arguments is None:
        return None
    values = [child for child in arguments.named_children if child.type != "comment"]
    index = int(named[1])
    return values[index] if index < len(values) else None


def _text(node: Node) -> str:
    return (node.text or b"").decode("utf-8", "replace").lstrip("$")


def _carriers(node: Node | None) -> Iterator[str]:
    """The variables whose value is in ``node``: not a function that is called, nor an object."""
    stack = [] if node is None else [node]
    while stack:
        current = stack.pop()
        if current.type in _NAMES and not _names_a_member(current):
            yield _text(current)
        stack.extend(current.children)


def _names_a_member(node: Node) -> bool:
    parent = node.parent
    if parent is None:
        return False
    is_call = parent.child_by_field_name("arguments") is not None
    if parent.type == "keyword_argument" and parent.child_by_field_name("name") == node:
        return True
    if is_call and any(parent.child_by_field_name(field) == node for field in _CALLEE):
        return True
    if is_call and parent.child_by_field_name("object") == node:
        return True
    return "member_access" in parent.type or any(
        parent.child_by_field_name(field) is not None for field in _MEMBER
    )


def _target(node: Node) -> Iterator[str]:
    """The one plain variable that the value ``node`` is stored in.

    A value handed to a call on the way, or compared, is not what the variable holds.
    """
    current: Node | None = node
    while current is not None and not current.type.endswith(("block", "body", "module", "program")):
        for left, right in _ASSIGNED:
            to = current.child_by_field_name(left)
            value = current.child_by_field_name(right) or _after_equals(current)
            if to is None or value is None or not _within(node, value, current):
                continue
            while to.type not in _NAMES and to.named_child_count == 1:  # ``expression_list`` in Go
                to = to.named_children[0]
            if to.type in _NAMES:
                yield _text(to)
            return
        current = None if _makes_another(current.parent) else current.parent


def _makes_another(node: Node | None) -> bool:
    if node is None or any(word in node.type for word in ("argument", "lambda", "function")):
        return True
    return any(not child.is_named and child.type in _COMPARED for child in node.children)


def _after_equals(node: Node) -> Node | None:
    """The value of a declaration whose grammar gives it no name (C#)."""
    if node.type != "variable_declarator":
        return None
    marks = [index for index, child in enumerate(node.children) if child.type == "="]
    return node.children[marks[0] + 1] if marks and marks[0] + 1 < node.child_count else None


def _within(node: Node, value: Node, whole: Node) -> bool:
    inside = value.start_byte <= node.start_byte and node.end_byte <= value.end_byte
    return inside or node == whole
