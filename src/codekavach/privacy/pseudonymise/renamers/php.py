"""The PHP renamer (E09-07).

Owning epic: E09. Normative layout: docs/ARCHITECTURE.md section 3.

One token per name covers classes, traits, functions, methods, properties, constants and
variables. The ``$`` of a variable is outside the grammar's ``name`` node, so it is kept as
written; superglobals (``$_GET``) and the core function library stay in clear.

**Variable variables.** ``$$name``, ``${expr}`` and ``$obj->$prop`` name their target at run
time. The variable that holds the name is renamed like any other, so the code stays consistent,
but the renamer cannot know which binding the computed name reaches; each such access is counted
as kept (``RenameReport.kept_identifier``) so that the report says how many it could not follow.
"""

from tree_sitter import Node

from codekavach.core.models import Language
from codekavach.parsing.models import ParsedFile
from codekavach.privacy.errors import PseudonymError
from codekavach.privacy.pseudonymise.renamers.base import BaseRenamer, SourceFacts

_MEMBER_ACCESS = frozenset({"member_access_expression", "member_call_expression"})


def _dynamic_accesses(root: Node) -> int:
    """Variable variables and member accesses through a variable, counted once each."""
    count = 0
    stack = [root]
    while stack:
        node = stack.pop()
        if node.type == "dynamic_variable_name":
            count += 1
        elif node.type in _MEMBER_ACCESS:
            name = node.child_by_field_name("name")
            if name is not None and name.type != "name":
                count += 1
        stack.extend(node.children)
    return count


class PhpRenamer(BaseRenamer):
    """Renames the internal identifiers of a PHP file."""

    language = Language.PHP

    def facts(self, parsed: ParsedFile) -> SourceFacts:
        """How many accesses name their target at run time."""
        if parsed.tree is None:
            raise PseudonymError("a file without a syntax tree is not renamed")
        return SourceFacts(dynamic_accesses=_dynamic_accesses(parsed.tree.root_node))
