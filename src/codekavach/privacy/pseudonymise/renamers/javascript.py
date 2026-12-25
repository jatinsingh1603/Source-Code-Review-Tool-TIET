"""The JavaScript and TypeScript renamers (E09-04).

Owning epic: E09. Normative layout: docs/ARCHITECTURE.md section 3.

One token per name covers declarations (``var``, ``let``, ``const``, functions, classes, methods,
arrows), parameters and their defaults, computed keys, import and export specifiers with ``as``
aliases, template substitutions, tagged templates, JSX names, optional chaining, non-null
assertions and, in TypeScript, interface, type-alias and enum names, generics and parameter
properties. Two forms need more:

**Shorthand.** ``{ accountId }`` is one node that is both a key and a binding. When the binding is
internal, the key is an original name of the client like any other property name (``obj.key``
and ``{ key: 1 }`` are renamed by name within the file), so the shorthand is renamed in place to
``{ var_1 }``: key and binding share the one token of the name, and a reader of the property in
the same file uses that token too. Keeping the key in clear (``{ accountId: var_1 }``) would put
an original in the payload, which invariant I6 forbids and the egress guard's vault scanner
blocks. Only when the name also stays in clear in the file (a public member such as ``body``)
is the shorthand expanded to ``{ body: var_1 }``: the key is public, the binding is renamed, and
the expansion is counted (``shorthand_expanded``). A public binding is left alone.

**Private fields.** ``#secret`` keeps its ``#``: the token is ``#field_3``.

The TypeScript variant reuses the rules: the grammar names the same nodes.
"""

from functools import lru_cache

from tree_sitter import Query, QueryCursor

from codekavach.core.models import Language
from codekavach.parsing.imports import node_builtin_names
from codekavach.parsing.loader import load_language
from codekavach.parsing.models import ParsedFile
from codekavach.privacy.errors import PseudonymError
from codekavach.privacy.pseudonymise.allowlist import PublicAllowlist
from codekavach.privacy.pseudonymise.plan import EditReason, RenameEdit
from codekavach.privacy.pseudonymise.renamers.base import BaseRenamer, SourceFacts

_SHORTHAND_QUERY = """
(shorthand_property_identifier) @shorthand
(shorthand_property_identifier_pattern) @shorthand
(import_statement source: (string) @specifier)
(export_statement source: (string) @specifier)
(call_expression
  function: (identifier) @callee
  arguments: (arguments . (string) @specifier)
  (#eq? @callee "require"))
(call_expression
  function: (import)
  arguments: (arguments . (string) @specifier))
"""


@lru_cache(maxsize=4)
def _shorthand_query(language: Language, *, jsx: bool) -> Query:
    return Query(load_language(language, jsx=jsx), _SHORTHAND_QUERY)


class JavaScriptRenamer(BaseRenamer):
    """Renames the internal identifiers of a JavaScript file."""

    language = Language.JAVASCRIPT

    def facts(self, parsed: ParsedFile) -> SourceFacts:
        """The byte offsets of the shorthand properties and patterns."""
        if parsed.tree is None:
            raise PseudonymError("a file without a syntax tree is not renamed")
        captures = QueryCursor(_shorthand_query(self.language, jsx=parsed.jsx)).captures(
            parsed.tree.root_node
        )
        return SourceFacts(
            shorthand_starts=frozenset(node.start_byte for node in captures.get("shorthand", [])),
            specifier_starts=frozenset(
                node.start_byte + 1
                for node in captures.get("specifier", [])  # past the quote
            ),
        )

    def is_public_specifier(self, content: str, allowlist: PublicAllowlist) -> bool:
        """A module of Node.js, with or without ``node:``, or a listed package."""
        return content.removeprefix("node:") in node_builtin_names() or super().is_public_specifier(
            content, allowlist
        )

    def identifier_edits(
        self, name: str, token: str, start: int, end: int, facts: SourceFacts
    ) -> list[RenameEdit]:
        """A shorthand is renamed, or expanded to ``key: token`` when the key is public."""
        if start in facts.shorthand_starts and name in facts.public_names:
            return [RenameEdit(start, end, f"{name}: {token}", EditReason.SHORTHAND_KEY)]
        if name.startswith("#"):
            return [RenameEdit(start, end, f"#{token}", EditReason.IDENTIFIER)]
        return [RenameEdit(start, end, token, EditReason.IDENTIFIER)]


class TypeScriptRenamer(JavaScriptRenamer):
    """Renames the internal identifiers of a TypeScript file."""

    language = Language.TYPESCRIPT
