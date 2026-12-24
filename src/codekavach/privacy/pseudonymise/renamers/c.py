"""The C renamer (E09-07).

Owning epic: E09. Normative layout: docs/ARCHITECTURE.md section 3.

One token per name covers functions, structs, unions, enums, typedefs, fields, macros, locals
and parameters. The C library and POSIX surface stays in clear.

**Macro bodies.** The grammar leaves the body of ``#define`` as one ``preproc_arg`` token, so the
identifiers in it are not in the symbol table. Each word of the body that the file renames
elsewhere takes the same token (so ``#define LIMIT MAX_SESSIONS * 2`` stays consistent), a word of
the language or its library stays, and any other word is blanked with ``x`` because it may be a
name the file does not define (a header's). Quoted text is blanked the same way. A number is
generalised as one assigned to the macro's name would be (``#define MAX_PORT 8080`` stays,
``#define TRANSFER_LIMIT 73125`` does not).
"""

import re
from collections.abc import Collection, Iterator
from functools import lru_cache

from tree_sitter import Node, Query, QueryCursor

from codekavach.core.models import Language
from codekavach.parsing.loader import load_language
from codekavach.parsing.models import ParsedFile
from codekavach.parsing.specs.c_family import C_BUILTINS, C_KEYWORDS
from codekavach.privacy.detect.mask import PLACEHOLDER_MASK_PATTERN
from codekavach.privacy.errors import PseudonymError
from codekavach.privacy.pseudonymise.numbers import (
    NumberContext,
    NumberSite,
    generalise_literal,
)
from codekavach.privacy.pseudonymise.plan import (
    EditReason,
    RenameEdit,
    edits_around_placeholders,
)
from codekavach.privacy.pseudonymise.renamers.base import BaseRenamer, SourceFacts

_MACRO_QUERY = "(preproc_arg) @macro"
_PIECE = re.compile(
    PLACEHOLDER_MASK_PATTERN.pattern + r"|[A-Za-z_]\w*|\.?\d(?:[eEpP][+-]|'(?=\w)|[\w.])*+|\s+|.",
    re.DOTALL,
)
# A string or character constant, or the text from a quote that no other one closes.
_QUOTED = {
    quote: re.compile(rf"{quote}(?:\\.|[^{quote}\\\n])*+(?P<closing>{quote})?", re.DOTALL)
    for quote in "\"'"
}
_WORD = re.compile(r"[A-Za-z_]\w*")
_DIGIT = re.compile(r"\.?\d")


def _macro_name(argument: Node) -> str | None:
    parent = argument.parent
    name = None if parent is None else parent.child_by_field_name("name")
    return None if name is None else (name.text or b"").decode("utf-8", errors="replace")


@lru_cache(maxsize=4)
def _macro_query(language: Language) -> Query:
    return Query(load_language(language), _MACRO_QUERY)


def _pieces(body: str) -> Iterator[tuple[int, str]]:
    """The words, numbers, constants and other characters of a macro body, with their offsets.

    A quote without its counterpart is a character like any other. Every quote behind it that was
    read as escaped is without one as well, so it is not looked at again: a long run of escaped
    quotes is read twice and not once per quote. The offsets count bytes of UTF-8.
    """
    at = offset = 0
    unclosed = dict.fromkeys(_QUOTED, 0)  # quotes before this position have no counterpart
    while at < len(body):
        quote, piece = body[at], None
        if quote in _QUOTED and at >= unclosed[quote]:
            found = _QUOTED[quote].match(body, at)
            if found is not None and found["closing"]:
                piece = found.group()
            elif found is not None:
                unclosed[quote] = found.end()
        if piece is None:
            other = _PIECE.match(body, at)
            piece = other.group() if other is not None else quote
        yield offset, piece
        at += len(piece)
        offset += len(piece.encode("utf-8"))


def _blank(text: str) -> str:
    """``text`` with every character but spaces and placeholders as ``x``."""
    out: list[str] = []
    position = 0
    for match in PLACEHOLDER_MASK_PATTERN.finditer(text):
        out += ["".join(_shown(text[position : match.start()])), match.group()]
        position = match.end()
    return "".join([*out, *_shown(text[position:])])


def _shown(text: str) -> list[str]:
    return [ch if ch.isspace() else "x" for ch in text]


def rewrite_macro(
    original: str,
    tokens: dict[str, str],
    keep: frozenset[str],
    start: int,
    name: str | None = None,
) -> list[RenameEdit]:
    """The edits that rename the words of one macro body and blank what may be a client name.

    ``name`` is the macro's, by which a number in its body is judged.
    """
    site = NumberContext(NumberSite.CONSTANT_ASSIGNMENT, name)
    edits: list[RenameEdit] = []
    for offset, piece in _pieces(original):
        if PLACEHOLDER_MASK_PATTERN.fullmatch(piece):
            continue
        if piece[0] in "\"'" and len(piece) >= 2 and piece[-1] == piece[0]:
            new = piece[0] + _blank(piece[1:-1]) + piece[-1]
        elif _WORD.fullmatch(piece):
            if piece in tokens:
                new = tokens[piece]
            elif piece in keep:
                continue
            else:
                new = _blank(piece)
        elif _DIGIT.match(piece):
            new = generalise_literal(piece, site)
        else:
            continue
        if new != piece:
            edits.extend(edits_around_placeholders(start + offset, piece, new, EditReason.LITERAL))
    return edits


class CRenamer(BaseRenamer):
    """Renames the internal identifiers of a C file."""

    language = Language.C
    keep: frozenset[str] = frozenset(C_KEYWORDS | C_BUILTINS)

    def facts(self, parsed: ParsedFile) -> SourceFacts:
        """The start offsets of the macro bodies."""
        if parsed.tree is None:
            raise PseudonymError("a file without a syntax tree is not renamed")
        return SourceFacts(
            macros=tuple((node.start_byte, _macro_name(node)) for node in self._macros(parsed))
        )

    def _macros(self, parsed: ParsedFile) -> list[Node]:
        if parsed.tree is None:
            return []
        captures = QueryCursor(_macro_query(self.language)).captures(parsed.tree.root_node)
        return captures.get("macro", [])

    def replaced_literals(
        self, parsed: ParsedFile, renamed: Collection[str]
    ) -> list[tuple[int, int]]:
        """The words of the macro bodies: each is renamed or blanked but for the public ones."""
        data = parsed.source.expose().encode("utf-8")
        ranges: list[tuple[int, int]] = []
        for start, end in ((node.start_byte, node.end_byte) for node in self._macros(parsed)):
            body = data[start:end].decode("utf-8")
            for offset, word in _pieces(body):
                if _WORD.fullmatch(word) and (word in renamed or word not in self.keep):
                    ranges.append((start + offset, start + offset + len(word)))
        return ranges

    def literal_edits(
        self, original: str, start: int, end: int, tokens: dict[str, str], facts: SourceFacts
    ) -> list[RenameEdit] | None:
        """A macro body is rewritten word by word; any other string takes the common path."""
        for macro_start, name in facts.macros:
            if macro_start == start:
                return rewrite_macro(original, tokens, self.keep, start, name)
        return None
