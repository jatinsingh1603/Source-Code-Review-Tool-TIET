"""The renamer contract and the part of renaming that no language changes.

Owning epic: E09. Issue E09-04. Normative layout: docs/ARCHITECTURE.md section 3.

``Renamer`` is the protocol of the M1 interface contract: a ``language`` and
``rename(source, plan)``. ``BaseRenamer`` composes plan building, validation and application, so a
language supplies only the rules that differ: what a name looks like after renaming
(``identifier_edits``), what its parse tells beyond the classification (``facts``) and which
strings name a binding (``is_name_string``).

**One token per name.** Every internal occurrence of a name gets the same token (the kind of the
strongest binding of that name in the file), so a definition and every use agree whatever the
scope, and shadowing is kept as it was. The tokens come from the E09-01 generator, so they depend
on the scan salt and the set of names only (I5).

**One plan.** Identifier, literal and comment edits are collected from the original, merged and
validated by ``RenamePlan.build``, and applied once (``apply.apply_plan``).

**What is left.** Text that is no identifier, string, number or comment (a heredoc tag, a loop
label, the page around PHP code) goes through ``pseudonymise.residue``, which keeps public words
only.

**Strings that name a binding.** A string equal to an internal name that the classifier marked as
dynamic (``getattr(x, "name")``) or as a serialisation field is rewritten to the token, so the
code stays consistent. It is counted.

**Fail closed (I4).** A file that does not parse cleanly, a decision that does not sit on the
name it claims, a token that collides with a public name, an unknown symbol kind or an invalid
plan raises ``PseudonymError``; no text is produced.
"""

import re
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING, ClassVar, Final, Protocol

from tree_sitter import Node, QueryCursor

from codekavach.core.models import Language, PrivacyLevel, RawCode
from codekavach.parsing.queries import load_kind_query
from codekavach.privacy.detect.mask import PLACEHOLDER_MASK_PATTERN
from codekavach.privacy.errors import PseudonymError
from codekavach.privacy.pseudonymise.allowlist import PublicAllowlist
from codekavach.privacy.pseudonymise.apply import apply_plan
from codekavach.privacy.pseudonymise.classify import (
    NAME_ONLY_RULES,
    ClassificationDecision,
    ClassificationNote,
    ClassificationResult,
    IdentifierClass,
    Rule,
)
from codekavach.privacy.pseudonymise.comments import blank_comments
from codekavach.privacy.pseudonymise.generator import (
    SYMBOL_KINDS,
    PseudonymGenerator,
    PseudonymKind,
)
from codekavach.privacy.pseudonymise.literals import shape, shape_content
from codekavach.privacy.pseudonymise.plan import (
    EditReason,
    RenameEdit,
    RenamePlan,
    edits_around_placeholders,
)
from codekavach.privacy.pseudonymise.renamers.numbers import NUMBER_NODES, number_edits
from codekavach.privacy.pseudonymise.residue import (
    SPECIAL_LEAVES,
    SYNTAX_LEAVES,
    keywords_of,
    residue_edits,
    syntax_ranges,
)

if TYPE_CHECKING:
    from codekavach.parsing.models import ParsedFile

BLANK_MARKER: Final = "x"
_LEAF_GROUPS: Final = {"number": NUMBER_NODES, "special": SPECIAL_LEAVES}
_SYNTAX_GROUPS: Final = {"syntax": SYNTAX_LEAVES, "number": NUMBER_NODES}
_NAME_NOTES: Final = frozenset(
    {ClassificationNote.DYNAMIC_NAME, ClassificationNote.SERIALISATION_FIELD}
)
# The strongest binding of a name decides its token kind; a class beats a function beats a value.
_KIND_ORDER: Final = (
    "class",
    "function",
    "method",
    "constant",
    "field",
    "parameter",
    "variable",
    "import",
    "module",
)
_RANK: Final = {kind: rank for rank, kind in enumerate(_KIND_ORDER)}
_TOKEN_LIKE: Final = re.compile(r"^#?[A-Za-z_$][\w$]*$")


def _is_public_specifier(content: str, allowlist: PublicAllowlist) -> bool:
    """Whether the text of an import string names a package that the bundled data lists.

    A relative path is never public; ``@scope/name/sub`` is judged by ``@scope/name``.
    """
    parts = content.split("/")
    if not parts[0] or parts[0].startswith("."):
        return False
    top = "/".join(parts[:2]) if parts[0].startswith("@") else parts[0]
    return top in allowlist.package_names()


class UnsupportedLanguageError(PseudonymError):
    """No renamer is registered for a language."""


class Renamer(Protocol):
    """The M1 interface contract: a language and a function from a plan to text."""

    @property
    def language(self) -> Language:
        """The language this renamer rewrites."""
        ...

    def rename(self, source: RawCode, plan: RenamePlan) -> str:
        """The text of ``source`` with ``plan`` applied; raises ``PseudonymError`` if invalid."""
        ...


@dataclass(frozen=True, slots=True)
class RenameReport:
    """What one plan does, as counts only; never a name or a piece of text."""

    identifiers_renamed: int = 0
    shorthand_expanded: int = 0
    literals_shaped: int = 0
    numbers_generalised: int = 0
    name_strings_rewritten: int = 0
    comments_blanked: int = 0
    kept_identifier: int = 0


@dataclass(frozen=True, slots=True)
class SourceFacts:
    """What the parse tells that the classification does not: byte offsets of special nodes."""

    shorthand_starts: frozenset[int] = field(default=frozenset())
    specifier_starts: frozenset[int] = field(
        default=frozenset()
    )  # start of the text, not the quote
    # Go struct tags: (start of the tag text, name of the field the tag belongs to).
    tag_fields: tuple[tuple[int, str], ...] = ()
    # C and C++ macro bodies: the start of each ``preproc_arg`` token and the macro's name.
    macros: tuple[tuple[int, str | None], ...] = ()
    # Names that stay in clear somewhere in this file (a PUBLIC decision); set by ``plan``.
    public_names: frozenset[str] = field(default=frozenset())
    # Accesses whose target name is computed at run time (PHP ``$$name``, ``$obj->$prop``): the
    # renamer cannot follow them, so each one is counted as kept and surfaced, never hidden.
    dynamic_accesses: int = 0


class ByteOffsets:
    """1-based (line, code-point column) positions to UTF-8 byte offsets, for one text."""

    __slots__ = ("_all_ascii", "_ascii", "_lines", "_starts")

    def __init__(self, text: str) -> None:
        self._all_ascii = text.isascii()
        self._lines = text.split("\n")
        self._starts: list[int] = []
        self._ascii: list[bool] = []
        offset = 0
        for line in self._lines:
            self._starts.append(offset)
            is_ascii = line.isascii()
            self._ascii.append(is_ascii)
            offset += (len(line) if is_ascii else len(line.encode("utf-8"))) + 1

    def at(self, line: int, column: int | None) -> int:
        """The byte offset of a position; raises ``PseudonymError`` for one outside the text."""
        if column is None or line < 1 or line > len(self._lines) or column < 1:
            raise PseudonymError("a span has no position inside the text")
        text = self._lines[line - 1]
        if column - 1 > len(text):
            raise PseudonymError("a span lies beyond the end of its line")
        if self._ascii[line - 1]:
            return self._starts[line - 1] + column - 1
        return self._starts[line - 1] + len(text[: column - 1].encode("utf-8"))

    def ranges_of(self, decisions: Iterable[ClassificationDecision]) -> list[tuple[int, int]]:
        """The byte range of the identifier of each decision, in their order."""
        ranges: list[tuple[int, int]] = []
        starts, last = self._starts, len(self._starts)
        for decision in decisions:
            name, where = decision.name, decision.location
            line, column = where.start_line, where.start_col
            if self._all_ascii and column is not None and column > 0 and 0 < line < last:
                start = starts[line - 1] + column - 1
                if start >= starts[line]:  # beyond the line: ``at`` says so
                    start = self.at(line, column)
            else:
                start = self.at(line, column)
            ranges.append((start, start + len(name if name.isascii() else name.encode("utf-8"))))
        return ranges


def _kind_of(kind: str) -> PseudonymKind:
    try:
        return SYMBOL_KINDS[kind]
    except KeyError:
        raise PseudonymError("a symbol has a kind the pseudonym generator does not know") from None


def name_tokens(
    classification: ClassificationResult,
    generator: PseudonymGenerator,
    canonical: Callable[[str], str] = str,
) -> dict[str, str]:
    """The token of every internal name of a file; one token per name.

    The names of a kind are numbered together (``prepare``), so the numbers depend on the salt and
    the set of names, not on the order of the code (I5). ``canonical`` maps the spellings of one
    name to a single key (Ruby's ``@conn``, ``:conn`` and ``conn``), so they share a token.

    Raises:
        PseudonymError: a symbol kind is unknown, or a token equals a name that stays in clear.
    """
    strongest: dict[str, str] = {}
    spellings: dict[str, set[str]] = {}
    public: set[str] = set()
    # The occurrences of a name repeat the same three facts; each is weighed once, in code order.
    seen = dict.fromkeys((d.name, d.kind, d.classification) for d in classification.decisions)
    for name, kind, classified in seen:
        if classified is IdentifierClass.PUBLIC:
            public.add(name)
            continue
        key = canonical(name)
        spellings.setdefault(key, set()).add(name)
        current = strongest.get(key)
        if current is None or _RANK.get(kind, 99) < _RANK.get(current, 99):
            strongest[key] = kind
    by_kind: dict[PseudonymKind, list[str]] = {}
    for name, kind in strongest.items():
        by_kind.setdefault(_kind_of(kind), []).append(name)
    for kind, names in by_kind.items():
        generator.prepare(kind, names)
    made = {key: generator.token(_kind_of(kind), key) for key, kind in strongest.items()}
    if public.intersection(made.values()):
        raise PseudonymError("a pseudonym equals a name that stays in clear")
    return {name: made[key] for key, names in spellings.items() for name in names}


class BaseRenamer:
    """Plan building and application shared by every language; subclasses add the differences."""

    language: ClassVar[Language]

    # --- what a language may change -------------------------------------------------------

    def facts(self, parsed: "ParsedFile") -> SourceFacts:
        """Byte offsets of the nodes whose rewrite differs from a plain rename."""
        return SourceFacts()

    @staticmethod
    def canonical_name(name: str) -> str:
        """The key under which the spellings of one name share a token (default: the name)."""
        return name

    def identifier_edits(
        self, name: str, token: str, start: int, end: int, facts: SourceFacts
    ) -> list[RenameEdit]:
        """The edit that renames the occurrence at ``start:end`` to ``token``."""
        return [RenameEdit(start, end, token, EditReason.IDENTIFIER)]

    def is_name_string(self, node: Node | None) -> bool:
        """Whether a string, by where it sits, names a binding (``__all__``, an annotation)."""
        return False

    def is_public_specifier(self, content: str, allowlist: PublicAllowlist) -> bool:
        """Whether the text of an import string names a package that stays in clear."""
        return _is_public_specifier(content, allowlist)

    def public_host(self, content: str, allowlist: PublicAllowlist) -> str:
        """The public host an import path starts with, which stays in clear (Go), or nothing."""
        return ""

    def replaced_literals(
        self, parsed: "ParsedFile", renamed: Collection[str]
    ) -> list[tuple[int, int]]:
        """The byte ranges of the strings that ``literal_edits`` replaces as a whole.

        ``renamed`` holds the names that this renamer gives a token.
        """
        return []

    def literal_edits(
        self, original: str, start: int, end: int, tokens: dict[str, str], facts: SourceFacts
    ) -> list[RenameEdit] | None:
        """The edits a language makes for a string by its place (a Go struct tag), or ``None``.

        ``None`` leaves the string to the common path. An empty list keeps the string as written.
        """
        return None

    @staticmethod
    def _syntax_leaves(parsed: "ParsedFile") -> dict[str, list[Node]]:
        if parsed.tree is None:
            return {}
        query = load_kind_query(parsed.language, _SYNTAX_GROUPS, jsx=parsed.jsx)
        return QueryCursor(query).captures(parsed.tree.root_node)

    def public_names_at(
        self,
        parsed: "ParsedFile",
        classification: ClassificationResult,
        words: Sequence[tuple[int, int]],
    ) -> frozenset[str]:
        """The public names, tags and header words with an occurrence that holds one of ``words``.

        ``words`` are byte ranges. Given to ``ClassificationResult.hiding``, these names are
        replaced like the client's own.
        """
        if not words:
            return frozenset()
        public = [d for d in classification.decisions if d.classification is IdentifierClass.PUBLIC]
        ranges = ByteOffsets(parsed.source.expose()).ranges_of(public)
        standing = [
            *((start, end, d.name) for d, (start, end) in zip(public, ranges, strict=True)),
            *syntax_ranges(self._syntax_leaves(parsed).get("syntax", []), lambda _: False, None),
        ]
        return frozenset(
            name
            for start, end, name in standing
            if any(start <= first and last <= end for first, last in words)
        )

    def keywords_around(
        self, parsed: "ParsedFile", words: Sequence[tuple[int, int]]
    ) -> list[tuple[int, int]]:
        """The byte ranges of the keywords that hold one of ``words`` and are longer than it.

        ``port`` in ``import`` is no word of the client: every program has it. The keyword stays,
        and a word that is the whole keyword is not among them.
        """
        if not words or parsed.tree is None:
            return []
        keywords = keywords_of(parsed.language)
        found: list[tuple[int, int]] = []
        for start, end in words:
            node = parsed.tree.root_node.descendant_for_byte_range(start, end)
            if (
                node is not None
                and not (node.is_named or node.child_count)
                and (node.start_byte, node.end_byte) != (start, end)
                and (node.text or b"").decode("utf-8", errors="replace").lstrip("#") in keywords
            ):
                found.append((node.start_byte, node.end_byte))
        return found

    def replaced_ranges(
        self,
        parsed: "ParsedFile",
        classification: ClassificationResult,
        allowlist: PublicAllowlist,
    ) -> list[tuple[int, int]]:
        """The byte ranges, in order, whose text ``plan`` replaces with something of ours.

        The renamed identifiers, the numbers that are rounded, and the words that are syntax and
        no identifier: a tag, a label, the path of an ``#include <...>``. A placeholder in one of
        them is not code, so whoever redacts the text first leaves these to the renamer. Empty for
        a text that does not parse.
        """
        if parsed.error_count or parsed.tree is None:
            return []
        renamed = [
            d for d in classification.decisions if d.classification is IdentifierClass.INTERNAL
        ]
        ranges = set(ByteOffsets(parsed.source.expose()).ranges_of(renamed))
        leaves = self._syntax_leaves(parsed)
        ranges.update(
            (start, end)
            for start, end, _ in syntax_ranges(
                leaves.get("syntax", []), allowlist.is_public, classification.hidden
            )
        )
        ranges.update(
            (edit.start_byte, edit.end_byte) for edit in number_edits(leaves.get("number", []), [])
        )
        ranges.update(self.replaced_literals(parsed, {d.name for d in renamed}))
        return sorted(ranges)

    # --- the contract ---------------------------------------------------------------------

    def rename(self, source: RawCode, plan: RenamePlan) -> str:
        """Apply ``plan`` to ``source``."""
        return apply_plan(source, plan)

    def plan(
        self,
        parsed: "ParsedFile",
        classification: ClassificationResult,
        generator: PseudonymGenerator,
        *,
        allowlist: PublicAllowlist,
        level: PrivacyLevel = PrivacyLevel.L3,
    ) -> RenamePlan:
        """The validated plan for ``parsed``; see ``plan_with_report`` for the counts."""
        return self.plan_with_report(
            parsed, classification, generator, allowlist=allowlist, level=level
        )[0]

    def plan_with_report(
        self,
        parsed: "ParsedFile",
        classification: ClassificationResult,
        generator: PseudonymGenerator,
        *,
        allowlist: PublicAllowlist,
        level: PrivacyLevel = PrivacyLevel.L3,
    ) -> tuple[RenamePlan, RenameReport]:
        """The validated plan for ``parsed`` and what it does, as counts.

        Raises:
            PseudonymError: the file has syntax errors, the classification does not fit the
                text, a literal cannot be shaped, or the plan is invalid. No text is produced.
        """
        if parsed.language is not self.language:
            raise PseudonymError("the file is not in the language of this renamer")
        if parsed.error_count != 0 or parsed.tree is None:
            raise PseudonymError("a file with syntax errors is not renamed")
        text = parsed.source.expose()
        data = text.encode("utf-8")
        offsets = ByteOffsets(text)
        tokens = name_tokens(classification, generator, self.canonical_name)
        facts = replace(
            self.facts(parsed),
            public_names=frozenset(
                d.name
                for d in classification.decisions
                if d.classification is IdentifierClass.PUBLIC
            ),
        )
        string_names = {
            d.name
            for d in classification.decisions
            if d.classification is IdentifierClass.INTERNAL and d.notes & _NAME_NOTES
        }
        decided = offsets.ranges_of(classification.decisions)
        identifiers, shorthand, kept = self._identifier_edits(
            classification.decisions, decided, tokens, facts, data
        )
        literals, shaped, name_strings = self._literal_edits(
            parsed,
            classification=classification,
            generator=generator,
            allowlist=allowlist,
            level=level,
            tokens=tokens,
            string_names=string_names,
            facts=facts,
            data=data,
            offsets=offsets,
        )
        protected = _protected_ranges(parsed, text, offsets)
        root = parsed.tree.root_node
        leaves = QueryCursor(
            load_kind_query(parsed.language, _LEAF_GROUPS, jsx=parsed.jsx)
        ).captures(root)
        numbers = number_edits(leaves.get("number", []), protected)
        comments = self._comment_edits(parsed, text, data, offsets)
        literals.extend(
            residue_edits(
                root,
                data,
                [*protected, *decided, *_comment_ranges(parsed, offsets)],
                special=leaves.get("special", []),
                is_public=allowlist.is_public,
                token_for=lambda word: (
                    tokens.get(word)
                    or generator.token(PseudonymKind.VAR, self.canonical_name(word))
                ),
                hidden=classification.hidden,
            )
        )
        plan = RenamePlan.build(identifiers, [*literals, *numbers], comments, source=data)
        report = RenameReport(
            identifiers_renamed=len(identifiers),
            shorthand_expanded=shorthand,
            literals_shaped=shaped,
            numbers_generalised=len(numbers),
            name_strings_rewritten=name_strings,
            comments_blanked=len(parsed.comments()),
            kept_identifier=kept + facts.dynamic_accesses,
        )
        return plan, report

    # --- collection -----------------------------------------------------------------------

    def _identifier_edits(
        self,
        decisions: Sequence[ClassificationDecision],
        ranges: Sequence[tuple[int, int]],
        tokens: dict[str, str],
        facts: SourceFacts,
        data: bytes,
    ) -> tuple[list[RenameEdit], int, int]:
        public_parameters = {
            d.name
            for d in decisions
            if d.kind == "parameter"
            and d.classification is IdentifierClass.PUBLIC
            and d.rule in NAME_ONLY_RULES
        }
        edits: list[RenameEdit] = []
        shorthand = kept = 0
        encoded: dict[str, bytes] = {}
        for decision, (start, end) in zip(decisions, ranges, strict=True):
            if decision.classification is not IdentifierClass.INTERNAL:
                continue
            name = decision.name
            if decision.rule is Rule.KEYWORD_OF_INTERNAL and name in public_parameters:
                kept += 1  # the parameter it binds stays in clear, so the keyword must too
                continue
            name_bytes = encoded.get(name)
            if name_bytes is None:
                name_bytes = encoded[name] = name.encode("utf-8")
            if data[start:end] != name_bytes:
                raise PseudonymError("an identifier does not sit where the classification says")
            made = self.identifier_edits(name, tokens[name], start, end, facts)
            for edit in made:
                if edit.reason is EditReason.SHORTHAND_KEY:
                    shorthand += 1
            edits.extend(made)
        return edits, shorthand, kept

    def _literal_edits(
        self,
        parsed: "ParsedFile",
        *,
        classification: ClassificationResult,
        generator: PseudonymGenerator,
        allowlist: PublicAllowlist,
        level: PrivacyLevel,
        tokens: dict[str, str],
        string_names: set[str],
        facts: SourceFacts,
        data: bytes,
        offsets: ByteOffsets,
    ) -> tuple[list[RenameEdit], int, int]:
        edits: list[RenameEdit] = []
        shaped_count = name_strings = 0
        root = parsed.tree.root_node if parsed.tree is not None else None
        for span in parsed.string_literals():
            where = span.location
            start = offsets.at(where.start_line, where.start_col)
            end = offsets.at(where.end_line, where.end_col)
            original = span.raw_text
            if data[start:end] != original.encode("utf-8"):
                raise PseudonymError("a string literal does not sit where the parse says")
            special = self.literal_edits(original, start, end, tokens, facts)
            if special is not None:
                edits.extend(special)
                name_strings += len(special)
                continue
            if start in facts.specifier_starts:
                if self.is_public_specifier(original, allowlist):
                    continue  # ``require('express')``: a listed package is recognisable by name
                host = self.public_host(original, allowlist)
                if host:
                    rest = original[len(host) + 1 :]
                    new, _ = shape_content(rest, "path", generator=generator, allowlist=allowlist)
                    edits.extend(
                        edits_around_placeholders(
                            start + len(host.encode("utf-8")) + 1, rest, new, EditReason.LITERAL
                        )
                    )
                    shaped_count += 1
                    continue
            token = tokens.get(original)
            if token is not None and (
                original in string_names
                or (
                    root is not None
                    and self.is_name_string(root.descendant_for_byte_range(start, end))
                )
            ):
                edits.append(RenameEdit(start, end, token, EditReason.NAME_STRING))
                name_strings += 1
                continue
            if original in classification.dynamic_only:
                name = self.canonical_name(original)  # ``getattr(x, "name")``: a member of x
                token = generator.token(PseudonymKind.FIELD, name)
                edits.append(RenameEdit(start, end, token, EditReason.NAME_STRING))
                name_strings += 1
                continue
            new = shape(span, generator=generator, allowlist=allowlist, level=level)
            if new != original:
                edits.extend(edits_around_placeholders(start, original, new, EditReason.LITERAL))
                shaped_count += 1
        return edits, shaped_count, name_strings

    @staticmethod
    def _comment_edits(
        parsed: "ParsedFile", text: str, data: bytes, offsets: ByteOffsets
    ) -> list[RenameEdit]:
        spans = parsed.comments()
        if not spans:
            return []
        blanked = blank_comments(text, spans, marker=BLANK_MARKER).encode("utf-8")
        if len(blanked) != len(data):
            raise PseudonymError("blanking changed the length of the text")
        edits: list[RenameEdit] = []
        for where in spans:
            start = offsets.at(where.start_line, where.start_col)
            end = offsets.at(where.end_line, where.end_col)
            old, new = data[start:end].decode("utf-8"), blanked[start:end].decode("utf-8")
            if old != new:
                edits.extend(edits_around_placeholders(start, old, new, EditReason.COMMENT))
        return edits


def _comment_ranges(parsed: "ParsedFile", offsets: ByteOffsets) -> list[tuple[int, int]]:
    """The byte range of every comment."""
    return [
        (offsets.at(at.start_line, at.start_col), offsets.at(at.end_line, at.end_col))
        for at in parsed.comments()
    ]


def _protected_ranges(
    parsed: "ParsedFile", text: str, offsets: ByteOffsets
) -> list[tuple[int, int]]:
    """Byte ranges whose numbers stay as they are: string literals and redaction placeholders."""
    ranges = [
        (
            offsets.at(span.location.start_line, span.location.start_col),
            offsets.at(span.location.end_line, span.location.end_col),
        )
        for span in parsed.string_literals()
    ]
    for match in PLACEHOLDER_MASK_PATTERN.finditer(text):
        start = len(text[: match.start()].encode("utf-8"))
        ranges.append((start, start + len(match.group(0).encode("utf-8"))))
    return ranges
