"""``ParsedFile``, the output of ``codekavach.parsing.parse`` (E07-01).

Owning epic: E07.

``ParsedFile`` is a plain class, not a ``KavachModel``: the scope resolver and call graph
(E07-03, E07-04) need the underlying ``tree_sitter.Tree``, which wraps native memory and cannot
be validated, hashed or JSON-serialised the way a Pydantic model is. It carries the file's
identity, its raw source, how many parse errors it had, which characters were hidden, the three
kinds of span every language can report through the ``LanguageSpec`` protocol (``identifiers``,
``string_literals``, ``comments``) and, for the epics that walk the syntax tree, the tree and the
``LineIndex`` that converts its byte offsets. Both are excluded from equality and ``repr``: the
tree is native memory, and a ``ParsedFile`` is compared and printed by what it says about the
source. A consumer should build what it needs and drop the ``ParsedFile``, since holding every
file's tree at once is what a large scan cannot afford.

``identifiers()`` pairs each ``Location`` with its text (E07-02): the pseudonymiser renames
exactly these occurrences and needs the text to decide how (``docs/ARCHITECTURE.md`` section
6.2 step 4), and re-reading it from the source by location is exactly the kind of per-node
string slicing ``LineIndex`` exists to avoid doing repeatedly.
"""

from dataclasses import dataclass, field
from typing import ClassVar, Literal

from tree_sitter import Tree

from codekavach.core.models import DataClassification, Language, Location, RawCode
from codekavach.parsing.normalise import (
    EMPTY_HIDDEN_CHAR_REPORT,
    HiddenCharReport,
    normalise_source,
)
from codekavach.parsing.positions import LineIndex

# The timeout sentinel: a parse that exceeded parsing.timeout_seconds reports this error_count,
# distinct from a non-negative count of genuine ERROR/MISSING nodes.
TIMED_OUT = -1

LiteralKind = Literal["sql", "url", "path", "format", "regex", "natural"]


@dataclass(frozen=True, slots=True)
class LiteralSpan:
    """One string literal found while parsing, with a coarse content guess.

    ``kind`` defaults to ``"natural"`` here: classifying a literal's content as SQL, a URL, a
    path, a format string or a regular expression is a content heuristic, not a parsing concern,
    and is a later epic's job (the rule engine, E16, or the secret/PII detectors, E08).

    ``escaped`` says that ``raw_text`` holds escape sequences as written (Python, Kotlin). In the
    other languages a span ends at an escape sequence, and a backslash in it is a character.
    """

    location: Location
    kind: LiteralKind
    raw_text: str
    escaped: bool = False
    piece: bool = False  # an escape sequence cut the literal, and this is the text on one side
    foreign: bool = False  # a pattern in it has the syntax of another engine than Python's


@dataclass(frozen=True, slots=True)
class ParsedFile:
    """The result of parsing one file: client data, so ``DATA_CLASSIFICATION`` is ``RAW``.

    ``error_count`` is a non-negative count of ``ERROR`` and ``MISSING`` nodes, or the sentinel
    ``TIMED_OUT`` (``-1``) when the parse exceeded ``parsing.timeout_seconds``. ``identifiers``,
    ``string_literals`` and ``comments`` are empty whenever no ``LanguageSpec`` is registered for
    ``language``: this issue ships the walk that fills them from a spec's ``node_kinds()``, not
    any language's actual node-kind mapping (E07-02, E07-05). ``jsx`` is true when the tree
    comes from the JSX dialect of the grammar (``.tsx``), so later queries compile against it.
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    path: str
    language: Language
    source: RawCode
    error_count: int
    hidden_chars: HiddenCharReport = field(default=EMPTY_HIDDEN_CHAR_REPORT)
    identifier_locations: tuple[tuple[Location, str], ...] = field(default=())
    literal_spans: tuple[LiteralSpan, ...] = field(default=())
    comment_locations: tuple[Location, ...] = field(default=())
    tree: Tree | None = field(default=None, repr=False, compare=False)
    line_index: LineIndex | None = field(default=None, repr=False, compare=False)
    jsx: bool = False

    def identifiers(self) -> tuple[tuple[Location, str], ...]:
        """Every ``(location, text)`` identifier occurrence found while parsing, in source order."""
        return self.identifier_locations

    def string_literals(self) -> tuple[LiteralSpan, ...]:
        """Every string literal span found while parsing, in source order."""
        return self.literal_spans

    def comments(self) -> tuple[Location, ...]:
        """Every comment location found while parsing, in source order."""
        return self.comment_locations

    def parsed_text(self) -> str:
        """The text the tree was parsed from: ``source`` with its hidden characters normalised.

        Node byte offsets index the UTF-8 encoding of this text from its first byte. The root
        node's own text is not that: it starts at the root's first token, so a file that begins
        with blank lines or whitespace would shift every offset taken against it.
        """
        return normalise_source(self.source.expose(), self.path)[0]

    @property
    def timed_out(self) -> bool:
        """True when the parse hit ``parsing.timeout_seconds`` (the ``error_count`` sentinel)."""
        return self.error_count == TIMED_OUT
