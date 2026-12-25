"""The text of a file that nothing else in the renamer covers, and what happens to it.

Owning epic: E09. Normative layout: docs/ARCHITECTURE.md section 3.

The renamer rewrites identifiers (from the symbol table), strings, numbers and comments (from the
parse queries). A grammar has other places where a client's word can stand: the tag of a heredoc,
the label of a Kotlin loop, the title of a C# ``#region``, the page around PHP code, the lines
after Ruby's ``__END__``, the path of an ``#include <...>``. A list of such places would be
incomplete in some grammar, so this module works the other way round: it reads **every leaf of
the tree that no decision, string, number or comment covers**, and keeps a word of it only when
the word belongs to the language, to its public library or to a small public vocabulary.

* A **tag or label** is a name: it takes a token like any other name, so its two ends still
  agree and two labels stay apart. A common heredoc tag (``SQL``, ``HTML``, ``EOF``) stays.
* An **``#include <...>``** stays when it names a standard or well-known public header; in any
  other, every word that is not public is blanked, however short, and a file ending
  of up to three letters stays.
* In **free text** (a page, a data section, a directive's message) every word is blanked, however
  short, and every digit becomes ``0``; HTML element and attribute names stay, because they are
  what makes a cross-site scripting finding readable.
* An **escape sequence** that writes a letter, a digit or a byte of text as a number becomes the
  escape of ``x``; one that is a control character or punctuation stays (see ``escapes``).
* Any other leaf has its words of four characters or more blanked with ``x``.

Blanking keeps the length, and the check that the payload parses to the same tree runs after it,
so a word that carried syntax makes the candidate fail and is not sent (I4).

**Where a placeholder cannot stand.** A tag, a label and the path of an ``#include <...>`` are
syntax: ``continue@<TERM:domain:3>`` is not code. ``syntax_ranges`` says which of their words this
module replaces, so that ``privacy.sanitise`` leaves a business term there to it.
"""

import re
from collections.abc import Callable, Iterable, Mapping
from typing import Final

from tree_sitter import Node

from codekavach.core.models import Language
from codekavach.parsing.imports import c_header_names, cpp_header_names
from codekavach.parsing.spec import REGISTRY
from codekavach.privacy.pseudonymise.escapes import hide_escapes
from codekavach.privacy.pseudonymise.plan import EditReason, RenameEdit

BLANK: Final = "x"
_MIN_WORD: Final = 4
_WORD: Final = re.compile(r"(?<!\w)[^\W\d]\w*")
_FREE_WORD: Final = re.compile(r"\w+")
_NAME_LEAVES: Final = frozenset(
    {"label", "heredoc_beginning", "heredoc_start", "heredoc_end", "raw_string_delimiter"}
)
_FREE_TEXT: Final = frozenset({"text", "uninterpreted", "preproc_arg"})
# Grammar with no room for a word: the flags after a regular expression.
_SKIPPED: Final = frozenset({"regex_flags"})
_ESCAPED: Final = "escape_sequence"
# One character, whose escape is part of the leaf (or, in Kotlin, its only child).
_ONE_CHARACTER: Final = frozenset(
    {"character", "character_escape_seq", "character_literal", "rune_literal"}
)
# C and C++: one or more ``character`` leaves; four or more spell a word (``'mari'``).
_CHARACTERS: Final = "char_literal"
_HEADER: Final = "system_lib_string"
# The leaves with a rule of their own; the caller finds them in the tree for ``residue_edits``.
SPECIAL_LEAVES: Final = (
    _NAME_LEAVES | _FREE_TEXT | _ONE_CHARACTER | {_ESCAPED, _CHARACTERS, _HEADER}
)
# The leaves whose words are syntax, for ``syntax_ranges``.
SYNTAX_LEAVES: Final = _NAME_LEAVES | {_HEADER}
_ENDING: Final = re.compile(r"\.\w{1,3}(?=\s*+(?:>\s*+)?$)")
_BYTE_WORD: Final = re.compile(rb"[0-9A-Za-z_\x80-\xff]+")
# Words of a grammar that its language specification does not list among the keywords.
_GRAMMAR_WORDS: Final = frozenset(
    {
        "__END__", "auto", "bool", "boolean", "byte", "char", "const", "decimal", "default",
        "double", "false", "False", "float", "iota", "long", "nint", "none", "None", "nuint",
        "null", "nullptr", "NULL", "object", "Self", "sbyte", "self", "short", "signed", "string",
        "super", "this", "true", "True", "TRUE", "FALSE", "uint", "ulong", "undefined",
        "unsigned", "ushort", "void",
        # the directives of C, C++ and C#, and the words of ``#pragma`` that are not a message
        "pragma", "warning", "disable", "restore", "enable", "once", "region", "endregion",
        "nullable", "line", "error", "undef", "ident", "include_next", "import",
    }
)  # fmt: skip
_DIRECTIVES: Final = frozenset({"define", "elifdef", "elifndef", "endif", "ifdef", "ifndef",
                                "include"})  # fmt: skip
# Words that a grammar reads as syntax and the language specification leaves out of its keywords.
_MORE_KEYWORDS: Final[Mapping[Language, frozenset[str]]] = {
    Language.C: _DIRECTIVES,
    Language.CPP: _DIRECTIVES,
    Language.CSHARP: frozenset({"define", "endif", "endregion", "nullable", "pragma", "region"}),
    Language.TYPESCRIPT: frozenset(
        {
            "abstract", "accessor", "assert", "asserts", "boolean", "declare", "implements",
            "global", "infer", "interface", "keyof", "module", "namespace", "never", "number",
            "object", "override", "private", "protected", "public", "readonly", "satisfies",
            "string", "symbol", "type", "unknown",
        }
    ),
}  # fmt: skip
_PUBLIC_TAGS: Final = frozenset(
    {"CSS", "EOD", "EOF", "EOL", "EOM", "EOS", "EOT", "HTML", "JS", "JSON", "RUBY", "SH", "SQL",
     "TEXT", "TXT", "XML", "YAML"}
)  # fmt: skip
# HTML elements and attributes, from the HTML Living Standard's indices.
_HTML_WORDS: Final = frozenset(
    {
        "DOCTYPE", "doctype", "a", "action", "alt", "article", "async", "b", "body", "br",
        "button", "charset", "checked", "class", "code", "content", "defer", "disabled", "div",
        "em", "enctype", "footer", "for", "form", "get", "h1", "h2", "h3", "h4", "h5", "h6",
        "head", "header", "height", "hidden", "href", "hr", "html", "i", "id", "iframe", "img",
        "input", "integrity", "label", "li", "link", "main", "meta", "method", "multipart",
        "name", "nav", "nonce", "ol", "onblur", "onchange", "onclick", "onerror", "onfocus",
        "onload", "onmouseover", "onsubmit", "option", "p", "password", "placeholder", "post",
        "pre", "readonly", "rel", "required", "role", "sandbox", "script", "section", "select",
        "span", "src", "srcdoc", "strong", "style", "stylesheet", "submit", "svg", "table",
        "target", "tbody", "td", "text", "textarea", "th", "thead", "title", "tr", "type", "u",
        "ul", "utf", "value", "video", "width",
    }
)  # fmt: skip
# Headers of widely used public libraries: a directory, or a file at the top of the search path.
_PUBLIC_HEADERS: Final = frozenset(
    {
        "arpa", "boost", "curl", "expat.h", "gnutls", "gtest", "hiredis", "json-c", "ldap.h",
        "libpq-fe.h", "libssh", "libssh2.h", "libxml", "linux", "mbedtls", "microhttpd.h",
        "mysql", "net", "netinet", "nlohmann", "openssl", "pcre2.h", "sodium.h", "sql.h",
        "sqlext.h", "sqlite3.h", "sys", "wchar.h", "wincrypt.h", "windows.h", "winsock2.h",
        "ws2tcpip.h", "yaml.h", "zlib.h",
    }
)  # fmt: skip


def keywords_of(language: Language) -> frozenset[str]:
    """The words of ``language`` that are syntax, whoever wrote the code."""
    return REGISTRY.get(language).keywords | _MORE_KEYWORDS.get(language, frozenset())


def _is_public_header(path: str) -> bool:
    return (
        path in c_header_names()
        or path in cpp_header_names()
        or path.split("/", 1)[0] in _PUBLIC_HEADERS
    )


def _syntax_words(
    kind: str, text: str, is_public: Callable[[str], bool], hidden: frozenset[str] | None
) -> list[re.Match[str]]:
    """The words of a tag, a label or a header path that are replaced; all with ``None``."""
    if kind == _HEADER:
        if (
            hidden is not None
            and _is_public_header(text.strip("<> "))
            and hidden.isdisjoint(_FREE_WORD.findall(text))
        ):
            return []
        ending = _ENDING.search(text)
        text = text[: ending.start()] if ending else text
        words, public = _FREE_WORD, frozenset[str]()
    else:
        words, public = _WORD, _PUBLIC_TAGS
    return [
        match
        for match in words.finditer(text)
        if hidden is None
        or (word := match.group(0)) in hidden
        or not (word in public or is_public(word))
    ]


def syntax_ranges(
    leaves: Iterable[Node], is_public: Callable[[str], bool], hidden: frozenset[str] | None
) -> list[tuple[int, int, str]]:
    """The byte range and the text of each word of ``leaves`` that ``residue_edits`` replaces.

    ``leaves`` are of the kinds ``SYNTAX_LEAVES``. With ``None`` for ``hidden`` every word of them
    is given, replaced or not.
    """
    ranges: list[tuple[int, int, str]] = []
    for node in leaves:
        text = (node.text or b"").decode("utf-8", errors="surrogateescape")
        for match in _syntax_words(node.type, text, is_public, hidden):
            start = node.start_byte + len(
                text[: match.start()].encode("utf-8", errors="surrogateescape")
            )
            size = len(match.group(0).encode("utf-8", errors="surrogateescape"))
            ranges.append((start, start + size, match.group(0)))
    return ranges


def _free_text(word: str) -> str:
    if word in _HTML_WORDS or word in _GRAMMAR_WORDS:
        return word
    return "0" * len(word) if word.isdigit() else BLANK * len(word)


def _open_words(
    data: bytes, mask: bytearray, special: Iterable[Node], is_public: Callable[[str], bool]
) -> bytes:
    """A 1 for each byte outside ``mask`` that an edit could start from.

    That is every word that is not known to be public, and the whole of each special leaf, which
    is read by another rule. A node without a 1 in its range holds nothing to do. A word after a
    backslash is always marked: its first letter may belong to an escape sequence. So is one that
    starts with a digit and is long enough to hide a name after it (``10_ledger`` in C++).
    """
    size = len(data)
    # One integer operation over the whole file: the bytes that the mask covers become 0.
    uncovered = int.from_bytes(mask, "big") ^ int.from_bytes(b"\x01" * size, "big")
    visible = (int.from_bytes(data, "big") & (uncovered * 0xFF)).to_bytes(size, "big")
    marks = bytearray(size)
    known: dict[bytes, bool] = {}
    for match in _BYTE_WORD.finditer(visible):
        word = match.group()
        kept = known.get(word)
        if kept is None:
            kept = known[word] = word.isascii() and _is_kept(word.decode(), is_public)
        start = match.start()
        if not kept or data[start - 1 : start] == b"\\":
            marks[start : match.end()] = b"\x01" * len(word)
    for node in special:
        start, end = node.start_byte, node.end_byte
        if mask.find(0, start, end) >= 0:
            marks[start:end] = b"\x01" * (end - start)
    return bytes(marks)


def _is_kept(word: str, is_public: Callable[[str], bool]) -> bool:
    """Whether no edit can come from ``word``, wherever in the code it stands."""
    if word[0].isdigit():
        return len(word) <= _MIN_WORD or word.isdigit()
    return len(word) < _MIN_WORD or word in _GRAMMAR_WORDS or is_public(word)


class _Leaves:
    """The leaves and the gaps between nodes of a tree, as ``(type, start, end)``.

    Only the nodes that hold a 1 in ``marks`` are visited: nearly all of a file is decided names,
    strings, punctuation and keywords, and visiting every node of it costs more than the rest of
    renaming together.
    """

    def __init__(self, root: Node, marks: bytes) -> None:
        self.found: list[tuple[str, int, int]] = []
        stack = [root]
        while stack:
            node = stack.pop()
            if marks.find(1, node.start_byte, node.end_byte) < 0 or node.type in _SKIPPED:
                continue
            if node.type in _ONE_CHARACTER:
                self.found.append((_ESCAPED, node.start_byte, node.end_byte))
                continue
            if node.type == _CHARACTERS and node.named_child_count >= _MIN_WORD:
                self.found.extend(
                    (_CHARACTERS, child.start_byte, child.end_byte) for child in node.named_children
                )
                continue
            if node.child_count == 0:
                # A keyword or an operator is its own type: the grammar's word, not the client's.
                if node.is_named or (node.text or b"") != node.type.encode():
                    self.found.append((node.type, node.start_byte, node.end_byte))
                continue
            position = node.start_byte
            for child in node.children:
                if child.start_byte > position:
                    self.found.append(("", position, child.start_byte))
                position = max(position, child.end_byte)
            if node.end_byte > position:
                self.found.append(("", position, node.end_byte))
            stack.extend(node.children)


def residue_edits(
    root: Node,
    data: bytes,
    covered: Iterable[tuple[int, int]],
    *,
    special: Iterable[Node],
    is_public: Callable[[str], bool],
    token_for: Callable[[str], str],
    hidden: frozenset[str] = frozenset(),
) -> list[RenameEdit]:
    """One edit for each word outside ``covered`` that is not known to be public.

    ``covered`` holds the byte ranges that another step decided on, and ``special`` the nodes of
    the kinds ``SPECIAL_LEAVES``. ``is_public`` answers for the language and its allowlist;
    ``token_for`` gives the token of a tag or label. A tag, label or header word in ``hidden`` is
    replaced although it is public.
    """
    mask = bytearray(len(data))
    for start, end in covered:
        mask[start:end] = b"\x01" * (end - start)
    del mask[len(data) :]
    marks = _open_words(data, mask, special, is_public)
    edits: list[RenameEdit] = []

    def replace(start: int, word: str, new: str) -> None:
        end = start + len(word.encode("utf-8"))
        if new != word and not any(mask[start:end]):
            edits.append(RenameEdit(start, end, new, EditReason.LITERAL))

    for kind, begin, stop in _Leaves(root, marks).found:
        piece = data[begin:stop]
        if all(mask[begin:stop]) or piece.isspace():
            continue
        # A leaf can end inside a character (an invisible one); its bytes stay in place.
        text = piece.decode("utf-8", errors="surrogateescape")
        if kind in (_ESCAPED, _CHARACTERS):
            shown = hide_escapes(text)
            if kind == _CHARACTERS and text.isalnum():
                shown = BLANK
            if shown != text:
                replace(begin, text, shown)
            continue
        free, syntax = kind in _FREE_TEXT, kind in SYNTAX_LEAVES
        for match in (
            _syntax_words(kind, text, is_public, hidden)
            if syntax
            else (_FREE_WORD if free else _WORD).finditer(text)
        ):
            word = match.group(0)
            at = begin + len(text[: match.start()].encode("utf-8", errors="surrogateescape"))
            if free:
                replace(at, word, _free_text(word))
            elif syntax:
                replace(at, word, BLANK * len(word) if kind == _HEADER else token_for(word))
            elif len(word) >= _MIN_WORD and word not in _GRAMMAR_WORDS and not is_public(word):
                replace(at, word, BLANK * len(word))
    return edits
