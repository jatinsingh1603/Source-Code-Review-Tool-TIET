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
* An **``#include <...>``** stays when it names a standard or well-known public header.
* In **free text** (a page, a data section, a directive's message) every word is blanked, however
  short, and every digit becomes ``0``; HTML element and attribute names stay, because they are
  what makes a cross-site scripting finding readable.
* An **escape sequence** that writes a letter, a digit or a byte of text as a number becomes the
  escape of ``x``; one that is a control character or punctuation stays (see ``escapes``).
* Any other leaf has its words of four characters or more blanked with ``x``.

Blanking keeps the length, and the check that the payload parses to the same tree runs after it,
so a word that carried syntax makes the candidate fail and is not sent (I4).
"""

import re
from collections.abc import Callable, Iterable
from typing import Final

from tree_sitter import Node

from codekavach.parsing.imports import c_header_names, cpp_header_names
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


def _is_public_header(path: str) -> bool:
    return (
        path in c_header_names()
        or path in cpp_header_names()
        or path.split("/", 1)[0] in _PUBLIC_HEADERS
    )


def _free_text(word: str) -> str:
    if word in _HTML_WORDS or word in _GRAMMAR_WORDS:
        return word
    return "0" * len(word) if word.isdigit() else BLANK * len(word)


class _Leaves:
    """The leaves and the gaps between nodes of a tree, as ``(type, start, end)``."""

    def __init__(self, root: Node) -> None:
        self.found: list[tuple[str, int, int]] = []
        stack = [root]
        while stack:
            node = stack.pop()
            if node.type in _SKIPPED:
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
    is_public: Callable[[str], bool],
    token_for: Callable[[str], str],
) -> list[RenameEdit]:
    """One edit for each word outside ``covered`` that is not known to be public.

    ``covered`` holds the byte ranges that another step decided on. ``is_public`` answers for the
    language and its allowlist; ``token_for`` gives the token of a tag or label.
    """
    mask = bytearray(len(data))
    for start, end in covered:
        mask[start:end] = b"\x01" * (end - start)
    edits: list[RenameEdit] = []

    def replace(start: int, word: str, new: str) -> None:
        end = start + len(word.encode("utf-8"))
        if new != word and not any(mask[start:end]):
            edits.append(RenameEdit(start, end, new, EditReason.LITERAL))

    for kind, begin, stop in _Leaves(root).found:
        piece = data[begin:stop]
        if all(mask[begin:stop]) or piece.isspace():
            continue
        # A leaf can end inside a character (an invisible one); its bytes stay in place.
        text = piece.decode("utf-8", errors="surrogateescape")
        if kind == _HEADER and _is_public_header(text.strip("<> ")):
            continue
        if kind in (_ESCAPED, _CHARACTERS):
            shown = hide_escapes(text)
            if kind == _CHARACTERS and text.isalnum():
                shown = BLANK
            if shown != text:
                replace(begin, text, shown)
            continue
        free = kind in _FREE_TEXT
        for match in (_FREE_WORD if free else _WORD).finditer(text):
            word = match.group(0)
            at = begin + len(text[: match.start()].encode("utf-8", errors="surrogateescape"))
            if free:
                replace(at, word, _free_text(word))
            elif kind in _NAME_LEAVES:
                if word not in _PUBLIC_TAGS and not is_public(word):
                    replace(at, word, token_for(word))
            elif len(word) >= _MIN_WORD and word not in _GRAMMAR_WORDS and not is_public(word):
                replace(at, word, BLANK * len(word))
    return edits
