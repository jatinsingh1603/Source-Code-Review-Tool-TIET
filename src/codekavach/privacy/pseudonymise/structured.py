"""Configuration files and SQL as a payload may show them: word by word (E26-02, ADR-0036).

Owning epic: E26.

A YAML, JSON, TOML, properties, XML, Dockerfile, Terraform or SQL file has no syntax tree here, so
nothing in it is kept because a parser said what it is. The rule is the other way round: **a word
stays only when it is on the public list** (``data/structured_words.toml``: the keys of Kubernetes,
Compose, GitHub Actions, Spring; the keywords and types of SQL), and everything else is replaced.
A mistake about the format can therefore make a payload less readable and never less protected.

* A key, a section, a variable or an SQL name becomes a stand-in of the scan's own generator:
  ``key_4`` is the number ``field_4`` would have in code, ``tbl_2`` and ``col_7`` are the stand-ins
  that the SQL inside a string of the code gets, so a table has one name in ``CREATE TABLE`` and in
  the query that reads it.
* A value that is one word becomes a ``const`` token, so equal values stay equal; any other word
  becomes a filler of the same length.
* A number goes through the rule for numbers in code, with the key as its name.
* A comment is blanked and its line kept. A placeholder in it stays: a secret in a comment is
  evidence.
* Punctuation, indentation and line breaks stay, so the text keeps its structure and line numbers.

``check_closed`` reads the finished text again and refuses it when a word is neither public nor one
of ours, so a fault in the rewriting stops the candidate (invariant I4) instead of leaking.
"""

import re
import tomllib
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cache
from importlib import resources
from typing import Final

from codekavach.privacy.detect.mask import PLACEHOLDER_MASK_PATTERN, mask_placeholders
from codekavach.privacy.errors import PseudonymError
from codekavach.privacy.pseudonymise.escapes import hide_escape
from codekavach.privacy.pseudonymise.evidence import DATA_PACKAGE, is_security_string
from codekavach.privacy.pseudonymise.generator import (
    DISPLAY_KINDS,
    PseudonymGenerator,
    PseudonymKind,
)
from codekavach.privacy.pseudonymise.numbers import NumberContext, NumberSite, generalise_number
from codekavach.privacy.slicing.forms import StructuredForm

WORDS_FILE: Final = "structured_words.toml"
FILLER: Final = "x"

# A run of word characters: anything but white space and ASCII punctuation other than ``_``. Letters
# of every script and their combining marks count, so no part of a word can stay behind.
_RUN: Final = r"[^\x00-\x20!-/:-@\[-^`{-\x7f\s]+"
_WORD: Final = re.compile(rf"{_RUN}(?:-{_RUN})*")
_PIECE: Final = re.compile(_RUN)
_PHRASE: Final = re.compile(rf"(?<![\w./+-]){_RUN}(?:[./+-]{_RUN})+(?![\w/+-])")
_ADDRESS: Final = re.compile(r"(?<![0-9])[0-9]+(?:\.[0-9]+){3,}")
_DIGITS: Final = re.compile(r"[0-9]+")
_VERSION: Final = re.compile(r"v[0-9]{1,2}")
_MEASURE: Final = re.compile(r"(?<![0-9])([0-9]+)([KMGT]i?B?|[kmg]b?|ms|us|ns|[smhd])")
_ESCAPE: Final = re.compile(
    r"\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|[0-7]{3}|[abefnrtv])"
)
_HIDDEN_ENTITY: Final = "&#120;"
_ENTITY: Final = re.compile(r"&#(?:x[0-9A-Fa-f]+|[0-9]+);")
_TOKEN: Final = re.compile(
    "(?:" + "|".join((*(kind.value for kind in PseudonymKind), *DISPLAY_KINDS)) + r")_[1-9][0-9]*"
)
_OURS: Final = re.compile(rf"{_TOKEN.pattern}|{FILLER}+(?:-{FILLER}+)*")

_QUOTED: Final = r'"(?:\\.|[^"\\\n])*"' + r"|'(?:[^'\n]|'')*'"
_HASH: Final = rf"(?:{_QUOTED})|(?P<comment>(?:^|(?<=[ \t]))#[^\n]*)"
_COMMENTS: Final = {
    StructuredForm.YAML: _HASH,
    StructuredForm.TOML: _HASH,
    StructuredForm.DOCKERFILE: r"(?P<comment>^[ \t]*#[^\n]*)",
    StructuredForm.PROPERTIES: r"(?P<comment>^[ \t]*[#;!][^\n]*)",
    StructuredForm.TERRAFORM: rf"(?:{_QUOTED})|"
    r"(?P<comment>(?:^|(?<=[ \t]))(?:#|//)[^\n]*|/\*.*?\*/)",
    StructuredForm.JSON: rf"(?:{_QUOTED})|(?P<comment>//[^\n]*|/\*.*?\*/)",
    StructuredForm.XML: r"(?P<comment><!--.*?-->)",
    StructuredForm.SQL: rf"(?:{_QUOTED})|(?P<comment>--[^\n]*|/\*.*?\*/)",
}
_COMMENT: Final = {
    form: re.compile(pattern, re.MULTILINE | re.DOTALL) for form, pattern in _COMMENTS.items()
}
_OPENERS: Final = re.compile(r"<!--|/\*|//|--|[#;!]")

_REFERENCE: Final = r"\$\{?(?:env:|env\.)?(?P<ref>[A-Za-z_]\w*)"
# Where a format declares a name: the group that matched is the name, or names joined by dots.
_KEYS: Final[dict[StructuredForm, tuple[str, ...]]] = {
    StructuredForm.YAML: (
        r"^[ \t]*(?:-[ \t]+)*[\"']?(?P<k>[^\s\"'#&*!|>%@`{}\[\],:-][^\n:#{}\[\],\"']{0,200})"
        r"[\"']?[ \t]*:(?=\s|$)",
        r"[{,][ \t]*[\"']?(?P<k>[\w.-]+)[\"']?[ \t]*:(?=\s)",
        r"^[ \t]*-[ \t]+[\"']?(?P<k>[A-Za-z_][\w.]*)=",
        r"(?<![\w&])[&*](?P<k>[A-Za-z_][\w-]*)",
    ),
    StructuredForm.JSON: (r"\"(?P<k>(?:\\.|[^\"\\\n])*)\"\s*:",),
    StructuredForm.TOML: (
        r"^[ \t]*+\[++(?P<k>[^\]\n]++)\]",
        r"^[ \t]*+(?P<k>[\w.\"'-]++(?:[ \t]++[\w.\"'-]++)*+)[ \t]*+=",
        r"[{,][ \t]*(?P<k>[\w.-]+)[ \t]*=",
    ),
    StructuredForm.PROPERTIES: (
        r"^[ \t]*\[(?P<k>[^\]\n]+)\]",
        r"^[ \t]*(?:export[ \t]+)?(?P<k>[^\s=:\[][^=:\n]*?)[ \t]*[=:]",
    ),
    StructuredForm.XML: (r"</?(?P<k>[\w:.-]+)", r"(?<![\w:.-])(?P<k>[\w:.-]++)\s*+=\s*+[\"']"),
    StructuredForm.DOCKERFILE: (
        r"^[ \t]*(?i:ENV|ARG|LABEL)[ \t]+(?P<k>[\w.-]+)",
        r"(?<![\w.])(?P<k>[A-Za-z_][\w.]*+)=",
        r"^[ \t]*(?P<k>(?i:EXPOSE))\b",
        r"(?i:\bAS)[ \t]+(?P<k>[\w.-]+)[ \t]*$",
        r"--from=(?P<k>[\w.-]+)",
    ),
    StructuredForm.TERRAFORM: (
        r"^[ \t]*(?:resource|data)[ \t]+\"(?P<k>[^\"\n]*)\"",
        r"^[ \t]*(?:resource|data)[ \t]+\"[^\"\n]*\"[ \t]+\"(?P<k>[^\"\n]*)\"",
        r"^[ \t]*(?:module|variable|output|provider)[ \t]+\"(?P<k>[^\"\n]*)\"",
        r"^[ \t]*\"?(?P<k>[\w.-]+)\"?[ \t]*(?==|\{)",
        r"\b(?:var|local|module|data|each)\.(?P<k>[\w.-]+)",
    ),
    StructuredForm.SQL: (),
}
_KEY: Final = {
    form: tuple(re.compile(pattern, re.MULTILINE) for pattern in (*patterns, _REFERENCE))
    for form, patterns in _KEYS.items()
}
_PORTS: Final = (
    "ports",
    "expose",
)  # keys whose numbers are ports, as the rule for numbers names it
_OPENS: Final = frozenset("\"'=:,([{>|")
_CLOSES: Final = frozenset("\"',)]}<;")

# --- the words of SQL that say what the name after them is ------------------------------------

_TABLE_WORDS: Final = frozenset(
    {"TABLE", "FROM", "JOIN", "INTO", "UPDATE", "REFERENCES", "VIEW", "TRUNCATE", "ONLY"}
)
_OTHER_WORDS: Final = frozenset(
    {
        "INDEX", "CONSTRAINT", "SCHEMA", "DATABASE", "TRIGGER", "ROLE", "USER", "SEQUENCE", "TYPE",
        "DOMAIN", "EXTENSION", "POLICY", "TABLESPACE", "CURSOR", "OWNER", "LOGIN", "SAVEPOINT",
    }
)  # fmt: skip
_CALL_WORDS: Final = frozenset({"FUNCTION", "PROCEDURE", "PROC", "CALL", "EXEC", "EXECUTE"})
_PASSED_OVER: Final = frozenset({"IF", "NOT", "EXISTS", "OR", "REPLACE", "CONCURRENTLY", "ONLY"})
_SQL_MARK: Final = re.compile(
    r"\b(?:select\b.*\bfrom|insert\s+into|update\b.*\bset|delete\s+from|create|alter|drop|exec|grant)\b",
    re.IGNORECASE | re.DOTALL,
)


@dataclass(frozen=True, slots=True)
class _Vocabulary:
    version: str
    words: frozenset[str]
    sql: frozenset[str]


@cache
def _vocabulary() -> _Vocabulary:
    text = resources.files(DATA_PACKAGE).joinpath(WORDS_FILE).read_text("utf-8")
    data = tomllib.loads(text)

    def folded(kind: str) -> frozenset[str]:
        return frozenset(word.casefold() for group in data[kind] for word in group["words"])

    return _Vocabulary(
        version=f"structured-{data['version']}", words=folded("group"), sql=folded("sql")
    )


def words_version() -> str:
    """The version of the list of public words, for the provenance of a payload."""
    return _vocabulary().version


def is_public_word(word: str, *, sql: bool = False) -> bool:
    """Whether ``word`` stays in clear: it is on the list, or it is one with a number behind it.

    A hyphenated word is public as a whole (``read-only``); of its parts only a name with numbers
    is (``python-3``), because two public words may well be a client's name (``user-service``).
    """
    known = _vocabulary().sql if sql else _vocabulary().words
    folded = word.casefold()
    if folded in known or is_security_string(word):
        return True
    parts = folded.split("-")
    named = [part for part in parts if not _DIGITS.fullmatch(part)]
    return len(parts) > 1 and len(named) == 1 and named[0] in known


def blank_public_words(text: str) -> str:
    """``text`` with every public word replaced by spaces, for a search for original names.

    A client's function may well be called ``image``; the key ``image`` of a manifest does not
    disclose it. The search still finds the name wherever it is a part of any other word.
    """
    memory: dict[str, str] = {}

    def blank(match: re.Match[str]) -> str:
        word = match.group()
        if word not in memory:
            public = is_public_word(word) or is_public_word(word, sql=True)
            memory[word] = " " * len(word) if public else word
        return memory[word]

    return _WORD.sub(blank, text)


_Shown = tuple[PseudonymKind, str | None]


def _is_plain(word: str) -> bool:
    """A single ASCII character or a number: neither can be a name."""
    return (len(word) == 1 and word.isascii()) or _DIGITS.fullmatch(word) is not None


@dataclass(slots=True)
class _Rewriter:
    """One text of one form on its way into a payload."""

    form: StructuredForm
    generator: PseudonymGenerator
    names: dict[str, str] = field(default_factory=dict)

    @property
    def sql(self) -> bool:
        return self.form is StructuredForm.SQL

    def token(self, kind: PseudonymKind, name: str, shown: str | None = None) -> str:
        """The stand-in of ``name``; ``shown`` is the word it is displayed with."""
        token = self.generator.token(kind, name)
        return token if shown is None else f"{shown}_{token.rpartition('_')[2]}"


def _fill(word: str) -> str:
    """``word`` as a filler; an invisible character stays, because a reviewer looks for it."""
    return "".join(
        char if char == "-" or unicodedata.category(char) == "Cf" else FILLER for char in word
    )


def _placed(shown: str, word: str, text: str, start: int) -> str:
    r"""``shown`` for ``word``, or a filler after a backslash: ``\fn_1`` would read as an escape."""
    return _fill(word) if shown != word and text[start - 1 : start] == "\\" else shown


def _comment(text: str) -> str:
    """A comment without its words: its line breaks and its placeholders stay."""
    held = PLACEHOLDER_MASK_PATTERN.findall(text)
    if not held:
        return "\n" * text.count("\n")
    found = [match.group() for match in PLACEHOLDER_MASK_PATTERN.finditer(text)]
    opener = _OPENERS.search(text)
    mark = opener.group() if opener is not None else "#"
    closer = {"<!--": " -->", "/*": " */"}.get(mark, "")
    return f"{mark} {' '.join(found)}{closer}" + "\n" * text.count("\n")


def _without_comments(text: str, form: StructuredForm) -> str:
    def cut(match: re.Match[str]) -> str:
        return match.group() if match["comment"] is None else _comment(match["comment"])

    return "\n".join(line.rstrip(" \t") for line in _COMMENT[form].sub(cut, text).split("\n"))


def _hide_address(match: re.Match[str]) -> str:
    """Four or more numbers with dots: ``0.0.0.0`` and a public OID stay, else only the shape."""
    address = match.group()
    return address if is_security_string(address) else re.sub(r"[0-9]", FILLER, address)


def _keys(text: str, form: StructuredForm) -> list[tuple[int, int]]:
    """Where ``text`` declares or refers to names, ascending."""
    found = set()
    for pattern in _KEY[form]:
        for match in pattern.finditer(text):
            group = "ref" if match.lastgroup == "ref" else "k"
            found.add(match.span(group))
    return sorted(found)


def _alone(text: str, start: int, end: int) -> bool:
    """Whether the word at ``start`` to ``end`` is the whole of a value."""
    line_end = text.find("\n", end)
    lead = text[text.rfind("\n", 0, start) + 1 : start].strip(" \t")
    rest = text[end : line_end if line_end >= 0 else len(text)]
    opened = lead in {"", "-"} or lead[-1] in _OPENS
    return opened and (rest.strip(" \t") == "" or rest[0] in _CLOSES)


def _number(word: str, name: str | None) -> str:
    where = "port" if name is not None and name.casefold().endswith(_PORTS) else name
    return generalise_number(word, NumberContext(site=NumberSite.CONSTANT_ASSIGNMENT, name=where))


def _value(word: str, text: str, start: int, key: str | None, state: _Rewriter) -> str:
    """A word that declares nothing: a public one, a number, a known name, a token or a filler."""
    if _DIGITS.fullmatch(word):
        return _number(word, key)
    measure = _MEASURE.fullmatch(word)
    if measure is not None:
        return _number(measure[1], key) + measure[2]
    if _kept(word, state.form):
        return word
    if word in state.names:
        return state.names[word]
    if _alone(text, start, start + len(word)):
        return state.token(PseudonymKind.CONST, word)
    return _fill(word)


def _piece_pattern(word: re.Pattern[str]) -> re.Pattern[str]:
    return re.compile(
        rf"(?P<placeholder>{PLACEHOLDER_MASK_PATTERN.pattern})|(?P<escape>{_ESCAPE.pattern})"
        rf"|(?P<entity>{_ENTITY.pattern})|(?P<word>{word.pattern})"
    )


_IN_SQL: Final = _piece_pattern(_PIECE)  # there a hyphen is a minus
_ELSEWHERE: Final = _piece_pattern(_WORD)


def _pieces(text: str, *, sql: bool) -> Iterator[tuple[str, int, str]]:
    """``(kind, start, text)`` for every word, escape, placeholder and stretch between them."""
    at = 0
    for match in (_IN_SQL if sql else _ELSEWHERE).finditer(text):
        if match.start() > at:
            yield "other", at, text[at : match.start()]
        kind = next(
            name for name in ("placeholder", "escape", "entity", "word") if match[name] is not None
        )
        yield kind, match.start(), match.group()
        at = match.end()
    if at < len(text):
        yield "other", at, text[at:]


def _evidence(text: str) -> dict[int, int]:
    """The public security words written with dots or slashes (``TLSv1.1``), by where they start."""
    return {
        match.start(): match.end()
        for match in _PHRASE.finditer(mask_placeholders(text))
        if is_security_string(match.group())
    }


def _declare(
    pieces: list[tuple[str, int, str]], spans: list[tuple[int, int]], state: _Rewriter
) -> set[int]:
    """Give every name in ``spans`` its stand-in; where they are declared."""
    declared: set[int] = set()
    position = 0
    for kind, start, piece in pieces:
        while position < len(spans) and spans[position][1] <= start:
            position += 1
        inside = position < len(spans) and spans[position][0] <= start
        if kind == "word" and inside and not _kept(piece, state.form):
            declared.add(start)
            state.names.setdefault(piece, state.token(PseudonymKind.FIELD, piece, "key"))
    return declared


def _rewrite(text: str, state: _Rewriter) -> str:
    """``text``, already without comments, with every word that is not public replaced."""
    spans = _keys(text, state.form)
    pieces = list(_pieces(text, sql=False))
    declared = _declare(pieces, spans, state)
    evidence = _evidence(text)
    out: list[str] = []
    key: str | None = None
    position = until = 0
    for kind, start, piece in pieces:
        while position < len(spans) and spans[position][0] <= start:
            key = text[slice(*spans[position])]
            position += 1
        until = max(until, evidence.get(start, 0))
        if start < until:
            out.append(piece)
        elif kind == "escape":
            out.append(hide_escape(piece))
        elif kind == "entity":
            out.append(_HIDDEN_ENTITY)
        elif kind != "word":
            out.append(piece)
        else:
            named = start in declared
            shown = state.names[piece] if named else _value(piece, text, start, key, state)
            out.append(_placed(shown, piece, text, start))
    return "".join(out)


# --- SQL ---------------------------------------------------------------------------------------


def _sql_strings(text: str) -> list[tuple[int, int]]:
    return [match.span() for match in re.finditer(r"'(?:[^']|'')*'", text)]


def _is_keyword(text: str, start: int, word: str) -> bool:
    """Whether ``word`` is a public word of SQL and not a name in quotes, as ``"order"`` is."""
    end = start + len(word)
    quotes = text[start - 1 : start] + text[end : end + 1]
    return quotes not in {'""', "``", "[]"} and is_public_word(word, sql=True)


def _tables(text: str, pieces: list[tuple[str, int, str]]) -> frozenset[str]:
    """The names that some statement uses as a table, wherever else they stand."""
    return frozenset(
        piece.casefold()
        for (kind, start, piece), context in zip(pieces, _contexts(text, pieces), strict=True)
        if kind == "word" and context in _TABLE_WORDS and not _is_keyword(text, start, piece)
    )


def _contexts(text: str, pieces: list[tuple[str, int, str]]) -> list[str | None]:
    """For each piece the keyword that says what a name at that place is, if one does."""
    context: str | None = None
    found: list[str | None] = []
    for kind, start, piece in pieces:
        found.append(context)
        if kind == "other":
            if "(" in piece or ";" in piece or "'" in piece or ("," in piece and context != "FROM"):
                context = None
            continue
        upper = piece.upper()
        if kind != "word" or not _is_keyword(text, start, piece):
            continue
        if upper in _TABLE_WORDS | _OTHER_WORDS | _CALL_WORDS | {"GRANT"}:
            context = upper
        elif upper == "ON" and context in _OTHER_WORDS | {"GRANT"}:
            context = "TABLE"
        elif upper == "TO":
            context = "ROLE"
        elif upper not in _PASSED_OVER and context != "GRANT":
            context = None
    return found


def _sql_name(name: str, context: str | None, after: str, tables: frozenset[str]) -> _Shown:
    """The kind of stand-in for ``name`` and the word it is shown with."""
    if name.casefold() in tables:
        return PseudonymKind.VAR, "tbl"
    if context in _CALL_WORDS or (after.startswith("(") and context not in _OTHER_WORDS):
        return PseudonymKind.FN, None
    if context in _OTHER_WORDS:
        return PseudonymKind.VAR, None
    return PseudonymKind.FIELD, "col"


def _rewrite_sql(text: str, state: _Rewriter) -> str:
    """``text``, already without comments, with every name of a schema replaced."""
    pieces = list(_pieces(text, sql=True))
    contexts = _contexts(text, pieces)
    tables = _tables(text, pieces)
    plain = [span for span in _sql_strings(text) if not _SQL_MARK.search(text[slice(*span)])]
    out: list[str] = []
    position = 0
    for index, (kind, start, piece) in enumerate(pieces):
        while position < len(plain) and plain[position][1] <= start:
            position += 1
        quoted = position < len(plain) and plain[position][0] < start
        if kind == "escape":
            out.append(hide_escape(piece))
        elif kind == "entity":
            out.append(_HIDDEN_ENTITY)
        elif kind != "word":
            out.append(piece)
        elif quoted or _is_plain(piece) or _is_keyword(text, start, piece):
            out.append(_placed(_value(piece, text, start, None, state), piece, text, start))
        else:
            after = pieces[index + 1][2].lstrip() if index + 1 < len(pieces) else ""
            kind_, shown = _sql_name(piece, contexts[index], after, tables)
            out.append(_placed(state.token(kind_, piece, shown), piece, text, start))
    return "".join(out)


# --- the interface ------------------------------------------------------------------------------


def rewrite(text: str, form: StructuredForm, generator: PseudonymGenerator) -> str:
    """``text`` with every word that is not public replaced; the lines stay where they are.

    Raises:
        PseudonymError: the result does not have the lines or the closed vocabulary it must have.
    """
    state = _Rewriter(form, generator)
    plain = _ADDRESS.sub(_hide_address, _without_comments(text, form))
    out = _rewrite_sql(plain, state) if state.sql else _rewrite(plain, state)
    if out.count("\n") != text.count("\n"):
        raise PseudonymError("rewriting a configuration file changed its lines")
    check_closed(out, form)
    return out


def _kept(word: str, form: StructuredForm) -> bool:
    return (
        _is_plain(word)
        or _MEASURE.fullmatch(word) is not None
        or _VERSION.fullmatch(word) is not None
        or is_public_word(word, sql=form is StructuredForm.SQL)
    )


def replaced_words(text: str, form: StructuredForm) -> tuple[tuple[int, int], ...]:
    """The byte ranges of the words of ``text`` that ``rewrite`` replaces, ascending.

    A comment is not among them, although it is blanked: a listed term there keeps its placeholder.
    """
    offsets = [0]
    for char in text:
        offsets.append(offsets[-1] + len(char.encode("utf-8", "surrogatepass")))
    blanked = [m.span("comment") for m in _COMMENT[form].finditer(text) if m["comment"] is not None]
    skipped = sorted((*blanked, *_evidence(text).items()))
    found: list[tuple[int, int]] = []
    position = 0
    for kind, start, piece in _pieces(text, sql=form is StructuredForm.SQL):
        while position < len(skipped) and skipped[position][1] <= start:
            position += 1
        inside = position < len(skipped) and skipped[position][0] <= start
        if kind == "word" and not inside and not _kept(piece, form):
            found.append((offsets[start], offsets[start + len(piece)]))
    return tuple(found)


def check_closed(text: str, form: StructuredForm) -> None:
    """Raise when a word of the finished ``text`` is neither public nor written by CodeKavach.

    Raises:
        PseudonymError: such a word is there. The message does not quote it.
    """
    if any(_hide_address(found) != found.group() for found in _ADDRESS.finditer(text)):
        raise PseudonymError("an address of a configuration file was not replaced")
    evidence = _evidence(text)
    until = 0
    for kind, start, piece in _pieces(text, sql=form is StructuredForm.SQL):
        until = max(until, evidence.get(start, 0))
        if start < until or kind in {"other", "placeholder"}:
            continue
        shown = "".join(char for char in piece if unicodedata.category(char) != "Cf")
        if (
            (kind == "escape" and hide_escape(piece) == piece)
            or (kind == "entity" and piece == _HIDDEN_ENTITY)
            or (kind == "word" and (shown == "" or _kept(shown, form) or _OURS.fullmatch(shown)))
        ):
            continue
        raise PseudonymError("a word of a configuration file is neither public nor replaced")
