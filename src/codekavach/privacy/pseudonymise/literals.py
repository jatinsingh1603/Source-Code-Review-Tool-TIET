"""String literal shaping: keep the security-relevant skeleton, replace the domain vocabulary.

Owning epic: E09. Issue E09-03. Normative layout: docs/ARCHITECTURE.md section 6.2 step 4.

A literal is shaped per its kind (``LiteralSpan.kind``, classified by E07-02). The shape that is the
security evidence survives: the SQL statement skeleton and its parameter markers, the format
specifiers, the path separators and the URL scheme, the regular-expression metacharacters. The words
that name the client's business do not: identifiers become pseudonyms, words become a filler of the
same length, a one-word enumeration-like value (``"SUPER_ADMIN"``) becomes a ``const`` token through
``generalise_enum`` so equal values stay equal, and numbers go through ``generalise_number``.

Input and output are the literal's *content*, not its delimiters: the caller re-wraps the result in
the quotes it already has. No shaper emits a quote, a backslash or a newline that the input did not
contain, so a shaped literal still tokenises as one string literal of the same delimiter form.

Placeholder tokens from E08 (``<SECRET:...>``) are opaque atoms: the text is split around them and
each token passes through every shaper byte for byte.

**Nothing is kept because of its spelling.** A word is kept only when the allowlist says it is
public (or it is an SQL keyword, a format directive or a placeholder). A word that merely looks
like a pseudonym (``fn_1``, ``col_3``) is replaced like any other: an original identifier spelled
that way must not reach the provider (I6). The price is that shaping is not idempotent; the
pipeline shapes each literal once, from the original.

One thing is kept as a whole literal: public security vocabulary (``"AES/ECB/PKCS5Padding"``,
``"HS256"``, ``"0.0.0.0"``), listed with its sources in ``data/security_strings.toml``.

**Known limits.** A shaped SQL statement still reveals a table count, its column count, its
keywords and the parameter markers; a shaped path still reveals its depth and extension. These
are measured by the leakage harness (metric M3, docs/research/INSIGHTS.md section 4.3), not
claimed to be harmless. Nothing here claims resistance to identifier recovery.

**Fail closed.** Where a shaper cannot be sure a construct is safe to keep, it replaces it. A
regular expression whose shaped form does not compile is replaced by a filler pattern, not sent as
it was, and counted in the provenance as a fallback.
"""

import re
import warnings
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Protocol

from codekavach.core.models import PrivacyLevel
from codekavach.privacy.detect.mask import PLACEHOLDER_MASK_PATTERN
from codekavach.privacy.errors import PseudonymError
from codekavach.privacy.pseudonymise.escapes import hide_escape, split_escapes
from codekavach.privacy.pseudonymise.evidence import (
    is_html_tags,
    is_public_address,
    is_public_scheme,
    is_public_short_string,
    is_security_string,
)
from codekavach.privacy.pseudonymise.generator import (
    PseudonymGenerator,
    PseudonymKind,
)
from codekavach.privacy.pseudonymise.numbers import NumberContext, NumberSite, generalise_number
from codekavach.privacy.pseudonymise.policy import current_policy

if TYPE_CHECKING:
    from codekavach.parsing.models import LiteralSpan

FILLER: Final = "x"
NATURAL_MIN_LENGTH: Final = 4
_TEMPLATE_SEGMENT: Final = re.compile(r"^(\{[^{}]*\}|:[A-Za-z_]\w*|\*)$")
_WORD: Final = re.compile(r"\w+")
_FORMAT_MARKER: Final = re.compile(
    r"%\([A-Za-z_]\w*\)[sdif]|%[sdifr]|\?|\$\d+|:[A-Za-z_]\w*|" + PLACEHOLDER_MASK_PATTERN.pattern
)


class PublicAllowlist(Protocol):
    """The public API names a shaper keeps verbatim (the E09-02 allowlist satisfies this).

    Only ``is_public`` is used. A word is kept verbatim when it is public; there is no other way to
    keep an identifier, so an empty allowlist shapes everything.
    """

    def is_public(self, word: str) -> bool:
        """True when ``word`` is a public API name that may appear in a payload unchanged."""
        ...


@dataclass(frozen=True, slots=True)
class ShapeDisplay:
    """The display prefixes of SQL pseudonyms: ``field_3`` shows as ``col_3`` by default."""

    column_prefix: str = "col"
    table_prefix: str = "tbl"


@dataclass(frozen=True, slots=True)
class ShapeProvenance:
    """What shaping one literal kept and replaced, as counts only; never the content."""

    kind: str
    tokens_kept: int
    tokens_replaced: int
    fallbacks: int = 0


@dataclass(slots=True)
class _Context:
    generator: PseudonymGenerator
    allowlist: PublicAllowlist
    display: ShapeDisplay
    kept: int = 0
    replaced: int = 0
    fallbacks: int = 0
    piece: bool = False
    foreign: bool = False

    def keep(self, count: int = 1) -> None:
        self.kept += count

    def replace(self, count: int = 1) -> None:
        self.replaced += count

    def is_kept_word(self, word: str) -> bool:
        return self.allowlist.is_public(word)

    def pseudonym(self, kind: PseudonymKind, original: str, prefix: str | None = None) -> str:
        token = self.generator.token(kind, original)
        if prefix is None:
            return token
        return f"{prefix}_{token.split('_', 1)[1]}"


def _filler(word: str) -> str:
    return FILLER * len(word)


def _fill_words(text: str, ctx: _Context) -> str:
    """Replace every word that is not kept by a filler of the same length."""

    def replace(match: re.Match[str]) -> str:
        word = match.group(0)
        if ctx.is_kept_word(word):
            ctx.keep()
            return word
        ctx.replace()
        return _filler(word)

    return _WORD.sub(replace, text)


def _name_of(name: str, ctx: _Context) -> str:
    """A placeholder or argument name: public names stay, internal ones become a pseudonym."""
    if name == "" or name.isdigit() or ctx.is_kept_word(name):
        ctx.keep()
        return name
    ctx.replace()
    return ctx.pseudonym(PseudonymKind.VAR, name)


# ---- natural -----------------------------------------------------------------------------------


_ENUM_VALUE: Final = re.compile(r"^[A-Za-z][A-Za-z0-9]*(?:[_-][A-Za-z0-9]+)*$")


def generalise_enum(value: str, *, generator: PseudonymGenerator) -> str:
    """The token of an enumeration-like string (``"SUPER_ADMIN"``, ``"pending-review"``).

    One original gives one token for the life of the generator, so ``role == "SUPER_ADMIN"``
    twice in a scope compares equal after pseudonymisation and a different value compares
    different, which a same-length filler cannot show. The token is a ``const`` pseudonym, so the
    vault restores it like any other name.
    """
    return generator.token(PseudonymKind.CONST, value)


def _is_plain_short(text: str, ctx: _Context) -> bool:
    """Whether a string of up to three characters holds no word that could be the client's.

    ``"fee"`` or ``"KYC"`` names a business on its own, so a word of two characters or more stays
    only when it is public: a file mode, a command, an HTTP method, an SQL keyword.
    """
    return is_public_short_string(text) or all(
        len(word) == 1
        or word.isdigit()
        or word.upper() in SQL_KEYWORDS
        or is_public_short_string(word)
        or ctx.is_kept_word(word)
        for word in _WORD.findall(text)
    )


def _shape_natural(text: str, ctx: _Context) -> str:
    if len(text) < NATURAL_MIN_LENGTH and _is_plain_short(text, ctx):
        ctx.keep()
        return text
    if _ENUM_VALUE.match(text) and not all(
        ctx.is_kept_word(word) for word in _WORD.findall(text) if not word.isdigit()
    ):
        policy = current_policy()
        words = [word for word in re.split(r"[^A-Za-z0-9]+", text) if word and not word.isdigit()]
        if policy.enum_mode == "keep" or policy.keeps_security_words(words):
            ctx.keep()
            return text
        ctx.replace()
        return generalise_enum(text, generator=ctx.generator)
    return _fill_words(text, ctx)


# ---- format ------------------------------------------------------------------------------------

_FORMAT_SPEC: Final = re.compile(
    r"%%"
    r"|%\((?P<pname>[^)]*)\)(?P<pspec>[-+ #0]*+\d*(?:\.\d+)?[a-zA-Z])"
    r"|%[-+ #0]*+(?:\*|\d+)?(?:\.(?:\*|\d+))?[diouxXeEfFgGcrsavwqTtpU]"
    r"|\{\{|\}\}"
    r"|\{(?P<bname>[^{}!:]*)(?P<bspec>[!:][^{}]*)?\}"
    r"|\$\{(?P<sname>[^{}]*)\}"
)


# A brace field name (``0``, ``name``, ``user.name``, ``items[0]``) and the conversion and spec
# that may follow it, as Python's format mini-language, .NET composite formatting (``{0,10:N2}``)
# and Rust (``{:?}``, ``{name:>width$}``) write them. Anything else after the colon (a JSON value,
# a client word) is not a directive and is filled like the rest of the text.
_FIELD_NAME: Final = re.compile(r"^[\w.\[\]]*$")
_BRACE_NAME: Final = re.compile(r"^(?P<name>[\w.\[\]]*)(?P<align>,-?\d+)?$")
_BRACE_SPEC: Final = re.compile(
    r"^(?:![rsa])?"
    r"(?:,-?\d+)?"
    r"(?::(?:.?[<>=^])?[-+ ]?z?#?0?(?:\d+|\w+\$)?[,_]?(?:\.(?:\d+|\w+\$|\*))?"
    r"(?:[a-zA-Z%?]|[a-zA-Z]\d{1,2}|x\?|#\?)?)?$"
)


def _shape_brace_field(match: re.Match[str], ctx: _Context) -> str:
    """A ``{name:spec}`` field: the name becomes a pseudonym and only a real directive is kept."""
    field = _BRACE_NAME.match(match.group("bname"))
    spec = match.group("bspec") or ""
    if field is None or not _BRACE_SPEC.match(spec):
        return _fill_words(match.group(0), ctx)
    name = _name_of(field.group("name"), ctx)
    return "{" + name + (field.group("align") or "") + _shape_spec_names(spec, ctx) + "}"


def _shape_spec_names(spec: str, ctx: _Context) -> str:
    """A width or precision named by an argument (Rust's ``width$``) is a name like any other."""
    return re.sub(r"(?<!\w)(\w++)\$", lambda m: _name_of(m.group(1), ctx) + "$", spec)


def _shape_format(text: str, ctx: _Context) -> str:
    out: list[str] = []
    position = 0
    for match in _FORMAT_SPEC.finditer(text):
        out.append(_fill_words(text[position : match.start()], ctx))
        if match.group("bname") is not None:
            out.append(_shape_brace_field(match, ctx))
            position = match.end()
            continue
        ctx.keep()
        if match.group("pname") is not None:
            name = _name_of(match.group("pname"), ctx)
            out.append(f"%({name}){match.group('pspec')}")
        elif match.group("sname") is not None:
            out.append("${" + _name_of(match.group("sname"), ctx) + "}")
        else:
            out.append(match.group(0))
        position = match.end()
    out.append(_fill_words(text[position:], ctx))
    return "".join(out)


# ---- regex -------------------------------------------------------------------------------------


def _class_end(text: str, start: int) -> int:
    """The index of the ``]`` closing the character class that opens at ``start``, or -1."""
    index = start + 1
    if index < len(text) and text[index] == "^":
        index += 1
    if index < len(text) and text[index] == "]":
        index += 1
    while index < len(text):
        if text[index] == "\\":
            index += 2
            continue
        if text[index] == "]":
            return index
        index += 1
    return -1


# What other engines write and ``re`` rejects, only for the check that a pattern is well formed:
# the anchors ``\z``, ``\Z``, ``\G``, the class ``\h`` and the group ``(?<name>...)``.
_FOREIGN_ESCAPE: Final = re.compile(r"\\(?:([zZGhHRK])|(.))", re.DOTALL)
_FOREIGN_GROUP: Final = re.compile(r"\(\?<(?=[A-Za-z_])")


def _regex_compiles(pattern: str, ctx: _Context) -> bool:
    """Whether ``pattern`` compiles; a warning from the compiler never escapes this check."""
    if ctx.foreign:
        pattern = _FOREIGN_ESCAPE.sub(lambda m: "w" if m[1] else m[0], pattern)
        pattern = _FOREIGN_GROUP.sub("(?P<", pattern)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            re.compile(pattern)
    except (re.error, OverflowError, RecursionError):
        return False
    return True


_CLASS_RUN: Final = re.compile(rf"\\.|[^\W\d_]{{{NATURAL_MIN_LENGTH},}}")


def _shape_class(bracketed: str, ctx: _Context) -> str:
    """A character class: escapes and short runs (``A-Z``) stay, a run of letters is filled.

    ``[KavachBank]`` is a set of characters to the engine but a word to a reader, so a run of
    ``NATURAL_MIN_LENGTH`` letters or more is replaced by a filler of the same length.
    """

    def replace(match: re.Match[str]) -> str:
        if match.group(0).startswith("\\"):
            ctx.keep()
            return match.group(0)
        ctx.replace()
        return _filler(match.group(0))

    shaped = _CLASS_RUN.sub(replace, bracketed)
    if shaped == bracketed:
        ctx.keep()
    return shaped


# A character written by its code, and the bounds of a repetition (``{2,64}``).
_CODED_CHARACTER: Final = re.compile(r"\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8})")
_QUANTIFIER: Final = re.compile(r"\{\d+(?:,\d*)?\}")


def _shape_regex_body(text: str, ctx: _Context) -> str | None:  # noqa: PLR0912, PLR0915 - a scanner
    """Shape a pattern, or return ``None`` when it cannot be shaped safely."""
    out: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == "\\":
            coded = _CODED_CHARACTER.match(text, index)
            if coded is not None:
                hidden = hide_escape(coded.group(0))
                out.append(hidden)
                (ctx.keep if hidden == coded.group(0) else ctx.replace)()
                index = coded.end()
                continue
            if index + 2 < length and text[index + 1] in "pPN" and text[index + 2] == "{":
                close = text.find("}", index + 3)
                if close == -1:
                    return None
                out.append(text[index : close + 1])
                index = close + 1
            else:
                out.append(text[index : index + 2])
                index += 2
            ctx.keep()
            continue
        if char == "[":
            close = _class_end(text, index)
            if close == -1:
                return None
            out.append(_shape_class(text[index : close + 1], ctx))
            index = close + 1
            continue
        if char.isalpha():
            end = index
            while end < length and text[end].isalpha():
                end += 1
            run = text[index:end]
            flags_group = "".join(out[-1:]) == "?" and "".join(out[-2:-1]) == "("
            if len(run) >= NATURAL_MIN_LENGTH and not flags_group:
                out.append(_filler(run))
                ctx.replace()
            else:
                out.append(run)
                ctx.keep()
            index = end
            continue
        if char == "{" and (bounds := _QUANTIFIER.match(text, index)) is not None:
            out.append(bounds.group(0))
            ctx.keep()
            index = bounds.end()
            continue
        if char.isdigit():
            end = index
            while end < length and text[end].isdigit():
                end += 1
            hide = end - index >= NATURAL_MIN_LENGTH
            out.append("1" * (end - index) if hide else text[index:end])
            (ctx.replace if hide else ctx.keep)()
            index = end
            continue
        out.append(char)
        ctx.keep()
        index += 1
    return "".join(out)


_PATTERN_PIECE: Final = re.compile(
    r"(?P<coded>\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}))"
    r"|(?P<syntax>\\.|\{\d+(?:,\d*)?\})|(?P<word>[^\W\d_]+)|(?P<number>\d+)",
    re.DOTALL,
)


def _fill_pattern(text: str) -> str:
    """``text`` with every letter and digit filled; its punctuation and escapes stay."""

    def fill(match: re.Match[str]) -> str:
        if match["coded"]:
            return hide_escape(match["coded"])
        if match["syntax"]:
            return match["syntax"]
        return _filler(match["word"]) if match["word"] else "1" * len(match["number"])

    return _PATTERN_PIECE.sub(fill, text)


def _shape_regex(text: str, ctx: _Context) -> str:
    r"""Shape a pattern; a pattern that does not compile before or after shaping is replaced.

    The replacement is a filler pattern of the same length, not the original (I4 and I6 both
    forbid sending the original). A piece of a pattern that an escape sequence of the host
    language cut in two (``"^[^\\w]+$"`` in Java) cannot compile alone: it keeps its punctuation
    and loses its letters and digits. Counts from a failed attempt are rolled back first.
    """
    kept, replaced = ctx.kept, ctx.replaced
    shaped = _shape_regex_body(text, ctx) if _regex_compiles(text, ctx) else None
    if shaped is not None and _regex_compiles(shaped, ctx):
        return shaped
    ctx.kept, ctx.replaced = kept, replaced
    ctx.fallbacks += 1
    ctx.replace(len(text))
    return _fill_pattern(text) if ctx.piece else _filler(text)


# ---- path --------------------------------------------------------------------------------------

_DRIVE: Final = re.compile(r"^[A-Za-z]:")
_LEADING: Final = re.compile(r"^(\.\./|\./|~/|/|\\)+")
_EXTENSION: Final = re.compile(r"^[A-Za-z0-9]{1,8}$")
# An extension of four characters or more is kept only when it is a well-known file type: a
# longer one may be a client word (``reports/loyalty.festival``). Shorter ones stay as they are.
_SHORT_EXTENSION: Final = 3
KNOWN_EXTENSIONS: Final = frozenset(
    {
        "bash", "conf", "config", "dart", "docx", "flac", "gradle", "html", "java", "jpeg",
        "json", "jsonl", "kts", "lock", "less", "make", "mjs", "cjs", "pptx", "properties",
        "proto", "sass", "scss", "scala", "swift", "tiff", "toml", "wasm", "webm", "webp",
        "woff", "woff2", "xhtml", "xlsx", "yaml", "jinja", "jinja2", "ipynb", "parquet", "avro",
        "gzip", "tar", "bz2", "sqlite", "sqlite3", "plist", "aspx", "cshtml", "vue", "svelte",
        "ini", "env", "pem", "cert", "jks", "p12", "pfx", "mdx", "text", "orig", "temp", "back",
        "rst", "tsx", "jsx", "mts", "cts", "psm1", "ps1", "bat", "cmd", "groovy", "rake", "gemspec",
        "csproj", "sln", "xml", "xsd", "wsdl", "graphql", "prisma", "tfvars", "hcl", "tmpl",
        "dockerfile", "markdown", "mp3", "mp4", "mpeg", "ogg", "wav", "zip", "rar",
    }
)  # fmt: skip


def _is_known_extension(extension: str) -> bool:
    return len(extension) <= _SHORT_EXTENSION or extension.lower() in KNOWN_EXTENSIONS


def is_public_ending(text: str) -> bool:
    """Whether ``text`` is nothing but the ending of a public file type (``.html``, ``.tar.gz``).

    ``name + ".html"`` holds one. It names no file, and every shaped path shows its ending.
    """
    dot, *endings = text.split(".")
    return dot == "" and bool(endings) and all(map(_is_file_type, endings))


def _is_file_type(ending: str) -> bool:
    return ending.lower() in KNOWN_EXTENSIONS or is_public_short_string(ending)


def _shape_path(text: str, ctx: _Context) -> str:
    prefix = ""
    rest = text
    drive = _DRIVE.match(rest)
    if drive:
        prefix = drive.group(0)
        rest = rest[2:]
    leading = _LEADING.match(rest)
    if leading:
        prefix += leading.group(0)
        rest = rest[leading.end() :]
    ctx.keep()
    parts = re.split(r"([/\\])", rest)
    out = [prefix]
    for position, part in enumerate(parts):
        if position % 2 == 1:
            out.append(part)
            ctx.keep()
            continue
        out.append(_shape_path_segment(part, ctx))
    return "".join(out)


def _shape_path_segment(segment: str, ctx: _Context) -> str:
    if segment in ("", ".", "..") or ctx.is_kept_word(segment) or is_public_ending(segment):
        ctx.keep()
        return segment
    stem, dot, extension = segment.rpartition(".")
    known = bool(dot and stem and _EXTENSION.match(extension)) and _is_known_extension(extension)
    if known and not ctx.is_kept_word(stem):
        ctx.replace()
        return ctx.pseudonym(PseudonymKind.FILE, stem) + "." + extension
    if known:
        ctx.keep()
        return segment
    ctx.replace()
    return ctx.pseudonym(PseudonymKind.FILE, segment)


# ---- url ---------------------------------------------------------------------------------------

_URL: Final = re.compile(
    r"^(?P<scheme>[A-Za-z][A-Za-z0-9+.\-]*)://"
    r"(?:(?P<userinfo>[^@/?#]*)@)?"
    r"(?P<host>[^/?#:]*)"
    r"(?P<port>:\d+)?"
    r"(?P<path>/[^?#]*)?"
    r"(?:\?(?P<query>[^#]*))?"
    r"(?:#(?P<fragment>.*))?$",
    re.DOTALL,
)


def _shape_template_segment(segment: str, ctx: _Context) -> str:
    """``{accountId}`` or ``:accountId`` keeps its template form; the name is a pseudonym."""
    if segment == "*":
        ctx.keep()
        return segment
    if segment.startswith(":"):
        return ":" + _name_of(segment[1:], ctx)
    inner = segment[1:-1]
    if not _FIELD_NAME.match(inner):
        return _fill_words(segment, ctx)
    return "{" + _name_of(inner, ctx) + "}"


def _shape_url_host(host: str, ctx: _Context) -> str:
    if _TEMPLATE_SEGMENT.match(host):
        return _shape_template_segment(host, ctx)
    if ctx.is_kept_word(host) or is_public_address(host):
        ctx.keep()
        return host
    ctx.replace()
    return ctx.pseudonym(PseudonymKind.MOD, host)


def _shape_url_path(path: str, ctx: _Context) -> str:
    shaped_segments = []
    for segment in path.split("/"):
        if _TEMPLATE_SEGMENT.match(segment):
            shaped_segments.append(_shape_template_segment(segment, ctx))
        elif segment == "" or ctx.is_kept_word(segment):
            ctx.keep()
            shaped_segments.append(segment)
        else:
            ctx.replace()
            shaped_segments.append(ctx.pseudonym(PseudonymKind.VAR, segment))
    return "/".join(shaped_segments)


def _shape_url_query(query: str, ctx: _Context) -> str:
    pairs = []
    for pair in query.split("&"):
        name, equals, value = pair.partition("=")
        if name == "" or ctx.allowlist.is_public(name):
            ctx.keep()
            shaped_name = name
        else:
            ctx.replace()
            shaped_name = ctx.pseudonym(PseudonymKind.VAR, name)
        if equals and value:
            ctx.replace()
            pairs.append(f"{shaped_name}={FILLER}")
        elif equals:
            pairs.append(f"{shaped_name}=")
        else:
            pairs.append(shaped_name)
    return "&".join(pairs)


def _shape_url(text: str, ctx: _Context) -> str:
    match = _URL.match(text)
    if match is None:
        return _shape_natural(text, ctx)
    scheme = match.group("scheme")
    if is_public_scheme(scheme):
        ctx.keep()
    else:  # an app's own link scheme names the app
        ctx.replace()
        scheme = ctx.pseudonym(PseudonymKind.MOD, scheme)
    out = [scheme, "://"]
    ctx.keep()
    if match.group("userinfo") is not None:
        ctx.replace()
    if match.group("host"):
        out.append(_shape_url_host(match.group("host"), ctx))
    if match.group("port"):
        ctx.keep()
        out.append(match.group("port"))
    if match.group("path"):
        out.append(_shape_url_path(match.group("path"), ctx))
    if match.group("query") is not None:
        out.append("?" + _shape_url_query(match.group("query"), ctx))
    if match.group("fragment") is not None:
        ctx.replace()
        out.append("#" + FILLER)
    return "".join(out)


# ---- sql ---------------------------------------------------------------------------------------

SQL_KEYWORDS: Final = frozenset(
    {
        "ADD", "ALL", "ALTER", "AND", "ANY", "AS", "ASC", "AVG", "BETWEEN", "BY", "CASE", "CAST",
        "CHAR", "COALESCE", "COLUMN", "COUNT", "CREATE", "CROSS", "DELETE", "DESC", "DISTINCT",
        "DROP", "ELSE", "END", "EXISTS", "FALSE", "FROM", "FULL", "GROUP", "HAVING", "IN", "INDEX",
        "INNER", "INSERT", "INT", "INTEGER", "INTO", "IS", "JOIN", "LEFT", "LIKE", "LIMIT", "LOWER",
        "MAX", "MIN", "NOT", "NULL", "OFFSET", "ON", "OR", "ORDER", "OUTER", "RETURNING", "RIGHT",
        "SELECT", "SET", "SUM", "TABLE", "TEXT", "THEN", "TRUE", "UNION", "UPDATE", "UPPER",
        "VALUES", "VARCHAR", "WHEN", "WHERE", "WITH",
    }
)  # fmt: skip
_TABLE_CONTEXT: Final = frozenset({"FROM", "JOIN", "INTO", "UPDATE", "TABLE"})
_COLUMN_CONTEXT: Final = frozenset(
    {"SELECT", "WHERE", "AND", "OR", "ON", "SET", "BY", "HAVING", "RETURNING", "DISTINCT"}
)
_COMPARISON: Final = frozenset({"=", "<", ">", "<=", ">=", "<>", "!="})
# The built-in types a ``::type`` cast may name; any other name after ``::`` is the client's.
SQL_TYPES: Final = frozenset(
    {
        "BIGINT", "BIGSERIAL", "BIT", "BOOL", "BOOLEAN", "BYTEA", "CHAR", "CHARACTER", "CIDR",
        "DATE", "DATERANGE", "DECIMAL", "DOUBLE", "FLOAT", "FLOAT4", "FLOAT8", "INET", "INT",
        "INT2", "INT4", "INT8", "INTEGER", "INTERVAL", "JSON", "JSONB", "MONEY", "NAME",
        "NUMERIC", "OID", "REAL", "REGCLASS", "SERIAL", "SMALLINT", "TEXT", "TIME", "TIMESTAMP",
        "TIMESTAMPTZ", "TIMETZ", "TSQUERY", "TSVECTOR", "UUID", "VARCHAR", "XML",
    }
)  # fmt: skip
_SQL_TOKEN: Final = re.compile(
    r"(?P<ws>\s+)"
    r"|(?P<comment>--[^\n]*)"
    r"|(?P<sqstr>'(?:[^']|'')*')"
    r"|(?P<qident>\"(?:[^\"]|\"\")*\"|`[^`]*`)"
    r"|(?P<fmt>%\([A-Za-z_]\w*\)[sdif]|%[sdifr])"
    r"|(?P<cast>::[^\W\d]\w*)"
    r"|(?P<named>:[^\W\d]\w*)"
    r"|(?P<param>\?|\$\d+)"
    r"|(?P<num>[0-9]+(?:\.[0-9]+)?)"
    r"|(?P<word>[^\W\d][^\s!-/:-@\[-^`{-~]*)"
    r"|(?P<cmp><=|>=|<>|!=|=|<|>)"
    r"|(?P<other>.)",
    re.DOTALL,
)


@dataclass(slots=True)
class _SqlToken:
    kind: str
    text: str


def _sql_tokens(text: str) -> list[_SqlToken]:
    tokens: list[_SqlToken] = []
    for match in _SQL_TOKEN.finditer(text):
        group = match.lastgroup or "other"
        tokens.append(_SqlToken(group, match.group(0)))
    return tokens


def _next_significant(tokens: list[_SqlToken], index: int) -> _SqlToken | None:
    for token in tokens[index + 1 :]:
        if token.kind != "ws":
            return token
    return None


def _previous_significant(tokens: list[_SqlToken], index: int) -> tuple[int, _SqlToken] | None:
    for position in range(index - 1, -1, -1):
        if tokens[position].kind != "ws":
            return position, tokens[position]
    return None


def _sql_identifier(
    word: str, tokens: list[_SqlToken], index: int, context: str | None, ctx: _Context
) -> str:
    nxt = _next_significant(tokens, index)
    if context in _TABLE_CONTEXT or (nxt is not None and nxt.text == "("):
        kind, prefix = PseudonymKind.VAR, ctx.display.table_prefix
    elif context in _COLUMN_CONTEXT or (nxt is not None and nxt.text in _COMPARISON):
        kind, prefix = PseudonymKind.FIELD, ctx.display.column_prefix
    else:
        kind, prefix = PseudonymKind.VAR, ctx.display.table_prefix
    ctx.replace()
    return ctx.pseudonym(kind, word, prefix)


def _sql_number(tokens: list[_SqlToken], index: int, ctx: _Context) -> str:
    text = tokens[index].text
    previous = _previous_significant(tokens, index)
    number_context = NumberContext()
    if previous is not None and previous[1].text in _COMPARISON:
        name_index = _previous_significant(tokens, previous[0])
        name = name_index[1].text if name_index is not None else None
        number_context = NumberContext(site=NumberSite.COMPARISON, name=name)
    shaped = generalise_number(text, number_context)
    if shaped == text:
        ctx.keep()
    else:
        ctx.replace()
    return shaped


# Inside a quoted SQL string a ``:word`` is text, not a bind parameter, so it is filled.
_SQL_STRING_MARKER: Final = re.compile(
    r"%\([A-Za-z_]\w*\)[sdif]|%[sdifr]|\?|\$\d+|" + PLACEHOLDER_MASK_PATTERN.pattern
)


def _sql_string(text: str, ctx: _Context) -> str:
    inner = text[1:-1]
    out: list[str] = []
    position = 0
    for match in _SQL_STRING_MARKER.finditer(inner):
        out.append(_fill_words(inner[position : match.start()], ctx))
        ctx.keep()
        out.append(match.group(0))
        position = match.end()
    out.append(_fill_words(inner[position:], ctx))
    return "'" + "".join(out) + "'"


def _sql_word(
    word: str, tokens: list[_SqlToken], index: int, context: str | None, ctx: _Context
) -> tuple[str, str | None]:
    """A bare word: a keyword or a kept word stays, anything else is a pseudonym.

    Returns the shaped word and the table or column context the next identifier is in.
    """
    upper = word.upper()
    if upper in SQL_KEYWORDS:
        ctx.keep()
        if upper in _TABLE_CONTEXT or upper in _COLUMN_CONTEXT:
            return word, upper
        return word, context
    if ctx.is_kept_word(word):
        ctx.keep()
        return word, context
    return _sql_identifier(word, tokens, index, context, ctx), context


def _sql_quoted(
    text: str, tokens: list[_SqlToken], index: int, context: str | None, ctx: _Context
) -> str:
    """A quoted identifier, re-wrapped in the quote characters it arrived with."""
    quote, inner = text[0], text[1:-1]
    if ctx.is_kept_word(inner):
        ctx.keep()
        return text
    return quote + _sql_identifier(inner, tokens, index, context, ctx) + quote


def _shape_sql(text: str, ctx: _Context) -> str:
    tokens = _sql_tokens(text)
    out: list[str] = []
    context: str | None = None
    for index, token in enumerate(tokens):
        kind = token.kind
        if kind == "comment":
            out.append(_fill_words(token.text, ctx))
        elif kind == "sqstr":
            out.append(_sql_string(token.text, ctx))
        elif kind == "qident":
            out.append(_sql_quoted(token.text, tokens, index, context, ctx))
        elif kind in ("fmt", "param"):
            ctx.keep()
            out.append(token.text)
        elif kind == "named":
            out.append(":" + _name_of(token.text[1:], ctx))
        elif kind == "cast":
            out.append("::" + _sql_type(token.text[2:], ctx))
        elif kind == "num":
            out.append(_sql_number(tokens, index, ctx))
        elif kind == "word":
            shaped_word, context = _sql_word(token.text, tokens, index, context, ctx)
            out.append(shaped_word)
        elif token.text.isalnum():
            ctx.replace()  # a digit of another script: a number is not kept verbatim either
            out.append(_filler(token.text))
        else:
            out.append(token.text)
    return "".join(out)


def _sql_type(name: str, ctx: _Context) -> str:
    """The type of a ``::type`` cast: a built-in type stays, a client's type is a pseudonym."""
    if name.upper() in SQL_TYPES or ctx.is_kept_word(name):
        ctx.keep()
        return name
    ctx.replace()
    return ctx.pseudonym(PseudonymKind.VAR, name, ctx.display.table_prefix)


# ---- dispatch ----------------------------------------------------------------------------------

_SHAPERS: Final[dict[str, Callable[[str, _Context], str]]] = {
    "natural": _shape_natural,
    "format": _shape_format,
    "regex": _shape_regex,
    "path": _shape_path,
    "url": _shape_url,
    "sql": _shape_sql,
}


def _shape_pieces(text: str, shaper: Callable[[str, _Context], str], ctx: _Context) -> str:
    """Shape the text between the escape sequences of a literal, and each sequence by itself."""
    out: list[str] = []
    for piece, is_escape in split_escapes(text):
        if not is_escape:
            out.append(shaper(piece, ctx))
            continue
        hidden = hide_escape(piece)
        if hidden == piece:
            ctx.keep()
        else:
            ctx.replace()
        out.append(hidden)
    return "".join(out)


def _shape_content(text: str, kind: str, ctx: _Context, *, escaped: bool = False) -> str:
    """Shape the content of one literal, placeholder tokens passed through untouched."""
    if is_security_string(text) or is_html_tags(text):
        ctx.keep()
        return text
    shaper = _SHAPERS[kind]
    if escaped and kind != "regex":  # a pattern is shaped as a whole: its escapes are its syntax
        plain = shaper

        def shaper(piece: str, ctx: _Context) -> str:
            return _shape_pieces(piece, plain, ctx)

    out: list[str] = []
    position = 0
    for match in PLACEHOLDER_MASK_PATTERN.finditer(text):
        if match.start() > position:
            out.append(shaper(text[position : match.start()], ctx))
        out.append(match.group(0))
        ctx.keep()
        position = match.end()
    if position < len(text):
        out.append(shaper(text[position:], ctx))
    return "".join(out)


DEFAULT_DISPLAY: Final = ShapeDisplay()


def shape_content(
    content: str,
    kind: str,
    *,
    generator: PseudonymGenerator,
    allowlist: PublicAllowlist,
    display: ShapeDisplay = DEFAULT_DISPLAY,
    escaped: bool = False,
    piece: bool = False,
    foreign: bool = False,
) -> tuple[str, ShapeProvenance]:
    """Shape the content of a literal of ``kind``, returning the shaped text and its provenance.

    ``escaped`` says that ``content`` holds escape sequences as written (``LiteralSpan.escaped``)
    and ``piece`` that it is one side of an escape sequence (``LiteralSpan.piece``);
    ``foreign`` that its patterns are not Python's (``LiteralSpan.foreign``).

    Raises:
        PseudonymError: ``kind`` is not one of the six literal kinds (fail closed).
    """
    if kind not in _SHAPERS:
        raise PseudonymError("an unknown literal kind cannot be shaped")
    ctx = _Context(
        generator=generator, allowlist=allowlist, display=display, piece=piece, foreign=foreign
    )
    shaped = _shape_content(content, kind, ctx, escaped=escaped)
    return shaped, ShapeProvenance(
        kind=kind,
        tokens_kept=ctx.kept,
        tokens_replaced=ctx.replaced,
        fallbacks=ctx.fallbacks,
    )


def shape(
    span: "LiteralSpan",
    *,
    generator: PseudonymGenerator,
    allowlist: PublicAllowlist,
    level: PrivacyLevel,
    display: ShapeDisplay = DEFAULT_DISPLAY,
) -> str:
    """The shaped content of ``span``, dispatched on ``span.kind``.

    The level is required so the caller's decision is explicit. At L0 nothing may be sent, so
    shaping is refused. From L1 upward the shaper is safe to run; the caller decides whether to
    invoke it at L1 (E09 runs it from L2).

    Raises:
        PseudonymError: the level is L0, or the kind is unknown.
    """
    if level is PrivacyLevel.L0:
        raise PseudonymError("nothing is sent at L0, so no literal is shaped")
    shaped, _ = shape_content(
        span.raw_text,
        str(span.kind),
        generator=generator,
        allowlist=allowlist,
        display=display,
        escaped=span.escaped,
        piece=span.piece,
        foreign=span.foreign,
    )
    return shaped


def shaped_provenance(
    span: "LiteralSpan",
    *,
    generator: PseudonymGenerator,
    allowlist: PublicAllowlist,
    display: ShapeDisplay = DEFAULT_DISPLAY,
) -> ShapeProvenance:
    """The provenance of shaping ``span``, without returning the shaped text."""
    _, provenance = shape_content(
        span.raw_text,
        str(span.kind),
        generator=generator,
        allowlist=allowlist,
        display=display,
        escaped=span.escaped,
        piece=span.piece,
        foreign=span.foreign,
    )
    return provenance
