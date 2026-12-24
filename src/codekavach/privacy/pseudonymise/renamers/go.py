"""The Go renamer (E09-06).

Owning epic: E09. Normative layout: docs/ARCHITECTURE.md section 3.

One token per name covers package-level declarations (exported and unexported alike: export is
visibility, not public API), method receivers, struct fields, interface method sets, ``:=``
declarations, parameters and results. The blank identifier and the predeclared names are kept by
the classification. Two places need more than a plain rename:

**Struct tags.** A tag names the wire or column a field maps to (``json:"festivalBonus"``).
Renaming the field and leaving the tag leaks the name; renaming them differently breaks the
contract the reviewer needs to see. The rule is: the public tag keys (``json``, ``db``,
``validate``) stay in clear and any other key is blanked, the name a name-bearing key carries
becomes the field's token so the two agree, options such as ``omitempty`` stay, and the arguments
of other keys are kept only when they are rule words or numbers (``required``, ``min=3``);
anything else becomes the token. A tag on a field that stays in clear is shaped as ordinary text.

**Import paths.** An import path is kept when it names a standard-library package or a listed
module, so a reviewer still sees ``database/sql``. Of any other path a public code host stays in
clear (``github.com``, ``gopkg.in``) and the segments after it, which name the owner and the
repository, are shaped; a host that is not public (``gitlab.examplebank.in``) is shaped with them.
"""

import re
from collections.abc import Collection
from functools import lru_cache
from typing import Final

from tree_sitter import Query, QueryCursor

from codekavach.core.models import Language
from codekavach.parsing.loader import load_language
from codekavach.parsing.models import ParsedFile
from codekavach.privacy.detect.mask import PLACEHOLDER_MASK_PATTERN
from codekavach.privacy.errors import PseudonymError
from codekavach.privacy.pseudonymise.allowlist import PublicAllowlist, public_hosts
from codekavach.privacy.pseudonymise.plan import (
    EditReason,
    RenameEdit,
    edits_around_placeholders,
)
from codekavach.privacy.pseudonymise.renamers.base import BaseRenamer, SourceFacts

_QUERY = """
(import_spec path: (_) @specifier)
(field_declaration name: (field_identifier) @field tag: (_) @tag)
"""
# The top-level directories of the Go standard library. A path whose first element is not here is
# not treated as standard library: a module path without a dot may be the client's own.
STDLIB_ROOTS: Final = frozenset(
    {
        "archive", "bufio", "bytes", "cmp", "compress", "container", "context", "crypto",
        "database", "debug", "embed", "encoding", "errors", "expvar", "flag", "fmt", "go", "hash",
        "html", "image", "index", "io", "iter", "log", "maps", "math", "mime", "net", "os", "path",
        "plugin", "reflect", "regexp", "runtime", "slices", "sort", "strconv", "strings",
        "structs", "sync", "syscall", "testing", "text", "time", "unicode", "unique", "unsafe",
    }
)  # fmt: skip
# Keys whose first comma-separated part is a name on the wire or in a column.
NAME_KEYS: Final = frozenset(
    {
        "json", "db", "yaml", "xml", "toml", "mapstructure", "form", "bson", "query", "uri",
        "header", "param", "csv", "env", "ini", "msgpack", "protobuf", "gorm_name",
    }
)  # fmt: skip
# Other keys of the standard library and of widely used public packages. A key that is in neither
# list is read by the client's own code (``acme:"ledger"``) and names it, so it is blanked.
OTHER_KEYS: Final = frozenset(
    {
        "aliases", "arg", "asn1", "avro", "bigquery", "binding", "bun", "cbor", "cli", "cmd",
        "comment", "conf", "config", "copier", "datastore", "default", "description", "diff",
        "doc", "dynamo", "dynamodbav", "enum", "enums", "envDefault", "envPrefix", "envSeparator",
        "envconfig", "example", "extensions", "faker", "firestore", "flag", "format", "gorm",
        "graphql", "group", "hcl", "help", "hidden", "inject", "jsonschema", "koanf", "kong",
        "long", "maximum", "minimum", "mod", "name", "note", "parquet", "parser", "path", "pg",
        "placeholder", "properties", "protobuf_key", "protobuf_oneof", "protobuf_val",
        "redis", "reform", "regexp", "required", "rlp", "schema", "short", "spanner", "split_words",
        "sql", "structs", "swaggerignore", "swaggertype", "tag", "tfsdk", "title", "url", "usage",
        "valid", "validate", "validation", "values", "xorm",
    }
)  # fmt: skip
# Options after the name that are part of the key's grammar and carry no client name.
SAFE_OPTIONS: Final = frozenset(
    {"omitempty", "omitzero", "string", "inline", "attr", "chardata", "cdata", "comment",
     "innerxml", "any", "anyattr", "flow", "required", "squash", "remain"}
)  # fmt: skip
# Rule words of validation and ORM keys that are kept as written.
SAFE_RULES: Final = frozenset(
    {"required", "omitempty", "min", "max", "len", "gte", "lte", "gt", "lt", "eq", "ne", "email",
     "url", "uri", "uuid", "alpha", "alphanum", "numeric", "dive", "oneof", "unique", "primaryKey",
     "primary_key", "autoIncrement", "not", "null", "default", "index", "uniqueIndex", "size",
     "type", "autoCreateTime", "autoUpdateTime", "omitnil", "isdefault", "ascii", "base64",
     "boolean", "datetime", "hostname", "ip", "ipv4", "ipv6", "json", "lowercase", "uppercase"}
)  # fmt: skip
_PAIR: Final = re.compile(r'(?<![\w.-])([\w.-]++):"((?:[^"\\]|\\.)*)"')
_NUMBER: Final = re.compile(r"-?[0-9.]+")
_WORD: Final = re.compile(r"\w+")


@lru_cache(maxsize=1)
def _query() -> Query:
    return Query(load_language(Language.GO), _QUERY)


def _around_placeholders(text: str) -> str:
    """``text`` with its placeholders as they are and every other word blanked."""
    out: list[str] = []
    position = 0
    for match in PLACEHOLDER_MASK_PATTERN.finditer(text):
        out.append(_WORD.sub(lambda word: "x" * len(word.group()), text[position : match.start()]))
        out.append(match.group())
        position = match.end()
    out.append(_WORD.sub(lambda word: "x" * len(word.group()), text[position:]))
    return "".join(out)


def rewrite_tag(tag: str, token: str) -> str:
    """``tag`` with every name replaced by ``token``; the public keys and the grammar stay.

    A placeholder that the redactor wrote (a secret in ``default:"..."``) stays as well.
    """
    out: list[str] = []
    position = 0
    for match in _PAIR.finditer(tag):
        out.append(tag[position : match.start()])
        key, value = match.group(1), match.group(2)
        shown = key if key in NAME_KEYS or key in OTHER_KEYS else "x" * len(key)
        out.append(f'{shown}:"{_value(key, value, token)}"')
        position = match.end()
    rest = tag[position:]
    if rest.strip():
        if PLACEHOLDER_MASK_PATTERN.search(tag):
            return _around_placeholders(tag)
        return token  # not the key:"value" form: nothing in it can be told from a name
    out.append(rest)
    return "".join(out)


def _value(key: str, value: str, token: str) -> str:
    if PLACEHOLDER_MASK_PATTERN.search(value):
        return _around_placeholders(value)
    if key in NAME_KEYS:
        head, *options = value.split(",")
        kept = [option for option in options if option in SAFE_OPTIONS]
        name = head if head in {"", "-"} else token
        return ",".join([name, *kept])
    pieces = re.split(r"([,;|])", value)
    for index in range(0, len(pieces), 2):
        pieces[index] = _rule(pieces[index], token)
    return "".join(pieces)


def _rule(part: str, token: str) -> str:
    separator = ":" if ":" in part else "="
    head, found, rest = part.partition(separator)
    word = head.strip()
    if not word:
        return part
    if not found and all(piece in SAFE_RULES for piece in word.split()):
        return part
    if found and word in SAFE_RULES and _NUMBER.fullmatch(rest):
        return part
    if found and word == "column":
        return f"{head}{found}{token}"
    return token


class GoRenamer(BaseRenamer):
    """Renames the internal identifiers of a Go file."""

    language = Language.GO

    def facts(self, parsed: ParsedFile) -> SourceFacts:
        """The start of each import path and of each struct tag, with its field."""
        if parsed.tree is None:
            raise PseudonymError("a file without a syntax tree is not renamed")
        captures = QueryCursor(_query()).captures(parsed.tree.root_node)
        tags: dict[int, str] = {}
        fields = {node.parent.id if node.parent else -1: node for node in captures.get("field", [])}
        for node in captures.get("tag", []):
            parent = node.parent
            field = fields.get(parent.id) if parent is not None else None
            if field is not None:
                tags[node.start_byte + 1] = (field.text or b"").decode("utf-8")
        return SourceFacts(
            specifier_starts=frozenset(
                node.start_byte + 1 for node in captures.get("specifier", [])
            ),
            tag_fields=tuple(sorted(tags.items())),
        )

    def is_public_specifier(self, content: str, allowlist: PublicAllowlist) -> bool:
        """A standard-library path, or a module the bundled data lists."""
        parts = content.split("/")
        if parts[0] in STDLIB_ROOTS:
            return True
        key = "/".join(parts[:3]) if "." in parts[0] else content
        return key in allowlist.package_names()

    def public_host(self, content: str, allowlist: PublicAllowlist) -> str:
        """The host of a module path when it is a public one, else nothing."""
        host, found, _ = content.partition("/")
        return host if found and host in public_hosts(allowlist.package_names()) else ""

    def replaced_literals(
        self, parsed: ParsedFile, renamed: Collection[str]
    ) -> list[tuple[int, int]]:
        """The words of the tags of renamed fields that ``rewrite_tag`` does not keep."""
        data = parsed.source.expose().encode("utf-8")
        ranges: list[tuple[int, int]] = []
        for start, field in self.facts(parsed).tag_fields:
            if field not in renamed:
                continue
            end = data.index(data[start - 1 : start], start)
            tag = data[start:end].decode("utf-8")
            kept = set(_WORD.findall(rewrite_tag(tag, "")))
            for word in _WORD.finditer(tag):
                if word.group() not in kept:
                    at = start + len(tag[: word.start()].encode("utf-8"))
                    ranges.append((at, at + len(word.group().encode("utf-8"))))
        return ranges

    def literal_edits(
        self, original: str, start: int, end: int, tokens: dict[str, str], facts: SourceFacts
    ) -> list[RenameEdit] | None:
        """A struct tag follows its field's token; every other string takes the common path."""
        for tag_start, field in facts.tag_fields:
            if tag_start != start:
                continue
            token = tokens.get(field)
            if token is None:
                return None  # the field stays in clear, so its tag is shaped like any text
            new = rewrite_tag(original, token)
            return edits_around_placeholders(start, original, new, EditReason.NAME_STRING)
        return None
