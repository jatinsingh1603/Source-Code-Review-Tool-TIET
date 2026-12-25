"""Public numbers and strings that are security evidence, read from the bundled data files.

Owning epic: E26. Issue E26-02. Decision record: docs/adr/0015.

A reviewer cannot judge ``abort(403)``, a key size, a PBKDF2 count or ``Cipher.getInstance(
"AES/ECB/PKCS5Padding")`` when the value was replaced, and these values are not the client's: they
come from published standards. ``data/security_numbers.toml`` and ``data/security_strings.toml``
list them with the source of each group; ``data/short_strings.toml`` lists the public words of up
to three characters, because every other short word is replaced. ``numbers`` and ``literals`` ask
this module whether a value is in the list; where in the code a number has to stand to be kept is
decided by ``numbers``.

A string is evidence only as a whole literal. ``blank_security_strings`` hides such literals from a
survival check, because a client function that is itself called ``sha256`` is renamed, and
``hashlib.new("sha256")`` elsewhere does not disclose it.
"""

import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from functools import cache
from importlib import resources
from typing import Any, Final, Literal, get_args

DATA_PACKAGE: Final = "codekavach.privacy.pseudonymise.data"
NUMBERS_FILE: Final = "security_numbers.toml"
STRINGS_FILE: Final = "security_strings.toml"
SHORT_STRINGS_FILE: Final = "short_strings.toml"
Where = Literal["any", "code", "unnamed", "network"]
_MAX_PORT: Final = 65535
_PORT_SUFFIX: Final = re.compile(r":(\d{1,5})$")
_SCHEME: Final = re.compile(r"(?<![\w$+.-])[A-Za-z][A-Za-z0-9+]*+(?=://)")
_QUOTED: Final = re.compile(r"""(["'`])([^"'`\\\n]{1,64})(?=\\?["'`])""")


@dataclass(frozen=True, slots=True)
class NumberGroup:
    """One group of the number list: its values, and the kind of place where they are kept."""

    name: str
    where: Where
    values: frozenset[Decimal]
    source: str


@dataclass(frozen=True, slots=True)
class _Strings:
    words: frozenset[str]
    addresses: frozenset[str]
    transformation: tuple[frozenset[str], ...]
    openssl_names: frozenset[str]
    openssl_sizes: frozenset[str]
    openssl_modes: frozenset[str]
    schemes: frozenset[str]
    scheme_additions: frozenset[str]


def _load(name: str) -> dict[str, Any]:
    return tomllib.loads(resources.files(DATA_PACKAGE).joinpath(name).read_text("utf-8"))


def _group(entry: Mapping[str, Any]) -> NumberGroup:
    if entry["where"] not in get_args(Where) or not entry["source"]:
        raise ValueError(f"{NUMBERS_FILE}: group {entry['name']!r} has no valid 'where' or source")
    values = {Decimal(value) for value in entry["values"]}
    for exponent in range(1, entry.get("powers_of_two_up_to_exponent", 0) + 1):
        values.add(Decimal(2**exponent))
        if entry.get("masks"):
            values.add(Decimal(2**exponent - 1))
    return NumberGroup(entry["name"], entry["where"], frozenset(values), entry["source"])


@cache
def number_groups() -> tuple[NumberGroup, ...]:
    """The groups of ``security_numbers.toml``, in file order."""
    return tuple(_group(entry) for entry in _load(NUMBERS_FILE)["group"])


@cache
def places_of(number: Decimal) -> frozenset[Where]:
    """The kinds of place where ``number`` is kept; empty for a number of no group."""
    return frozenset(group.where for group in number_groups() if number in group.values)


def _folded(words: list[str]) -> frozenset[str]:
    return frozenset(word.casefold() for word in words)


@cache
def _strings() -> _Strings:
    data = _load(STRINGS_FILE)
    cipher, openssl = data["transformation"], data["openssl"]
    return _Strings(
        words=_folded([word for group in data["group"] for word in group["words"]]),
        addresses=_folded(
            [word for group in data["group"] if group.get("addresses") for word in group["words"]]
        ),
        transformation=tuple(_folded(cipher[key]) for key in ("algorithms", "modes", "paddings")),
        openssl_names=_folded(openssl["names"]),
        openssl_sizes=frozenset(str(size) for size in openssl["sizes"]),
        openssl_modes=_folded(openssl["modes"]),
        schemes=_folded(data["schemes"]["names"]),
        scheme_additions=_folded(data["schemes"]["additions"]),
    )


def _is_transformation(text: str, lists: tuple[frozenset[str], ...]) -> bool:
    if "/" not in text:
        return bool(lists) and text in lists[0]
    parts = text.split("/")
    return len(parts) <= len(lists) and all(
        part in known for part, known in zip(parts, lists, strict=False)
    )


def _is_openssl_cipher(text: str, known: _Strings) -> bool:
    if text in known.openssl_names:
        return True
    name, _, last = text.rpartition("-")
    if last in known.openssl_modes:
        text = name
        if text in known.openssl_names:
            return True
        name, _, last = text.rpartition("-")
    return last in known.openssl_sizes and name in known.openssl_names


def _is_address_with_port(text: str, known: _Strings) -> bool:
    port = _PORT_SUFFIX.search(text)
    if port is None or int(port.group(1)) > _MAX_PORT:
        return False
    host = text[: port.start()]
    return host == "" or host in known.addresses


_HTML_TAG: Final = re.compile(r"\s*</?([A-Za-z][A-Za-z0-9]{0,9})\s*/?>\s*")
# Elements of the HTML standard.
_HTML_ELEMENTS: Final = frozenset(
    {
        "a", "abbr", "address", "article", "aside", "audio", "b", "blockquote", "body", "br",
        "button", "canvas", "caption", "center", "code", "col", "colgroup", "dd", "del",
        "details", "dialog", "div", "dl", "dt", "em", "embed", "fieldset", "figcaption",
        "figure", "font", "footer", "form", "h1", "h2", "h3", "h4", "h5", "h6", "head",
        "header", "hr", "html", "i", "iframe", "img", "input", "ins", "kbd", "label", "legend",
        "li", "link", "main", "mark", "meta", "nav", "noscript", "object", "ol", "optgroup",
        "option", "output", "p", "picture", "pre", "progress", "q", "s", "samp", "script",
        "section", "select", "small", "source", "span", "strong", "style", "sub", "summary",
        "sup", "svg", "table", "tbody", "td", "template", "textarea", "tfoot", "th", "thead",
        "title", "tr", "u", "ul", "var", "video", "wbr",
    }
)  # fmt: skip


def is_html_tags(text: str) -> bool:
    """Whether ``text`` is nothing but tags of the HTML standard, without an attribute.

    ``"<b>" + name + "</b>"`` is how a page is built by hand, which is what a reviewer must see.
    An element of the client's own (``<ledger-row>``) or a tag with an attribute is not one.
    """
    end = 0
    while match := _HTML_TAG.match(text, end):
        if match.group(1).lower() not in _HTML_ELEMENTS:
            return False
        end = match.end()
    return end > 0 and end == len(text)


def is_security_string(text: str) -> bool:
    """Whether the whole string literal ``text`` is public security vocabulary."""
    known = _strings()
    folded = text.casefold()
    return (
        folded in known.words
        or _is_transformation(folded, known.transformation)
        or _is_openssl_cipher(folded, known)
        or _is_address_with_port(folded, known)
    )


@cache
def _short_words() -> frozenset[str]:
    return _folded(
        [word for group in _load(SHORT_STRINGS_FILE)["group"] for word in group["words"]]
    )


def is_public_short_string(text: str) -> bool:
    """Whether ``text``, of up to three characters, is a public word (``"rb"``, ``"id"``)."""
    return text.casefold() in _short_words()


def is_public_address(host: str) -> bool:
    """Whether ``host`` is the unspecified or a loopback address, which names nobody's machine."""
    return host.casefold() in _strings().addresses


def is_public_scheme(scheme: str) -> bool:
    """Whether ``scheme`` is a published URL scheme, with a published driver or transport or none.

    An application's own link scheme (``acmepay://``) is not: it names the application.
    """
    known = _strings()
    name, *additions = scheme.casefold().split("+")
    return name in known.schemes and all(item in known.scheme_additions for item in additions)


def blank_public_schemes(text: str) -> str:
    """``text`` with every published URL scheme before ``://`` blanked; the length is the same.

    For a check that searches a payload for single words: a client's variable called ``https`` is
    not disclosed by an address. The word stays findable everywhere else.
    """

    def blank(match: re.Match[str]) -> str:
        scheme = match.group()
        return " " * len(scheme) if is_public_scheme(scheme) else scheme

    return _SCHEME.sub(blank, text)


def blank_security_strings(text: str) -> str:
    """``text`` with every quoted literal of the vocabulary blanked; the length is the same.

    For a check that searches a payload for original names: the word stays findable everywhere
    outside such a literal.
    """
    blanked: dict[str, str] = {}  # the same literal often stands many times

    def blank(match: re.Match[str]) -> str:
        quote, literal = match.groups()
        if literal not in blanked:
            blanked[literal] = " " * len(literal) if is_security_string(literal) else literal
        return f"{quote}{blanked[literal]}"

    return _QUOTED.sub(blank, text)
