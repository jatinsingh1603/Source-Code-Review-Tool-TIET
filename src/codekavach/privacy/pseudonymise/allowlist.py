"""The bundled, versioned public-name allowlist that the identifier classifier reads (E09-02).

Owning epic: E09. Normative layout: docs/ARCHITECTURE.md section 3.

``PublicAllowlist.bundled(language, extra=...)`` loads the versioned data file of the language
(``data/python.toml``; ``data/javascript.toml``, which TypeScript shares) and combines it with the
keywords and builtins of the language's ``LanguageSpec`` (E07-01) and with the names the user put
in ``privacy.public_allowlist_extra``. It is built once per scan into frozen sets and a
name-to-packages mapping, so the classifier answers every question with a set lookup and never
with a regular expression or a file read.

**Extra names only add.** ``extra`` adds names to the public set and nothing else. No operation
removes a bundled name, a keyword or a builtin, so no configuration can turn a bundled internal
default into a client-visible name by subtraction. Adding a name is a deliberate disclosure: it
is recorded by ``version()`` (the count of extra names, never the names) and the names it adds are
listed in ``kept_public_names()`` of the classification result for each payload.

**Versions.** ``version()`` returns the data file's version. When extra names are present it
appends ``+extra<count>``, so the payload provenance shows that the set was changed without the
changed names themselves entering the provenance.

Invariant I6 applies to this module's output: a bundled name is public because it is part of a
published interface (a keyword, a documented API, a framework contract), never because it was
seen in client code. The data files are the only source of such names.
"""

import importlib.resources
import re
import tomllib
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from functools import cache
from typing import TYPE_CHECKING, Final, Self

from codekavach.core.models import Language
from codekavach.parsing.imports import (
    c_header_names,
    cpp_header_names,
    node_builtin_names,
    platform_namespaces,
    platform_roots,
    python_api_names,
    python_stdlib_names,
    python_stdlib_submodules,
    ruby_stdlib_names,
)
from codekavach.parsing.spec import REGISTRY

if TYPE_CHECKING:
    from codekavach.config import Settings

DATA_PACKAGE: Final = "codekavach.privacy.pseudonymise.data"
_DATA_FILES: Final[Mapping[Language, str]] = {
    Language.PYTHON: "python.toml",
    Language.JAVASCRIPT: "javascript.toml",
    Language.TYPESCRIPT: "javascript.toml",
    Language.JAVA: "java.toml",
    Language.GO: "go.toml",
    Language.KOTLIN: "kotlin.toml",
    Language.PHP: "php.toml",
    Language.CSHARP: "csharp.toml",
    Language.RUBY: "ruby.toml",
    Language.C: "c.toml",
    Language.CPP: "cpp.toml",
}
_PACKAGE_KINDS: Final = frozenset({"stdlib", "third_party", "pseudo", "builtin"})
_QUOTED_PATH: Final = re.compile(r"""(["'`])([\w@.-]+(?:/[\w@.~-]+)*)(?=\\?["'`])""")

_DOTTED: Final = r"[\w$@-]+(?:(?:\.|/|\\+)[\w$-]+)*+"
_IMPORT: Final = re.compile(
    r"(?:\b|(?<=\\n)|(?<=\\t))(?:import|from|using|use|require)"
    r"(?:\s+(?:static|function|type))?[\s(\\\"'`]+(?:node:)?"
    rf"({_DOTTED}(?:\s*,\s*{_DOTTED})*+)"
)
_SEPARATOR: Final = re.compile(r"[./\\]+")
# ``from django.http import HttpRequest, JsonResponse as reply``, or its names in parentheses.
_IMPORTED: Final = r"[\w$]++(?:\s++as\s++[\w$]++)?+"
_FROM_IMPORT: Final = re.compile(
    rf"\bfrom\s++({_DOTTED})\s++import\s++(\([^()]*+|{_IMPORTED}(?:\s*+,\s*+{_IMPORTED})*+)"
)
# A quoted import of JavaScript, TypeScript or Ruby, and an ``#include <...>``; in the body of a
# request the quotes are escaped.
_REQUIRED: Final = re.compile(
    r"""(?P<before>(?:\b|(?<=\\n)|(?<=\\t))(?:from|import|require)"""
    r"""[ \t]*\(?[ \t]*\\?(?P<quote>["'`]))"""
    r"""(?P<path>[\w:/.-]{1,100})(?=\\?(?P=quote))"""
)
_INCLUDED: Final = re.compile(
    r"(?P<before>#[ \t]*(?:include|include_next|import)[ \t]*<[ \t]*)"
    r"(?P<path>[\w./+-]{1,200})(?=[ \t]*>)"
)

# The names that an import takes from a package: ``from p import a, b as c`` and ``import { a }
# from "p"`` or ``const { a } = require("p")``. A brace list is bounded, for linear time.
_TAKEN: Final = r"[\w$]+(?:\s+as\s+[\w$]+)?+"
_TAKEN_FROM: Final = re.compile(
    rf"\bfrom\s+(?P<path>{_DOTTED})\s+import\s+(?:\(\s*+)?(?P<names>{_TAKEN}(?:\s*+,\s*+{_TAKEN})*+)"
)
_TAKEN_OUT_OF: Final = re.compile(
    r"\{(?P<names>[\w$,:\s]{1,2000})\}\s*(?:from\b|=\s*(?:await\s+)?(?:require|import)\s*\()\s*"
    r"""\\?["'`](?:node:)?(?P<path>[\w@./-]{1,200})"""
)
_NAME: Final = re.compile(r"[\w$]+")


@cache
def _standard_packages() -> frozenset[str]:
    names = python_stdlib_names() | node_builtin_names() | ruby_stdlib_names()
    names |= python_stdlib_submodules()
    names |= platform_namespaces() | platform_roots()
    return frozenset(name.casefold() for name in names)


@cache
def _exported() -> Mapping[str, frozenset[str]]:
    return {
        package.casefold(): frozenset(name.casefold() for name in names)
        for package, names in python_api_names().items()
    }


def imported_public_words(text: str, packages: Collection[str]) -> frozenset[str]:
    """The words of the public package names that ``text`` itself imports, for a survival check.

    A payload keeps ``import sqlite3`` and ``sqlite3.connect(...)`` in clear. If the client also
    has a string or a variable called ``sqlite3``, the check would take the package for it and
    refuse every request that uses the package. In a text that imports a listed or a standard
    package, the words of that package's name are therefore the package's; in any other text they
    are still found. ``text`` and ``packages`` are in lower case. A path counts as far as it is
    known: ``overdraft`` in ``import java.sql.overdraft`` is not among the words.

    The same holds for a name the text imports from a Python package that exports it:
    ``login_required`` in ``from django.contrib.auth.decorators import login_required``. A name
    that the package does not export is still found, wherever the import says it comes from.
    """
    paths = [path.strip() for match in _IMPORT.finditer(text) for path in match.group(1).split(",")]
    paths += [match.group(2) for match in _QUOTED_PATH.finditer(text) if "/" in match.group(2)]
    found: set[str] = set()
    for path in dict.fromkeys(paths):
        parts = _SEPARATOR.split(path)
        found.update(parts[: _known_part(parts, packages)])
    words = {word for part in found for word in _NAME.findall(part)}
    exported = _exported()
    for match in _FROM_IMPORT.finditer(text):
        names = exported.get(match.group(1).split(".", 1)[0])
        if names is not None:
            words.update(names.intersection(_NAME.findall(match.group(2))))
    return frozenset(words)


def _known_part(parts: Sequence[str], packages: Collection[str]) -> int:
    """How many leading ``parts`` of an import path name a standard or a listed package."""
    standard = _standard_packages()
    for count in range(len(parts), 0, -1):
        known = {separator.join(parts[:count]) for separator in "./\\"}
        if known & standard or any(name in packages for name in known):
            return count
    return 0


def imported_public_names(text: str, packages: Collection[str]) -> frozenset[str]:
    """The names ``text`` takes from the public packages it imports, for a survival check.

    ``XMLInputFactory`` in ``import javax.xml.stream.XMLInputFactory`` and ``createClient`` in
    ``import { createClient } from "redis"`` belong to the package, whether the allowlist lists
    them or not. A client's variable called ``factory`` or ``client`` is a part of such a word and
    is not disclosed by it. A check may therefore ignore an original *inside* one of these words,
    never one that is the whole word. ``text`` and ``packages`` are in lower case.
    """
    names: set[str] = set()
    for match in _IMPORT.finditer(text):
        for path in match.group(1).split(","):
            parts = _SEPARATOR.split(path.strip())
            if known := _known_part(parts, packages):
                names.update(parts[known:])
    for match in (*_TAKEN_FROM.finditer(text), *_TAKEN_OUT_OF.finditer(text)):
        if _known_part(_SEPARATOR.split(match["path"]), packages):
            names.update(_taken(match["names"]))
    return frozenset(word for name in names for word in _NAME.findall(name))


def _taken(names: str) -> Iterable[str]:
    """The packages' own names of an import list, without the names the client gives them."""
    for item in names.split(","):
        if words := _NAME.findall(item):
            yield words[0]


def _standard_part(path: str) -> int:
    """How many characters of an import path name a module of Node.js or of Ruby's library."""
    if path.removeprefix("node:") in node_builtin_names() or path in ruby_stdlib_names():
        return len(path)
    top = path.split("/", 1)[0]
    return len(top) if top in ruby_stdlib_names() else 0


def blank_standard_imports(text: str) -> str:
    """``text`` with the path of every standard import blanked, for a survival check.

    ``require("events")`` and ``#include <signal.h>`` stay in clear. A variable of the client's
    called ``events`` or ``signal`` is renamed, and the path does not disclose it; the same word
    anywhere else is still found. The length does not change.
    """

    def quoted(match: re.Match[str]) -> str:
        path = match["path"]
        known = _standard_part(path)
        return f"{match['before']}{' ' * known}{path[known:]}"

    def header(match: re.Match[str]) -> str:
        path = match["path"]
        return match["before"] + (" " * len(path) if is_public_header(path) else path)

    return _INCLUDED.sub(header, _REQUIRED.sub(quoted, text))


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


def is_public_header(path: str) -> bool:
    """Whether ``path``, written between ``<`` and ``>``, is a standard or well-known header."""
    return (
        path in c_header_names()
        or path in cpp_header_names()
        or path.split("/", 1)[0] in _PUBLIC_HEADERS
    )


def blank_public_specifiers(text: str, packages: Collection[str]) -> str:
    """``text`` with every quoted import path of a public package blanked, for a survival check.

    A listed package stays in clear in an import (``"github.com/labstack/echo"``), so a client
    name that equals one of its words (a package of the client's called ``echo``) is not a leak
    there. Only the part of a quoted path that names the package, or the public host it is on,
    is blanked; the same word anywhere else is still found. The length does not change.
    """
    hosts = public_hosts(packages)

    def blank(match: re.Match[str]) -> str:
        quote, path = match.groups()
        parts = path.split("/")
        for count in range(len(parts), 0, -1):
            known = "/".join(parts[:count])
            if known in packages or (count == 1 and len(parts) > 1 and known in hosts):
                return f"{quote}{' ' * len(known)}{path[len(known) :]}"
        return match.group(0)

    return _QUOTED_PATH.sub(blank, text)


# Hosts that serve modules of many owners; naming the host tells nothing about the owner.
_CODE_HOSTS: Final = frozenset(
    {"bitbucket.org", "github.com", "gitlab.com", "golang.org", "google.golang.org", "gopkg.in"}
)


def public_hosts(packages: Collection[str]) -> frozenset[str]:
    """The hosts of public module paths: the code hosts, and those of the listed packages."""
    listed = {name.split("/", 1)[0] for name in packages if "/" in name}
    return _CODE_HOSTS | {host for host in listed if "." in host}


class NoAllowlistError(LookupError):
    """No bundled allowlist exists for this language, so nothing can be classified as public."""

    def __init__(self, language: Language) -> None:
        self.language = language
        super().__init__(f"no public-name allowlist is bundled for {language.value!r}")


class AllowlistDataError(ValueError):
    """A bundled allowlist file is malformed. This is a build defect, never a client input."""


@dataclass(frozen=True, slots=True)
class PackageSurface:
    """The members of one package and what kind of package it is."""

    kind: str
    members: frozenset[str]


@dataclass(frozen=True, slots=True)
class _Bundle:
    """The parsed content of one data file. Immutable, shared by every allowlist of a language."""

    version: str
    packages: Mapping[str, PackageSurface]
    contracts: frozenset[str]
    decorators: Mapping[str, str]
    well_known: frozenset[str]
    attribute_calls: frozenset[str]
    reflect_objects: Mapping[str, frozenset[str]]
    dynamic_code: frozenset[str]
    name_argument: int
    magic: frozenset[str]
    listed_in: Mapping[str, tuple[str, ...]]
    """Every listed member, with the sorted packages that list it."""


def _listing(packages: Mapping[str, PackageSurface]) -> dict[str, tuple[str, ...]]:
    listed: dict[str, set[str]] = {}
    for package, surface in packages.items():
        for member in surface.members:
            listed.setdefault(member, set()).add(package)
    return {member: tuple(sorted(names)) for member, names in listed.items()}


def _strings(table: Mapping[str, object], key: str, where: str) -> tuple[str, ...]:
    value = table.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise AllowlistDataError(f"{where}.{key} must be a list of strings")
    return tuple(value)


def _parse_bundle(text: str, filename: str, language: Language) -> _Bundle:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise AllowlistDataError(f"{filename}: {error}") from None
    version = data.get("version")
    if not isinstance(version, str) or not version:
        raise AllowlistDataError(f"{filename}: version is missing")
    if data.get("language") != language.value and language is not Language.TYPESCRIPT:
        raise AllowlistDataError(f"{filename}: language does not match {language.value}")

    packages: dict[str, PackageSurface] = {}
    raw_packages = data.get("packages", {})
    if not isinstance(raw_packages, dict):
        raise AllowlistDataError(f"{filename}: [packages] must be a table")
    for name, table in raw_packages.items():
        if not isinstance(table, dict):
            raise AllowlistDataError(f"{filename}: [packages.{name}] must be a table")
        kind = table.get("kind")
        if kind not in _PACKAGE_KINDS:
            raise AllowlistDataError(f"{filename}: [packages.{name}] has an unknown kind")
        members = frozenset(_strings(table, "members", f"{filename}:packages.{name}"))
        packages[name] = PackageSurface(kind=str(kind), members=members)

    contracts = data.get("framework_contracts", {})
    decorators = data.get("framework_decorators", {})
    well_known = data.get("well_known", {})
    reflection = data.get("reflection", {})
    dynamic = data.get("dynamic_code", {})
    magic = data.get("magic", {})
    if not all(
        isinstance(t, dict) for t in (contracts, decorators, well_known, reflection, dynamic, magic)
    ):
        raise AllowlistDataError(f"{filename}: a section is not a table")
    reflect_objects = reflection.get("reflect_objects", {})
    if not isinstance(reflect_objects, dict):
        raise AllowlistDataError(f"{filename}: reflection.reflect_objects must be a table")
    well_names: set[str] = set()
    for key in ("sources", "sinks", "sanitisers", "conventional_instances"):
        well_names.update(_strings(well_known, key, f"{filename}:well_known"))
    evidence = _strings(well_known, "evidence", f"{filename}:well_known")
    if evidence and "builtins" in packages:
        # A library name that is evidence is public as a bare name and as a member (``.ECB``).
        well_names.update(evidence)
        builtins = packages["builtins"]
        packages["builtins"] = PackageSurface(builtins.kind, builtins.members | set(evidence))
    name_argument = reflection.get("name_argument", 1)
    if name_argument not in (0, 1):
        raise AllowlistDataError(f"{filename}: reflection.name_argument must be 0 or 1")
    return _Bundle(
        version=version,
        packages=packages,
        contracts=frozenset(contracts),
        decorators=dict(decorators),
        well_known=frozenset(well_names),
        attribute_calls=frozenset(
            _strings(reflection, "attribute_calls", f"{filename}:reflection")
        ),
        reflect_objects={base: frozenset(names) for base, names in reflect_objects.items()},
        dynamic_code=frozenset(_strings(dynamic, "calls", f"{filename}:dynamic_code")),
        name_argument=name_argument,
        magic=frozenset(_strings(magic, "names", f"{filename}:magic")),
        listed_in=_listing(packages),
    )


@cache
def _load(filename: str, language: Language) -> _Bundle:
    text = (importlib.resources.files(DATA_PACKAGE) / filename).read_text(encoding="utf-8")
    bundle = _parse_bundle(text, filename, language)
    if language is not Language.KOTLIN:
        return bundle
    # Kotlin code imports the Java libraries, so their packages are the ones Java lists. Its own
    # ``builtins`` stay its own: a Java builtin says nothing about a Kotlin name.
    java = _load(_DATA_FILES[Language.JAVA], Language.JAVA)
    libraries = {name: surface for name, surface in java.packages.items() if name != "builtins"}
    packages = {**libraries, **bundle.packages}
    return replace(
        bundle,
        version=f"{bundle.version}+{java.version}",
        packages=packages,
        listed_in=_listing(packages),
    )


class PublicAllowlist:
    """The public names of one language: bundled data, language keywords, and extra names.

    Construct it with ``bundled`` or ``from_settings``. A value of this class is immutable in
    everything a caller can observe, so one instance can serve every file of a scan.
    """

    __slots__ = ("_bundle", "_extra", "_keywords", "_language", "_listed_in", "_scoped")

    def __init__(self, language: Language, bundle: _Bundle, extra: frozenset[str]) -> None:
        self._language = language
        self._bundle = bundle
        self._extra = extra
        spec = REGISTRY.get(language)
        self._keywords: frozenset[str] = frozenset(spec.keywords) | frozenset(spec.builtins)
        self._listed_in = bundle.listed_in
        self._scoped: dict[frozenset[str], Mapping[str, tuple[str, ...]]] = {}

    def listing_for(self, packages: frozenset[str]) -> Mapping[str, tuple[str, ...]]:
        """Member name to the sorted packages of ``packages`` that list it, computed once per set.

        A file's scope is the set of packages it imports, so the same few sets recur across the
        files of a scan and the mapping is built once for each.
        """
        cached = self._scoped.get(packages)
        if cached is None:
            listing: dict[str, set[str]] = {}
            for package in packages:
                for member in self.members_of(package):
                    listing.setdefault(member, set()).add(package)
            cached = {member: tuple(sorted(names)) for member, names in listing.items()}
            self._scoped[packages] = cached
        return cached

    @classmethod
    def bundled(cls, language: Language, *, extra: Iterable[str] = ()) -> Self:
        """The allowlist of ``language`` plus ``extra`` names.

        Raises:
            NoAllowlistError: no data file is bundled for ``language``.
        """
        filename = _DATA_FILES.get(language)
        if filename is None:
            raise NoAllowlistError(language)
        return cls(language, _load(filename, language), frozenset(extra))

    @classmethod
    def from_settings(cls, language: Language, settings: "Settings") -> Self:
        """The allowlist of ``language`` plus ``privacy.public_allowlist_extra`` from settings."""
        return cls.bundled(language, extra=settings.privacy.public_allowlist_extra)

    @property
    def language(self) -> Language:
        """The language this allowlist is for."""
        return self._language

    def version(self) -> str:
        """The bundled data version, with ``+extra<count>`` when extra names were added."""
        if not self._extra:
            return self._bundle.version
        return f"{self._bundle.version}+extra{len(self._extra)}"

    def names(self) -> frozenset[str]:
        """Every name of the list: keywords, packages, their members, contracts and extra names."""
        bundle = self._bundle
        return frozenset().union(
            self._keywords,
            self._extra,
            bundle.packages,
            bundle.listed_in,
            bundle.contracts,
            bundle.decorators,
            bundle.well_known,
            bundle.attribute_calls,
            bundle.reflect_objects,
            *bundle.reflect_objects.values(),
            bundle.dynamic_code,
            bundle.magic,
        )

    def is_keyword_or_builtin(self, name: str) -> bool:
        """Whether ``name`` is a reserved word, a soft keyword or a builtin of the language."""
        return name in self._keywords

    def is_magic(self, name: str) -> bool:
        """Whether ``name`` is a dunder the language defines, such as ``__init__``.

        The spelling alone says nothing: ``__ACME_LEDGER_H__`` is a client's header guard.
        """
        return name in self._bundle.magic

    def is_extra(self, name: str) -> bool:
        """Whether ``name`` was added by the user's ``public_allowlist_extra``."""
        return name in self._extra

    def is_framework_contract(self, name: str) -> bool:
        """Whether ``name`` is a framework method name that a client class overrides."""
        return name in self._bundle.contracts

    def decorator_package(self, name: str) -> str | None:
        """The framework that owns the decorator ``name``, or ``None``."""
        return self._bundle.decorators.get(name)

    def is_well_known(self, name: str) -> bool:
        """Whether ``name`` is a well-known source, sink, sanitiser or instance name."""
        return name in self._bundle.well_known

    def is_public(self, word: str) -> bool:
        """Whether ``word`` may stay in clear by its spelling alone, for the literal shaper.

        True for a keyword or builtin, a dunder, a name the user added, a framework contract and
        a well-known source, sink or sanitiser; nothing that needs a symbol table to decide.
        """
        return (
            self.is_keyword_or_builtin(word)
            or self.is_magic(word)
            or self.is_extra(word)
            or self.is_framework_contract(word)
            or self.is_well_known(word)
        )

    def is_public_module(self, top: str) -> bool:
        """Whether a third-party module, by its top-level name, is on the allowlist."""
        surface = self._bundle.packages.get(top)
        return surface is not None and surface.kind == "third_party"

    def package_names(self) -> frozenset[str]:
        """Every package name in the bundled data, of any kind."""
        return frozenset(self._bundle.packages)

    def kind_of(self, package: str) -> str | None:
        """The kind of ``package`` (stdlib, third_party, pseudo or builtin), or None."""
        surface = self._bundle.packages.get(package)
        return None if surface is None else surface.kind

    def members_of(self, package: str) -> frozenset[str]:
        """The member names listed for ``package``; empty when the package is not listed."""
        surface = self._bundle.packages.get(package)
        return frozenset() if surface is None else surface.members

    def packages_listing(self, name: str) -> tuple[str, ...]:
        """The packages whose member lists contain ``name``, sorted; empty when none does."""
        return self._listed_in.get(name, ())

    def is_listed_member(self, name: str) -> bool:
        """Whether ``name`` is a member of at least one listed package."""
        return name in self._listed_in

    def is_attribute_call(self, name: str) -> bool:
        """Whether ``name`` is a reflection call that takes an attribute name (``getattr``)."""
        return name in self._bundle.attribute_calls

    def is_reflection_method(self, base: str, name: str) -> bool:
        """Whether ``base.name`` is a reflection method that takes a property name second."""
        return name in self._bundle.reflect_objects.get(base, frozenset())

    @property
    def name_argument(self) -> int:
        """Which argument of a reflection call holds the name: 0 (first) or 1 (second)."""
        return self._bundle.name_argument

    def reflection_triggers(self) -> frozenset[str]:
        """The names that make a file's string arguments reflective.

        These are the attribute calls (``getattr``) and the bases of reflection objects
        (``Reflect``).
        """
        return self._bundle.attribute_calls | frozenset(self._bundle.reflect_objects)

    def is_dynamic_code_call(self, name: str) -> bool:
        """Whether ``name`` is a call that executes text, such as ``eval``."""
        return name in self._bundle.dynamic_code


__all__ = [
    "DATA_PACKAGE",
    "AllowlistDataError",
    "NoAllowlistError",
    "PackageSurface",
    "PublicAllowlist",
    "blank_public_specifiers",
    "blank_standard_imports",
    "imported_public_names",
    "imported_public_words",
    "is_public_header",
]
