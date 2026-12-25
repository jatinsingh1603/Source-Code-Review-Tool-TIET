"""Rule packs: the manifest, the catalogues and the loaded pack with its checksum (E16-01).

Owning epic: E16. Layout under a licence directory (``rules/mit/`` is bundled; any other top-level
directory is user-installed and never shipped)::

    rules/<licence>/packs/<pack-id>/pack.yaml
    rules/<licence>/packs/<pack-id>/<class>/<rule-id>.yaml
    rules/<licence>/catalogues/<language>/<framework>.yaml

The checksum is the SHA-256 of the canonical JSON of the rules sorted by id, so it is the same on
every operating system and for any file order or line ending.
"""

import re
from enum import StrEnum
from typing import ClassVar, Final, Literal, Self

from pydantic import Field, model_validator

from codekavach.analysis.rules.dsl import RULE_ID_PATTERN, SEMVER_PATTERN, RuleDef, _RuleModel
from codekavach.core.models.canonical import canonical_json, sha256_hex

PACK_ID_PATTERN = r"^[a-z][a-z0-9-]{0,63}$"


class CatalogueKind(StrEnum):
    """What a catalogue entry describes."""

    ENTRY_POINT = "entry_point"
    SOURCE = "source"
    SINK = "sink"
    SANITISER = "sanitiser"
    GUARD = "guard"
    PRINCIPAL = "principal"


GUARD_TYPES: Final = ("identity", "role", "signature", "open")
"""What a catalogued guard asks for: a known caller, a role or permission, a signed request, or
nothing at all, which says that the route is meant to be open."""


CONTEXTS: Final = (
    "html",
    "html_attr",
    "js",
    "css",
    "url",
    "sql",
    "nosql",
    "shell",
    "path",
    "ldap",
    "xpath",
    "xml",
    "header",
    "log",
    "template",
    "deserialisation",
)
_SYMBOL: Final = re.compile(r"^[A-Za-z_][A-Za-z0-9_$-]*(\.[A-Za-z_$][A-Za-z0-9_$-]*)*$")


class EntrySeeds(_RuleModel):
    """Which parameters of an entry point hold outside data when the framework calls it.

    ``params``: ``none``; ``path``, those the route text names; ``first``, the request object;
    ``after_first``, those after the request object; ``all``, every one the framework does not
    fill itself. ``skip_types`` and ``skip_defaults`` name the annotations and default calls that
    mark a parameter the framework fills. A type in ``skip_types`` may hold ``*`` for any text, and
    one that starts with ``!`` is an exception (``I[A-Z]*`` and ``!IFormFile``). ``converts`` says
    that the framework converts a value to its annotated type before the call, so an ``int``
    parameter holds a number. ``decorators`` are the decorators under which a parameter still holds
    outside data, such as ``Valid``: when any are listed, a parameter with another one
    (``@AuthenticationPrincipal user``) is the framework's. With ``scalars`` a parameter whose type
    is a class is the framework's too: it injects services and database records, and only text,
    numbers and arrays come from the route.

    ``object`` is the name the source entries use for the request object (``request``, ``req``,
    ``ctx``), so that a handler may call it something else. It is the first parameter, or the one
    whose annotation is in ``object_types``. ``object_skip`` names its members that the server
    fills, such as ``app``. ``attributes`` names attributes of ``self`` that hold outside data in a
    method, such as the ``kwargs`` of a Django view.
    """

    params: Literal["none", "path", "first", "after_first", "all"] = "none"
    type: str = Field(default="http_param", max_length=32)
    skip_types: tuple[str, ...] = Field(default=(), max_length=64)
    skip_defaults: tuple[str, ...] = Field(default=(), max_length=64)
    decorators: tuple[str, ...] = Field(default=(), max_length=64)
    scalars: bool = False
    converts: bool = False
    object: str = Field(default="", max_length=64)
    object_types: tuple[str, ...] = Field(default=(), max_length=16)
    object_skip: tuple[str, ...] = Field(default=(), max_length=32)
    attributes: tuple[str, ...] = Field(default=(), max_length=8)


class CatalogueEntry(_RuleModel):
    """One entry point, source, sink or sanitiser, referred to by id from rules and taint specs.

    An entry names code either by ``symbol`` (a fully qualified dotted name, matched against the
    imports of the file) or by a ``pattern`` (a rule pattern). ``context`` is the output context
    of a sink and ``covers`` the contexts a sanitiser is adequate for; both draw on ``CONTEXTS``.
    ``kind`` is taken from the section of the catalogue file the entry is listed in.

    ``names`` limits a metavariable of an entry-point pattern to the listed names and ``requires``
    limits an entry to projects that import one of the listed packages. The taint engine reads both,
    and ``seeds`` for the parameters of an entry point; a source that is a decorated parameter may
    give ``seeds.object`` too.

    A sink may say more exactly where its dangerous text is: ``kwargs`` names keyword arguments,
    ``keys`` the only keys of an object argument that count (``{text: ..., values: ...}``) and
    ``skip_keys`` the keys below which nothing counts. ``text_keys`` are keys whose value is code
    (``$where``), so being text does not make it harmless. With ``text_only`` an object literal is
    harmless as a whole, because the library binds its values, and only text is dangerous
    (``where("a = " + x)`` and not ``where({a: x})``). A sanitiser with ``binds`` is a method
    that passes its arguments, not its receiver, to the driver as bound values; with ``arg``, only
    that argument. The
    ``covers`` of a source are the contexts in which the value is harmless as it arrives. The symbol
    of a source may end in ``.*``: every member of an object of that class but the ``skip_keys``
    (``$request->name`` of Laravel). That of a sanitiser may too: every method of the class, such as
    one that gives rows of the database.

    A sanitiser with ``quotes`` only escapes quotation marks, so what it returns is harmless
    between quotes and nowhere else: ``id = '$id'`` and not ``id = $id``.

    An entry whose last but one segment is a class also matches a call of that method on an object
    whose type is not known. With ``needs_type`` it does not, which suits a static method
    (``Files.delete``) and a method name that many classes have. Python and JavaScript do not
    declare the class of an object, so there such an entry matches an object that the code shows to
    be made by the class, or by one of the library functions in ``made_by`` (``sqlite.open``). An
    entry for an SQL query also matches when its argument is written as one
    (``"SELECT a FROM t WHERE ..."``), and one for a document database when it is an object. A name
    in ``made_by`` that ends in ``.*`` stands for all that is reached from such an object
    (``pymongo.MongoClient.*`` for ``client.shop.orders``).

    With ``receiver`` the object of the call is dangerous and not an argument, as in
    ``path.read_text()``. ``unless`` lists arguments that make the call harmless, by name or by
    index: ``{Loader: [SafeLoader]}`` for ``yaml.load(text, Loader=yaml.SafeLoader)``.

    A guard is a decorator, dependency, middleware, base class or call of a library that turns a
    request away; its ``type`` is one of ``GUARD_TYPES``. A principal is where a framework keeps who
    is calling: ``req.user``, with the ``seeds.object`` name of the request, or an imported name
    such as ``flask_login.current_user``.
    """

    id: str = Field(pattern=RULE_ID_PATTERN, max_length=128)
    kind: CatalogueKind | None = None
    type: str = Field(default="", max_length=32)
    symbol: str | None = Field(default=None, max_length=256)
    pattern: str | None = Field(default=None, max_length=4000)
    arg: int | None = Field(default=None, ge=0, le=32)
    context: str | None = Field(default=None, max_length=32)
    covers: tuple[str, ...] = Field(default=(), max_length=len(CONTEXTS))
    names: dict[str, tuple[str, ...]] = Field(default_factory=dict, max_length=8)
    requires: tuple[str, ...] = Field(default=(), max_length=32)
    seeds: EntrySeeds | None = None
    kwargs: tuple[str, ...] = Field(default=(), max_length=16)
    keys: tuple[str, ...] = Field(default=(), max_length=16)
    skip_keys: tuple[str, ...] = Field(default=(), max_length=16)
    text_keys: tuple[str, ...] = Field(default=(), max_length=16)
    text_only: bool = False
    binds: bool = False
    needs_type: bool = False
    made_by: tuple[str, ...] = Field(default=(), max_length=16)
    receiver: bool = False
    unless: dict[str, tuple[str, ...]] = Field(default_factory=dict, max_length=8)
    quotes: bool = False
    description: str = Field(default="", max_length=500)

    @model_validator(mode="after")
    def _check(self) -> Self:
        if (self.symbol is None) == (self.pattern is None):
            raise ValueError("an entry names its code with exactly one of symbol and pattern")
        name = self.symbol
        if name is not None and self.kind in {None, "source", "sanitiser"}:
            name = name.removesuffix(".*")  # every member of a class but those of ``skip_keys``
        if name is not None and not _SYMBOL.fullmatch(name):
            raise ValueError("a symbol is a dotted name such as os.path.join")
        if self.context is not None and self.context not in CONTEXTS:
            raise ValueError("context is outside the closed vocabulary")
        if any(not _SYMBOL.fullmatch(item.removesuffix(".*")) for item in self.made_by):
            raise ValueError("made_by lists dotted names such as sqlite.open")
        if self.made_by and not self.needs_type:
            raise ValueError("made_by says which objects an entry with needs_type is about")
        if any(item not in CONTEXTS for item in self.covers):
            raise ValueError("covers names a context outside the closed vocabulary")
        if self.kind is CatalogueKind.GUARD and self.type not in GUARD_TYPES:
            raise ValueError("the type of a guard is outside the closed vocabulary")
        return self


class Catalogue(_RuleModel):
    """A ``catalogues/<language>/<framework>.yaml`` file.

    Entries are listed under ``entry_points``, ``sources``, ``sinks``, ``sanitisers``, ``guards``
    and ``principals``; the older flat ``entries`` list with an explicit ``kind`` is accepted too.
    :meth:`items` returns every entry with its ``kind`` filled in.
    """

    id: str | None = Field(default=None, pattern=RULE_ID_PATTERN, max_length=128)
    language: str = Field(max_length=32)
    framework: str = Field(max_length=64)
    documentation: tuple[str, ...] = Field(default=(), max_length=64)
    entry_points: tuple[CatalogueEntry, ...] = Field(default=(), max_length=500)
    sources: tuple[CatalogueEntry, ...] = Field(default=(), max_length=1000)
    sinks: tuple[CatalogueEntry, ...] = Field(default=(), max_length=1000)
    sanitisers: tuple[CatalogueEntry, ...] = Field(default=(), max_length=1000)
    guards: tuple[CatalogueEntry, ...] = Field(default=(), max_length=500)
    principals: tuple[CatalogueEntry, ...] = Field(default=(), max_length=500)
    entries: tuple[CatalogueEntry, ...] = Field(default=(), max_length=2000)

    @model_validator(mode="after")
    def _check_symbols(self) -> Self:
        for entry in (*self.entry_points, *self.sinks):
            if entry.symbol is not None and entry.symbol.endswith(".*"):
                raise ValueError("only a source or a sanitiser may name every member of a class")
        return self

    @model_validator(mode="after")
    def _check_guards(self) -> Self:
        if any(entry.type not in GUARD_TYPES for entry in self.guards):
            raise ValueError("the type of a guard is outside the closed vocabulary")
        return self

    def items(self) -> tuple[CatalogueEntry, ...]:
        """Every entry, with ``kind`` taken from its section when the entry gives none."""
        sections = (
            (self.entry_points, CatalogueKind.ENTRY_POINT),
            (self.sources, CatalogueKind.SOURCE),
            (self.sinks, CatalogueKind.SINK),
            (self.sanitisers, CatalogueKind.SANITISER),
            (self.guards, CatalogueKind.GUARD),
            (self.principals, CatalogueKind.PRINCIPAL),
            (self.entries, None),
        )
        return tuple(
            entry if kind is None else entry.model_copy(update={"kind": kind})
            for entries, kind in sections
            for entry in entries
        )


class PackManifest(_RuleModel):
    """The ``pack.yaml`` file of a pack."""

    id: str = Field(pattern=PACK_ID_PATTERN)
    version: str = Field(pattern=SEMVER_PATTERN)
    licence: str = Field(min_length=1, max_length=64)
    description: str = Field(default="", max_length=500)
    languages: tuple[str, ...] = Field(default=(), max_length=32)


class RulePack(_RuleModel):
    """A loaded pack: manifest facts, its rules, the catalogues of its licence directory."""

    SCHEMA_NOTE: ClassVar[str] = "checksum covers the rules only"

    id: str
    version: str
    licence: str
    description: str = ""
    languages: tuple[str, ...] = ()
    rules: tuple[RuleDef, ...] = ()
    catalogues: tuple[Catalogue, ...] = ()
    checksum: str = Field(pattern=r"^[0-9a-f]{64}$")


def pack_checksum(rules: tuple[RuleDef, ...] | list[RuleDef]) -> str:
    """SHA-256 over the canonical JSON of the rules sorted by id."""
    ordered = sorted(rules, key=lambda rule: rule.id)
    return sha256_hex(canonical_json([rule.model_dump(mode="json") for rule in ordered]))


def catalogue_ids(catalogues: tuple[Catalogue, ...] | list[Catalogue]) -> frozenset[str]:
    """Every entry id of the catalogues."""
    return frozenset(entry.id for catalogue in catalogues for entry in catalogue.items())


def public_names(catalogues: tuple[Catalogue, ...] | list[Catalogue]) -> tuple[str, ...]:
    """Every ``symbol`` of every source, sink and sanitiser, sorted and without duplicates.

    These are the names the pseudonymiser's public allow-list keeps in clear (ARCHITECTURE
    section 6.2 step 4), so that sources, sinks and sanitisers stay recognisable in a sanitised
    payload. An operator who adds a private catalogue adds the same names through
    ``privacy.public_allowlist_extra``. An entry for all members of a class gives the class alone.
    """
    wanted = {CatalogueKind.SOURCE, CatalogueKind.SINK, CatalogueKind.SANITISER}
    return tuple(
        sorted(
            {
                entry.symbol.removesuffix(".*")
                for catalogue in catalogues
                for entry in catalogue.items()
                if entry.symbol is not None and entry.kind in wanted
            }
        )
    )
