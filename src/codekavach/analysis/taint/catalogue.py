"""Binding of catalogue entries to the calls and places of a lowered function (E17-02).

Owning epic: E17. The catalogues of E16-03 say which symbols are sources, sinks and sanitisers.
This module resolves them against what the lowering saw: a call's resolved dotted symbol (through
the imports of the file), its text when nothing resolved, and the aliases of the file for places
such as ``request.args``.

Matching, from strongest to weakest:

1. *Resolved*: the call's symbol equals the entry's symbol (a source also matches any member of
   it, so ``flask.request.args`` matches ``flask.request.args.get``).
2. *Global*: an entry in ``builtins.`` or ``globalThis.`` matches the bare name (``open``).
   A class member also matches without its class, so ``sequelize.Sequelize.literal`` matches
   ``import { literal } from 'sequelize'``; an npm scope or subpath is written with dots
   (``@prisma/client`` is ``prisma.client``).
3. *Method*: an entry whose second-to-last segment is a class (``sqlite3.Cursor.execute``)
   matches a call of that method name on a receiver whose type is not known. This is the weakest
   match and the candidate says so (``taint.sink_match=method``), because ``sock.send`` and
   ``res.send`` are indistinguishable without types. For a database query the receiver may also
   be something the project itself exports (``import { db } from './db'``).

A name that goes on behind a call or an index says where an object came from and not what it is:
``sqlite3.connect("x.db").execute`` is no function of ``sqlite3``. Python and JavaScript do not say
which class the library returned, so such a call has a match of the third form for an SQL query, as
it has when the object is given a name first. For any other entry, and for one that names the
packages it needs, the object must come from the library the entry is about:
``fs.createWriteStream(p).end`` answers no request, ``lodash.chain(rows).find`` asks no database and
its ``groupBy`` is not the one of TypeORM.

A lowering that reads declared types gives the class of the receiver in the symbol, so for Java,
C#, Go and PHP most matches are of the first form. A type only a wildcard import explains is
written ``*.Statement``; it matches an entry for a class of that name unless the project defines
one itself. An entry with ``needs_type`` has no match of the third form. In Python and JavaScript
it matches an object whose origin the code shows, and for an SQL query a text that is written as
one (``origins.py``).

An entry with ``requires`` takes part only when the project imports one of those packages, and it
is tried before an entry without, because it names the library that is really in use.

Only a catalogue entry can sanitise (``docs/research/INSIGHTS.md`` section 2.2), and it sanitises
only the contexts it declares in ``covers``; the function name is never read for meaning.
"""

import re
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from codekavach.analysis.rules.pack import Catalogue, CatalogueEntry
from codekavach.analysis.taint.ir import Call, IRFunction, Place
from codekavach.analysis.taint.strings import last_segment
from codekavach.analysis.taint.vocabulary import vocabulary_of
from codekavach.core.models import Severity

if TYPE_CHECKING:
    from codekavach.analysis.taint.origins import Origins

GLOBAL_PREFIXES: Final = ("builtins.", "globalThis.")
LANGUAGE_FAMILY: Final = {"typescript": "javascript"}
UNKNOWN_SOURCE: Final = "unknown"
TYPED: Final = frozenset({"java", "csharp", "go", "php"})
"""Languages whose symbols name the class of the receiver."""
ANY_PACKAGE: Final = "*."
"""How a symbol starts when the file does not settle the package of its type."""
ANY_MEMBER: Final = "*"
"""How the symbol of a source ends that stands for the members of a class."""
LOWER_CASE_CLASSES: Final = frozenset({"cursor", "connection"})  # those of psycopg2
CAPITALISED_MODULES: Final = frozenset({"ElementTree"})  # not classes, despite their names
QUERY_KINDS: Final = frozenset({"sql", "nosql"})
"""Sink kinds matched by method name on an object that another file of the project exports."""


type _Written = frozenset[tuple[str, int]]
_LIBRARY: Final = re.compile(r"[^.(\[]+")


@dataclass(frozen=True, slots=True)
class SinkClass:
    """What a sink kind means as a weakness: CWE ids and the severity of an exploitable flow."""

    cwe: tuple[int, ...]
    severity: Severity


SINK_CLASSES: Final[dict[str, SinkClass]] = {
    "sql": SinkClass((89,), Severity.HIGH),
    "nosql": SinkClass((943,), Severity.HIGH),
    "shell": SinkClass((78,), Severity.HIGH),
    "code": SinkClass((95,), Severity.HIGH),
    "deserialise": SinkClass((502,), Severity.HIGH),
    "deserialisation": SinkClass((502,), Severity.HIGH),
    "template": SinkClass((1336,), Severity.HIGH),
    "path": SinkClass((22,), Severity.MEDIUM),
    "http": SinkClass((918,), Severity.MEDIUM),
    "url": SinkClass((918,), Severity.MEDIUM),
    "redirect": SinkClass((601,), Severity.MEDIUM),
    "xml": SinkClass((611,), Severity.MEDIUM),
    "html": SinkClass((79,), Severity.MEDIUM),
    "js": SinkClass((79,), Severity.MEDIUM),
    "ldap": SinkClass((90,), Severity.MEDIUM),
    "xpath": SinkClass((643,), Severity.MEDIUM),
    "header": SinkClass((113,), Severity.LOW),
    "log": SinkClass((117,), Severity.LOW),
}
"""Sink kind (the third segment of a sink id, else its context) to the weakness it implies. A kind
absent here, such as ``weakhash``, is not a data-flow weakness and is never reported by taint."""


@dataclass(frozen=True, slots=True)
class SinkMatch:
    """A call recognised as a sink."""

    entry: CatalogueEntry
    kind: str
    context: str | None
    arg: int | None
    exact: bool

    @property
    def weakness(self) -> SinkClass:
        """The weakness class of this sink."""
        return SINK_CLASSES[self.kind]


def sink_kind(entry: CatalogueEntry) -> str | None:
    """The kind of a sink entry: ``python.sink.sql.cursor`` is ``sql``; else its context."""
    parts = entry.id.split(".")
    if len(parts) >= 4 and parts[1] == "sink" and parts[2] in SINK_CLASSES:
        return parts[2]
    if entry.context in SINK_CLASSES:
        return entry.context
    return None


def _simple_path(pattern: str) -> str | None:
    """A pattern that is just a dotted access path (``req.query``, ``request.json()``)."""
    text = pattern.strip().removesuffix("()")
    if not text or any(char in text for char in "$(){}[]<> ,;:\"'\n") or ".." in text:
        return None
    return text


class Entries:
    """The catalogue entries of one language that apply to a project, indexed by name.

    Building it reads every entry, so the stage makes one for each language and shares it between
    the bindings of all files.
    """

    def __init__(
        self,
        catalogues: Iterable[Catalogue],
        language: str,
        packages: frozenset[str] | None = None,
    ) -> None:
        """Index ``catalogues`` for ``language``; ``packages`` are those the project imports."""
        self._packages = packages
        self.members: dict[str, list[tuple[CatalogueEntry, str]]] = {}
        self.sources: list[tuple[CatalogueEntry, str]] = []
        self.sources_by_head: dict[str, list[tuple[CatalogueEntry, str]]] = {}
        self.sinks: dict[str, list[tuple[CatalogueEntry, str, str]]] = {}
        self.sanitisers: dict[str, list[tuple[CatalogueEntry, str]]] = {}
        self.binders: dict[str, list[tuple[CatalogueEntry, str]]] = {}
        family = LANGUAGE_FAMILY.get(language, language)
        for catalogue in catalogues:
            if catalogue.language != family:
                continue
            for entry in catalogue.items():
                self._add(entry)
        for entries in self.sinks.values():
            entries.sort(key=lambda item: bool(item[0].requires) is (packages is None))

    def _add(self, entry: CatalogueEntry) -> None:
        name = entry.symbol if entry.symbol is not None else _simple_path(entry.pattern or "")
        kind = entry.kind.value if entry.kind is not None else ""
        if name is None:
            return
        packages = self._packages
        if packages is not None and entry.requires and packages.isdisjoint(entry.requires):
            return
        if kind == "source":
            self.sources.append((entry, name))
            self.members.setdefault(last_segment(name), []).append((entry, name))
            for head in dict.fromkeys((_head(name), _head(_bare(name)))):
                self.sources_by_head.setdefault(head, []).append((entry, name))
        elif kind == "sink":
            sink = sink_kind(entry)
            if sink is not None:
                self.sinks.setdefault(last_segment(name), []).append((entry, name, sink))
        elif kind == "sanitiser" and entry.binds:
            self.binders.setdefault(last_segment(name), []).append((entry, name))
        elif kind == "sanitiser":
            self.sanitisers.setdefault(last_segment(name), []).append((entry, name))


class Binding:
    """Catalogue entries of one language, ready to match calls and places."""

    def __init__(
        self,
        catalogues: tuple[Catalogue, ...] | list[Catalogue],
        aliases: tuple[tuple[str, str], ...] = (),
        language: str = "python",
        *,
        packages: frozenset[str] | None = None,
        internal: frozenset[str] = frozenset(),
        own_classes: frozenset[str] = frozenset(),
        narrowed: Callable[[IRFunction], frozenset[str]] | None = None,
        entries: Entries | None = None,
        origins: "Origins | None" = None,
    ) -> None:
        """Bind ``catalogues`` for one file.

        ``packages`` are the packages the project imports; without it no entry is left out.
        ``internal`` are the names this file imports from other files of the project.
        ``own_classes`` are the classes the project defines, and ``narrowed`` gives the places of
        a function that read a field declared as a number (``ProjectIndex.narrowed``).
        ``entries`` are the catalogues already indexed for this language and these packages.
        ``origins`` says in Python and JavaScript which library made an object.
        """
        self.typed = language in TYPED
        self.language = language
        self.own_classes = own_classes
        self.narrowed = narrowed
        self.words = vocabulary_of(language)
        self.internal = internal
        self.aliases = dict(aliases)
        known = entries if entries is not None else Entries(catalogues, language, packages)
        self._members = known.members
        self._sources_by_head = known.sources_by_head
        self.sources = known.sources
        self.sinks = known.sinks
        self.sanitisers = known.sanitisers
        self.binders = known.binders
        self.origins = None if self.typed else origins
        # answers by name: the passes over a loop ask for the same few names again and again
        self._place_sources: dict[tuple[str, str], CatalogueEntry | None] = {}
        self._call_sources: dict[tuple[str | None, str], CatalogueEntry | None] = {}
        self._call_sinks: dict[
            tuple[str | None, str, bool, str | None, _Written], tuple[SinkMatch, ...]
        ] = {}

    # --- places and calls --------------------------------------------------------------------

    def qualified(self, place: Place) -> str:
        """The place text with its base replaced by what the file imported under that name."""
        target = self.aliases.get(place.base)
        return (target if target is not None else place.base) + "".join(place.steps)

    def source_for_place(self, place: Place) -> CatalogueEntry | None:
        """The source entry a read of ``place`` matches, if any."""
        key = (place.base, place.text)
        if key not in self._place_sources:
            self._place_sources[key] = self._place_source(place)
        return self._place_sources[key]

    def _place_source(self, place: Place) -> CatalogueEntry | None:
        qualified = self.qualified(place)
        for entry, name in self._sources_by_head.get(_head(qualified), ()):
            if _within(qualified, name) or _within(place.text, name):
                return entry
        for entry, name in self._sources_by_head.get(place.base, ()):
            if _within(place.text, name):
                return entry
        return None

    def source_for_member(self, held: str, steps: tuple[str, ...]) -> CatalogueEntry | None:
        """The source a member of a library object is: ``URL`` of a ``net/http.Request``."""
        if not steps or not steps[0].startswith("."):
            return None
        key = (held, "".join(steps))
        if key not in self._place_sources:
            member = steps[0][1:]
            named = [(e, name, held + steps[0]) for e, name in self._members.get(member, ())]
            named += [  # ``$request->name``: every member but a few is what the client sent
                (e, name, f"{held}.{ANY_MEMBER}")
                for e, name in self._members.get(ANY_MEMBER, ())
                if member not in e.skip_keys
            ]
            self._place_sources[key] = next(
                (entry for entry, name, text in named if self._names(name, text)), None
            )
        return self._place_sources[key]

    def _names(self, name: str, symbol: str) -> bool:
        """Whether the qualified ``symbol`` of a typed language is the entry ``name``."""
        if not symbol.startswith(ANY_PACKAGE):
            return _dotted(symbol) == name
        wanted = symbol.removeprefix(ANY_PACKAGE)
        if wanted.partition(".")[0] in self.own_classes:
            return False
        return name == wanted or name.endswith(f".{wanted}")

    def source_for_call(self, call: Call) -> CatalogueEntry | None:
        """The source entry a call of ``call.callee`` matches, if any."""
        key = (call.callee.symbol, call.callee.text)
        if key not in self._call_sources:
            self._call_sources[key] = self._call_source(call)
        return self._call_sources[key]

    def _call_source(self, call: Call) -> CatalogueEntry | None:
        callee = call.callee
        text = callee.text.removeprefix("new ")
        if self.typed and callee.symbol is not None:
            for entry, name in self._members.get(last_segment(callee.symbol), ()):
                if self._names(name, callee.symbol):
                    return entry
            return None
        head = _head(callee.symbol if callee.symbol is not None else text)
        for entry, name in self._sources_by_head.get(head, ()):
            if callee.symbol is not None:
                if _within(callee.symbol, name):
                    return entry
            elif _within(text, name) or _global(name, text) or _within(text, _bare(name)):
                return entry
        return None

    def sinks_for(self, call: Call) -> tuple[SinkMatch, ...]:
        """The sinks the call matches: for each kind the first resolved entry, else the first."""
        made, written = self._origin_of(call), self._written_as(call)
        key = (call.callee.symbol, call.callee.text, call.receiver is not None, made, written)
        if key not in self._call_sinks:
            self._call_sinks[key] = self._sinks_for(call, made, written)
        return self._call_sinks[key]

    def _asks_for_origin(self, call: Call) -> bool:
        """Whether a sink of this method name matches only an object whose origin is known."""
        if self.origins is None or call.receiver is None:
            return False
        return any(e.needs_type for e, _, _ in self.sinks.get(last_segment(call.callee.text), ()))

    def _origin_of(self, call: Call) -> str | None:
        """What made the object of ``call``, when a catalogue entry depends on it."""
        if self.origins is None or not self._asks_for_origin(call):
            return None
        return self.origins.of(call)

    def _written_as(self, call: Call) -> _Written:
        if self.origins is None or not self._asks_for_origin(call):
            return frozenset()
        return self.origins.written_as(call)

    def origins_in(self, functions: Iterable[IRFunction]) -> tuple[str, ...]:
        """The origins the matches in ``functions`` depend on, which other files can change."""
        found = (
            (call.location, self._origin_of(call))
            for function in functions
            for block in function.blocks
            for call in block.stmts
            if isinstance(call, Call)
        )
        return tuple(f"{at.start_line}:{at.start_col}={made}" for at, made in found if made)

    def _sinks_for(self, call: Call, made: str | None, written: _Written) -> tuple[SinkMatch, ...]:
        symbol = self._symbol_of(call)
        text = call.callee.text.removeprefix("new ")
        found: dict[str, SinkMatch] = {}
        listed = self._by_name(self.sinks, symbol, text)
        if symbol is not None:  # ``requests.get`` before the ``get`` of a ``requests.Session``
            listed.sort(key=lambda item: item[1] != _dotted(symbol))
        for entry, name, kind in listed:
            known = found.get(kind)
            if known is not None and known.exact:
                continue
            exact = self._call_matches(name, symbol, text, call.receiver is not None)
            if entry.needs_type and self.origins is not None and not exact:
                exact = _by_origin(entry, name, kind, made, written)
                if exact is not None and (exact or known is None):
                    found[kind] = SinkMatch(entry, kind, entry.context, entry.arg, exact)
                continue
            if exact is False and entry.needs_type:
                continue
            by_name = not self.typed and (
                (kind in QUERY_KINDS and _head(text) in self.internal)
                or (
                    _on_a_result(symbol)
                    and ((kind == "sql" and not entry.requires) or _of_library(symbol, entry))
                )
            )
            if exact is None and by_name:
                exact = self._call_matches(name, None, text, call.receiver is not None)
            if exact or (exact is not None and known is None):
                found[kind] = SinkMatch(entry, kind, entry.context, entry.arg, exact)
        return tuple(found.values())

    def sink_for(self, call: Call) -> SinkMatch | None:
        """The first sink the call matches, if any."""
        found = self.sinks_for(call)
        return found[0] if found else None

    def binder_for(self, call: Call) -> CatalogueEntry | None:
        """The method the call is, if it hands arguments to the driver as bound values.

        A method of a class matches by name, unless the call resolves to another library: the
        ``escape`` of a database connection is not the one of ``validator``.
        """
        if call.receiver is None:
            return None
        text = call.callee.text
        symbol = None if _head(text) in self.internal else call.callee.symbol
        made = not self.typed and _on_a_result(symbol)
        for entry, name in self.binders.get(last_segment(text), ()):
            known = None if made and _of_library(symbol, entry) else symbol
            exact = self._call_matches(name, known, text, has_receiver=True)
            if exact or (exact is False and not entry.needs_type):
                return entry
        return None

    def sanitiser_for(self, call: Call) -> CatalogueEntry | None:
        """The sanitiser entry the call matches, if any (resolved and global matches only)."""
        symbol = self._symbol_of(call)
        text = call.callee.text.removeprefix("new ")
        for entry, name in self._by_name(self.sanitisers, symbol, text):
            if self._call_matches(name, symbol, text, call.receiver is not None) is True:
                return entry
        if self.typed and symbol is not None:  # an entry for every method of a class
            whole = f"{symbol.rpartition('.')[0]}.{ANY_MEMBER}"
            for entry, name in self.sanitisers.get(ANY_MEMBER, ()):
                if self._names(name, whole):
                    return entry
        return None

    def names_one_of(self, call: Call, names: Collection[str]) -> bool:
        """Whether ``call`` runs one of the library functions ``names`` of a typed language."""
        symbol = self._symbol_of(call) or call.callee.text.removeprefix("new ")
        if not symbol.startswith(ANY_PACKAGE):
            return _dotted(symbol) in names
        return any(self._names(name, symbol) for name in names)

    def _symbol_of(self, call: Call) -> str | None:
        """The resolved symbol of the callee; ``new Name()`` is resolved through the imports."""
        callee = call.callee
        if callee.symbol is not None or not callee.text.startswith("new "):
            return callee.symbol
        name = callee.text.removeprefix("new ")
        target = self.aliases.get(_head(name))
        return None if target is None else target + name[len(_head(name)) :]

    @staticmethod
    def _by_name[T](index: dict[str, list[T]], symbol: str | None, text: str) -> list[T]:
        """Entries indexed under the last segment of the resolved symbol or of the text."""
        names = dict.fromkeys(
            (last_segment(symbol) if symbol is not None else last_segment(text), last_segment(text))
        )
        return [item for name in names for item in index.get(name, ())]

    def _call_matches(
        self, name: str, symbol: str | None, text: str, has_receiver: bool
    ) -> bool | None:
        """True for a resolved or global match, False for a method-name match, None for none."""
        parts = name.split(".")
        owner = parts[-2] if len(parts) >= (2 if self.typed else 3) else ""
        class_method = owner in LOWER_CASE_CLASSES or (
            owner.lstrip("_")[:1].isupper() and owner not in CAPITALISED_MODULES
        )
        if symbol is not None and self.typed:
            return True if self._names(name, symbol) else None
        if symbol is not None:
            resolved = _dotted(symbol)
            without_class = ".".join((*parts[:-2], parts[-1])) if class_method else name
            return True if resolved in {name, without_class} else None
        if _global(name, text):
            return True
        if class_method and has_receiver and last_segment(text) == parts[-1]:
            return False
        return None


def _by_origin(
    entry: CatalogueEntry, name: str, kind: str, made: str | None, written: _Written
) -> bool | None:
    """How an entry with ``needs_type`` matches an object that ``made`` returned."""
    if made is not None and _made_so(_dotted(made), (name.rpartition(".")[0], *entry.made_by)):
        return True
    return False if made is None and (kind, entry.arg) in written else None


def _made_so(made: str, names: tuple[str, ...]) -> bool:
    """Whether ``made`` is one of ``names``, of which ``pymongo.MongoClient.*`` is a whole tree."""
    return any(
        made.startswith(name[:-1]) if name.endswith(ANY_MEMBER) else made == name for name in names
    )


def _head(text: str) -> str:
    """The first segment of a dotted or indexed name."""
    for index, char in enumerate(text):
        if char in ".[":
            return text[:index]
    return text


def _dotted(symbol: str) -> str:
    """A resolved symbol with an npm scope or subpath written with dots."""
    if symbol.startswith(".") or "/" not in symbol:
        return symbol
    return symbol.removeprefix("@").replace("/", ".")


def _on_a_result(symbol: str | None) -> bool:
    """Whether a resolved name goes on behind a call or an index: ``pg.Client().query``."""
    return symbol is not None and ("(" in symbol or "[" in symbol)


def _of_library(symbol: str | None, entry: CatalogueEntry) -> bool:
    """Whether the object behind ``symbol`` comes from the library ``entry`` is about."""
    named = (entry.symbol or "", *entry.requires)
    library = _LIBRARY.match(_dotted(symbol or ""))
    return library is not None and library[0] in {_head(_dotted(name)) for name in named}


def _within(text: str, name: str) -> bool:
    """Whether ``text`` is ``name`` or a member or element of it."""
    return text == name or text.startswith((name + ".", name + "["))


def _global(name: str, text: str) -> bool:
    """Whether ``name`` is ``builtins.X`` or ``globalThis.X`` and ``text`` is the bare ``X``."""
    return any(name == prefix + text for prefix in GLOBAL_PREFIXES)


def _bare(name: str) -> str:
    """A catalogue name without a ``builtins.`` or ``globalThis.`` prefix."""
    for prefix in GLOBAL_PREFIXES:
        if name.startswith(prefix):
            return name[len(prefix) :]
    return name
