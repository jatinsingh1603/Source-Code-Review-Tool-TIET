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

An entry with ``requires`` takes part only when the project imports one of those packages, and it
is tried before an entry without, because it names the library that is really in use.

Only a catalogue entry can sanitise (``docs/research/INSIGHTS.md`` section 2.2), and it sanitises
only the contexts it declares in ``covers``; the function name is never read for meaning.
"""

from dataclasses import dataclass
from typing import Final

from codekavach.analysis.rules.pack import Catalogue, CatalogueEntry
from codekavach.analysis.taint.ir import Call, Place
from codekavach.analysis.taint.strings import last_segment
from codekavach.core.models import Severity

GLOBAL_PREFIXES: Final = ("builtins.", "globalThis.")
LANGUAGE_FAMILY: Final = {"typescript": "javascript"}
UNKNOWN_SOURCE: Final = "unknown"
CAPITALISED_MODULES: Final = frozenset({"ElementTree"})  # not classes, despite their names
QUERY_KINDS: Final = frozenset({"sql", "nosql"})
"""Sink kinds matched by method name on an object that another file of the project exports."""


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
    ) -> None:
        """Bind ``catalogues`` for one file.

        ``packages`` are the packages the project imports; without it no entry is left out.
        ``internal`` are the names this file imports from other files of the project.
        """
        family = LANGUAGE_FAMILY.get(language, language)
        self.internal = internal
        self._packages = packages
        self.aliases = dict(aliases)
        self.sources: list[tuple[CatalogueEntry, str]] = []
        self._sources_by_head: dict[str, list[tuple[CatalogueEntry, str]]] = {}
        self.sinks: dict[str, list[tuple[CatalogueEntry, str, str]]] = {}
        self.sanitisers: dict[str, list[tuple[CatalogueEntry, str]]] = {}
        self.binders: dict[str, list[tuple[CatalogueEntry, str]]] = {}
        # answers by name: the passes over a loop ask for the same few names again and again
        self._place_sources: dict[tuple[str, str], CatalogueEntry | None] = {}
        self._call_sources: dict[tuple[str | None, str], CatalogueEntry | None] = {}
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
            for head in dict.fromkeys((_head(name), _head(_bare(name)))):
                self._sources_by_head.setdefault(head, []).append((entry, name))
        elif kind == "sink":
            sink = sink_kind(entry)
            if sink is not None:
                self.sinks.setdefault(last_segment(name), []).append((entry, name, sink))
        elif kind == "sanitiser" and entry.binds:
            self.binders.setdefault(last_segment(name), []).append((entry, name))
        elif kind == "sanitiser":
            self.sanitisers.setdefault(last_segment(name), []).append((entry, name))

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

    def source_for_call(self, call: Call) -> CatalogueEntry | None:
        """The source entry a call of ``call.callee`` matches, if any."""
        key = (call.callee.symbol, call.callee.text)
        if key not in self._call_sources:
            self._call_sources[key] = self._call_source(call)
        return self._call_sources[key]

    def _call_source(self, call: Call) -> CatalogueEntry | None:
        callee = call.callee
        text = callee.text.removeprefix("new ")
        head = _head(callee.symbol if callee.symbol is not None else text)
        for entry, name in self._sources_by_head.get(head, ()):
            if callee.symbol is not None:
                if _within(callee.symbol, name):
                    return entry
            elif _within(text, name) or _global(name, text) or _within(text, _bare(name)):
                return entry
        return None

    def sinks_for(self, call: Call) -> list[SinkMatch]:
        """The sinks the call matches: for each kind the first resolved entry, else the first."""
        symbol = self._symbol_of(call)
        text = call.callee.text.removeprefix("new ")
        found: dict[str, SinkMatch] = {}
        for entry, name, kind in self._by_name(self.sinks, symbol, text):
            known = found.get(kind)
            if known is not None and known.exact:
                continue
            exact = self._call_matches(name, symbol, text, call.receiver is not None)
            if exact is None and kind in QUERY_KINDS and _head(text) in self.internal:
                exact = self._call_matches(name, None, text, call.receiver is not None)
            if exact or (exact is not None and known is None):
                found[kind] = SinkMatch(entry, kind, entry.context, entry.arg, exact)
        return list(found.values())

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
        for entry, name in self.binders.get(last_segment(text), ()):
            if self._call_matches(name, symbol, text, has_receiver=True) is not None:
                return entry
        return None

    def sanitiser_for(self, call: Call) -> CatalogueEntry | None:
        """The sanitiser entry the call matches, if any (resolved and global matches only)."""
        symbol = self._symbol_of(call)
        text = call.callee.text.removeprefix("new ")
        for entry, name in self._by_name(self.sanitisers, symbol, text):
            if self._call_matches(name, symbol, text, call.receiver is not None) is True:
                return entry
        return None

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

    @staticmethod
    def _call_matches(name: str, symbol: str | None, text: str, has_receiver: bool) -> bool | None:
        """True for a resolved or global match, False for a method-name match, None for none."""
        parts = name.split(".")
        owner = parts[-2] if len(parts) >= 3 else ""
        class_method = owner[:1].isupper() and owner not in CAPITALISED_MODULES
        if symbol is not None:
            resolved = _dotted(symbol)
            without_class = ".".join((*parts[:-2], parts[-1])) if class_method else name
            return True if resolved in {name, without_class} else None
        if _global(name, text):
            return True
        if class_method and has_receiver and last_segment(text) == parts[-1]:
            return False
        return None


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
