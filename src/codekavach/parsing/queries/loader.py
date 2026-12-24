"""Tree-sitter query loading and compilation caching (E07-01).

Owning epic: E07.

Queries are data files (``.scm``), not string literals, so a contributor can run one through the
tree-sitter playground directly, and a grammar bump produces a compile error in a named file
rather than a silent change in matching behaviour. ``load_query`` compiles each query once per
``(language, name, grammar_version)`` and caches the result: compiling the same query again for
every file of a scan would be wasted work, and keying on the grammar version means a pinned-grammar
bump (E07-01's own drift test) gets a fresh compile instead of a stale cached one.

A file parsed with the JSX dialect of its grammar (``.tsx``, see ``parsing.loader``) runs its
language's queries compiled against that dialect, plus the extra patterns of the dialect's own
directory (``tsx/``) for the nodes only the dialect has.
"""

import importlib.resources
from collections.abc import Mapping, Sequence
from threading import Lock

from tree_sitter import Query as TSQuery
from tree_sitter import QueryError as _TreeSitterQueryError

from codekavach.core.models import Language
from codekavach.parsing.loader import TSX_GRAMMAR, grammar_version, load_language

QUERIES_PACKAGE = "codekavach.parsing.queries"


class QueryError(Exception):
    """A ``.scm`` query file did not compile against its pinned grammar."""

    def __init__(self, language: Language, name: str, version: str, reason: str) -> None:
        self.language = language
        self.name = name
        self.version = version
        self.reason = reason
        super().__init__(
            f"query {name!r} for {language.value!r} does not compile against grammar "
            f"{version!r}: {reason}"
        )


class QueryNotFoundError(FileNotFoundError):
    """No ``<name>.scm`` file exists for ``language``."""

    def __init__(self, language: Language, name: str) -> None:
        self.language = language
        self.name = name
        super().__init__(f"no query file {name!r} for language {language.value!r}")


_lock = Lock()
_cache: dict[tuple[Language, str, str, bool], TSQuery] = {}
_combined_cache: dict[tuple[Language, tuple[str, ...], str, bool], TSQuery] = {}
_kind_cache: dict[tuple[Language, tuple[tuple[str, frozenset[str]], ...], str, bool], TSQuery] = {}


def _read_query_source(language: Language, name: str, *, jsx: bool = False) -> str:
    resource = importlib.resources.files(QUERIES_PACKAGE).joinpath(language.value, f"{name}.scm")
    try:
        source = resource.read_text(encoding="utf-8")
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
        raise QueryNotFoundError(language, name) from None
    if jsx and language is Language.TYPESCRIPT:
        extra = importlib.resources.files(QUERIES_PACKAGE).joinpath(TSX_GRAMMAR, f"{name}.scm")
        if extra.is_file():
            source = f"{source}\n{extra.read_text(encoding='utf-8')}"
    return source


def load_query(language: Language, name: str, *, jsx: bool = False) -> TSQuery:
    """Return the compiled, cached query ``name`` of ``language`` (``jsx``: its JSX dialect).

    Raises:
        QueryNotFoundError: no ``<name>.scm`` file exists for ``language``.
        QueryError: the file does not compile against the pinned grammar.
    """
    version = grammar_version(language)
    jsx = jsx and language is Language.TYPESCRIPT
    key = (language, name, version, jsx)
    with _lock:
        cached = _cache.get(key)
        if cached is not None:
            return cached
        source = _read_query_source(language, name, jsx=jsx)
        grammar = load_language(language, jsx=jsx)
        try:
            query = TSQuery(grammar, source)
        except _TreeSitterQueryError as error:
            raise QueryError(language, name, version, str(error)) from error
        _cache[key] = query
        return query


def load_kind_query(
    language: Language, groups: Mapping[str, frozenset[str]], *, jsx: bool = False
) -> TSQuery:
    """One compiled, cached query that captures the named nodes of each group of node kinds.

    ``groups`` maps a capture name to the kinds it stands for. A kind that the grammar does not
    have is left out. Finding nodes this way costs a fraction of visiting every node of the tree
    from Python, and one query for several groups costs little more than one for a single group.
    """
    version = grammar_version(language)
    jsx = jsx and language is Language.TYPESCRIPT
    key = (language, tuple(sorted(groups.items())), version, jsx)
    with _lock:
        cached = _kind_cache.get(key)
        if cached is not None:
            return cached
        grammar = load_language(language, jsx=jsx)
        known = {
            grammar.node_kind_for_id(number)
            for number in range(grammar.node_kind_count)
            if grammar.node_kind_is_named(number) and grammar.node_kind_is_visible(number)
        }
        patterns = [
            f"({kind}) @{name}" for name, kinds in groups.items() for kind in sorted(kinds & known)
        ]
        query = TSQuery(grammar, "\n".join(patterns))
        _kind_cache[key] = query
        return query


def load_combined_query(language: Language, names: Sequence[str], *, jsx: bool = False) -> TSQuery:
    """One compiled query of every ``<name>.scm`` of ``names`` that exists for ``language``.

    Each query file stays small, separately readable and separately compile-checked
    (``load_query`` on any one of them still reports its own errors precisely), but extraction
    needs their captures together, and a ``QueryCursor.captures`` call has a real fixed cost of
    its own: running it once per file instead of once per kind is why this exists. A name with
    no file for ``language`` (``"docstrings"`` has one only for Python) is silently left out,
    not an error, because the caller is asking for whichever of these kinds this language has.

    Raises:
        QueryError: a file that does exist does not compile against the pinned grammar.
    """
    version = grammar_version(language)
    jsx = jsx and language is Language.TYPESCRIPT
    key = (language, tuple(names), version, jsx)
    with _lock:
        cached = _combined_cache.get(key)
        if cached is not None:
            return cached
        sources = []
        for name in names:
            try:
                sources.append(_read_query_source(language, name, jsx=jsx))
            except QueryNotFoundError:
                continue
        grammar = load_language(language, jsx=jsx)
        try:
            query = TSQuery(grammar, "\n".join(sources))
        except _TreeSitterQueryError as error:
            raise QueryError(language, "+".join(names), version, str(error)) from error
        _combined_cache[key] = query
        return query
