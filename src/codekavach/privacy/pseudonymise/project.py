"""Which member calls of a payload name a function of the project itself.

Owning epic: E09. Normative layout: docs/ARCHITECTURE.md section 3.

``accounts.close(conn, id)`` calls the client's own function. ``close`` is also a public name, so
the classifier kept it while the definition further down became ``fn_7``: the model could not tell
that the two are one function. ``project_names`` reads from a slice what the project defines there,
and the classifier (``Rule.PROJECT_MEMBER``) renames such a call with its definition.

**Resolved or kept.** A call counts as the project's only when the payload holds the definition or
its stub, and what is written before the member leads to it:

* a module or class that the text imports, whose path is that of the file with the definition;
* the name of that file, when nothing in the text binds that name to something else: the import may
  be outside the slice, or name the file through an alias of the project;
* the object itself (``self``, ``this``, the receiver of a Go method), for a method.

``conn.close()`` on an object of unknown type stays as it is: a wrong link would tell the model that
a library call is the client's function, and hide a call that matters (``db.execute``).
"""

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Final

from codekavach.core.models import CodeSlice, Language, StubReason
from codekavach.parsing.imports import ImportRef, is_module_file, module_path
from codekavach.parsing.symbols import SymbolTable
from codekavach.privacy.pseudonymise.linemap import LineKind, PayloadLayout

OWN_RECEIVERS: Final = frozenset({"self", "cls", "this", "$this", "static"})
_CALLABLE: Final = frozenset({"function", "method"})
_RESOLVED: Final = frozenset({StubReason.OUT_OF_SLICE_CALLEE, StubReason.CROSS_FILE_CALLEE})
# Languages in which a file is imported as a module; in the others a name is a class or a package.
_FILE_MODULES: Final = frozenset({Language.PYTHON, Language.JAVASCRIPT, Language.TYPESCRIPT})


@dataclass(frozen=True, slots=True)
class ProjectNames:
    """The project's own functions that a payload defines, by how a call reaches them.

    ``members`` are pairs of what is written before the member and the member (``accounts``,
    ``close``), and ``functions`` holds the members alone. ``methods`` are the methods an object
    calls on itself.
    """

    members: frozenset[tuple[str, str]] = frozenset()
    methods: frozenset[str] = frozenset()
    functions: frozenset[str] = field(init=False, default=frozenset())

    def __post_init__(self) -> None:
        object.__setattr__(self, "functions", frozenset(name for _, name in self.members))


@dataclass(frozen=True, slots=True)
class _Definition:
    path: str
    name: str
    is_method: bool


def _stem(path: str) -> str:
    return path.rpartition("/")[2].split(".", 1)[0]


def _names_of_file(path: str) -> tuple[str, str]:
    """What code calls the module or the class of ``path``: ``ledger_store`` or ``LedgerStore``."""
    stem = _stem(path)
    return stem, "".join(word[:1].upper() + word[1:] for word in stem.split("_"))


def _definitions(
    slice_: CodeSlice, layout: PayloadLayout, table: SymbolTable
) -> Iterator[_Definition]:
    for stub in slice_.stubs:
        if stub.path is not None and stub.reason in _RESOLVED:
            owner, _, name = stub.symbol.rpartition(".")
            yield _Definition(stub.path, name, bool(owner))
    for symbol in table.symbols:
        if not symbol.is_definition or symbol.kind not in _CALLABLE:
            continue
        line = layout.lines[symbol.location.start_line - 1]
        if line.kind is LineKind.SEGMENT and line.path is not None:
            scope = symbol.scope_id
            in_class = scope >= 0 and table.scopes[scope].kind == "class"
            yield _Definition(line.path, symbol.name, in_class or symbol.kind == "method")


def _leads_to(ref: ImportRef, path: str, language: Language) -> bool:
    """Whether the name that ``ref`` binds is the module, class or package of the file ``path``."""
    if language is Language.GO:
        package = path.rpartition("/")[0]
        return package != "" and (ref.module == package or ref.module.endswith(f"/{package}"))
    taken = ref.imported if ref.imported not in {None, "*", "default"} else None
    module = module_path(ref.module)
    if taken is not None and language in _FILE_MODULES:
        module = f"{module}/{taken}" if module else taken  # ``from app import accounts``
    return module != "" and is_module_file(path, module)


def project_names(slice_: CodeSlice, layout: PayloadLayout, table: SymbolTable) -> ProjectNames:
    """What ``slice_`` defines and stubs, as its calls name it; ``table`` is of ``layout.text``."""
    found = tuple(_definitions(slice_, layout, table))
    language = slice_.language
    members = {
        (ref.bound, each.name)
        for ref in table.imports
        for each in _reachable(found, language)
        if ref.bound is not None and _leads_to(ref, each.path, language)
    }
    members.update(
        (written, each.name)
        for each in _reachable(found, language)
        for written in _names_of_file(each.path)
    )
    return ProjectNames(frozenset(members), frozenset(d.name for d in found if d.is_method))


def _reachable(found: Iterable[_Definition], language: Language) -> Iterator[_Definition]:
    """The definitions a module or a class gives access to: no method where a file is a module."""
    return (each for each in found if not (each.is_method and language in _FILE_MODULES))


__all__ = ["OWN_RECEIVERS", "ProjectNames", "project_names"]
