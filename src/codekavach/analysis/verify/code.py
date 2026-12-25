"""The scanned files as the checks need them: parsed, lowered and bound to the catalogues, lazily.

Owning epic: E23 (issue 247). Most scans check a handful of answers, so a file is read only when an
answer is about it, and the project index holds the files a check asks for and no others.
"""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from functools import cached_property
from typing import Final

from codekavach.analysis.rules.loader import load_packs
from codekavach.analysis.rules.pack import Catalogue, RulePack
from codekavach.analysis.taint.cache import lower_cached
from codekavach.analysis.taint.catalogue import Binding
from codekavach.analysis.taint.load import LANGUAGES, own_table, parsed_file
from codekavach.analysis.taint.lowering import get_lowering
from codekavach.analysis.taint.origins import Origins
from codekavach.analysis.taint.project import ProjectIndex
from codekavach.core.models import Language, Location
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.store.base import ArtefactMissingError
from codekavach.ingest.models import SourceFile
from codekavach.parsing.models import ParsedFile
from codekavach.parsing.symbols import SymbolsArtefact, SymbolTable

MAX_DEFINING_FILES: Final = 20  # files searched for the body of one named function


@dataclass(frozen=True, slots=True)
class CodeFile:
    """One file of the scan with its tree and its symbols."""

    file: SourceFile
    parsed: ParsedFile
    table: SymbolTable

    @property
    def language(self) -> Language:
        """The language of the file."""
        return self.file.language

    def function_at(self, location: Location) -> Location | None:
        """The lines of the innermost function or method around ``location``."""
        best: Location | None = None
        for extent in self.table.extents:
            if self.table.symbols[extent.symbol_index].kind == "class":
                continue
            place = extent.location
            if not (
                place.start_line <= location.start_line and location.end_line <= place.end_line
            ):
                continue
            if best is None or place.start_line >= best.start_line:
                best = place
        return best


class ScanCode:
    """Read access to the scanned files for one run of the stage."""

    def __init__(self, ctx: RunContext) -> None:
        self._ctx = ctx
        self._read: dict[str, CodeFile | None] = {}

    @cached_property
    def _files(self) -> dict[str, SourceFile]:
        if not self._ctx.artefacts.has(keys.FILES):
            return {}
        return {file.path: file for file in self._ctx.artefacts.get_list(keys.FILES, SourceFile)}

    @cached_property
    def packs(self) -> tuple[RulePack, ...]:
        """The rule packs of the scan, with their catalogues."""
        return tuple(load_packs(self._ctx.config))

    @cached_property
    def catalogues(self) -> tuple[Catalogue, ...]:
        """Every source, sink and sanitiser catalogue of the packs."""
        return tuple(catalogue for pack in self.packs for catalogue in pack.catalogues)

    @cached_property
    def _symbols(self) -> SymbolsArtefact:
        if not self._ctx.artefacts.has(keys.SYMBOLS):
            return SymbolsArtefact(tables={})
        return self._ctx.artefacts.get(keys.SYMBOLS, SymbolsArtefact)

    @cached_property
    def _ast(self) -> Mapping[str, ParsedFile] | None:
        if not self._ctx.artefacts.has(keys.AST):
            return None
        try:
            value = self._ctx.artefacts.get_object(keys.AST)
        except ArtefactMissingError:
            return None
        return value if isinstance(value, Mapping) else None

    def file(self, path: str) -> CodeFile | None:
        """The file at ``path``, or ``None`` when the scan did not read it."""
        if path not in self._read:
            source = self._files.get(path)
            found = None
            if source is not None:
                parsed = parsed_file(source, self._ast, self._ctx.source_root, self._ctx)
                table = self._symbols.tables.get(source.path) or own_table(parsed, self._ctx)
                found = CodeFile(source, parsed, table)
            self._read[path] = found
        return self._read[path]

    def table_of(self, parsed: ParsedFile) -> SymbolTable:
        """The symbols of a text that is not a file of the scan, resolved against the project."""
        return own_table(parsed, self._ctx)

    def defining(self, name: str) -> list[str]:
        """The files that define a function or a method called ``name``."""
        found = [
            path
            for path, table in sorted(self._symbols.tables.items())
            if any(
                table.symbols[extent.symbol_index].name == name
                and table.symbols[extent.symbol_index].kind != "class"
                for extent in table.extents
            )
        ]
        return found[:MAX_DEFINING_FILES]

    @cached_property
    def packages(self) -> frozenset[str]:
        """The packages any file of the project imports, as the catalogues name them."""
        found: set[str] = set()
        for path, table in self._symbols.tables.items():
            separator = "." if path.endswith((".py", ".pyi")) else "/"
            for ref in table.imports:
                if ref.origin == "internal" or not ref.module:
                    continue
                parts = ref.module.split(separator)
                found.add("/".join(parts[: 2 if ref.module.startswith("@") else 1]))
        return frozenset(found)

    def index(self, paths: Iterable[str]) -> ProjectIndex:
        """A project index of the files of ``paths`` that have a lowering."""
        index = ProjectIndex(root_name=self._ctx.source_root.resolve().name)
        settings = self._ctx.config.taint
        for path in dict.fromkeys(paths):
            code = self.file(path)
            if code is None or code.language not in LANGUAGES:
                continue
            index.add(
                lower_cached(
                    self._ctx.memo,
                    code.file.sha256,
                    code.parsed,
                    code.table,
                    get_lowering(code.language, settings),
                    settings,
                )
            )
        return index

    def binding(self, index: ProjectIndex, path: str) -> Binding:
        """The catalogue entries that apply to the file ``path`` of ``index``."""
        module = index.modules[path]
        return Binding(
            self.catalogues,
            module.aliases,
            module.language,
            packages=self.packages | index.packages(),
            internal=index.internal_names(path),
            origins=Origins(index),
        )


__all__ = ["CodeFile", "ScanCode"]
