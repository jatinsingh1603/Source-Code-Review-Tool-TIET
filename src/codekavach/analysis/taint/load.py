"""The lowered files of a scan as one project, for the analyses that work on it (E17).

Owning epic: E17. The taint analysis and the access-control analysis read the same lowered functions
and the same index. Whichever runs first builds them, and the taint stage hands them over: the memo
of the scan keeps each lowered file on disk, but not the index that is built from all of them.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from functools import partial
from pathlib import Path
from typing import Final
from weakref import WeakKeyDictionary

from codekavach.analysis.rules.pack import Catalogue
from codekavach.analysis.taint.cache import cache_key, lower_cached
from codekavach.analysis.taint.catalogue import Binding, Entries
from codekavach.analysis.taint.ir import IRModule
from codekavach.analysis.taint.lowering import LoweringUnavailable, get_lowering
from codekavach.analysis.taint.origins import Origins
from codekavach.analysis.taint.project import ProjectIndex
from codekavach.core.log import get_logger
from codekavach.core.models import Language
from codekavach.core.models.text import split_lines
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.result import RunLog
from codekavach.core.store.base import ArtefactMissingError
from codekavach.ingest.models import SourceFile
from codekavach.parsing.imports import DefaultImportResolver, attach_imports, load_path_aliases
from codekavach.parsing.models import ParsedFile
from codekavach.parsing.parser import parse
from codekavach.parsing.spec import REGISTRY
from codekavach.parsing.symbols import SymbolsArtefact, SymbolTable, build_symbol_table

FILE_ERROR: Final = "taint_error"
LANGUAGES: Final = frozenset(
    {
        Language.PYTHON,
        Language.JAVASCRIPT,
        Language.TYPESCRIPT,
        Language.JAVA,
        Language.GO,
        Language.PHP,
        Language.CSHARP,
    }
)
_log = get_logger("codekavach.analysis.taint.load")


@dataclass(frozen=True)
class LoadedFile:
    """One lowered file with its source lines."""

    file: SourceFile
    module: IRModule
    lines: list[str]
    key: str  # the lowering key: identifies this file's content for the summary cache


@dataclass
class LoadedProject:
    """Every lowered file of one scan and the index over them."""

    files: list[LoadedFile]
    index: ProjectIndex
    _bindings: dict[str, Binding] = field(default_factory=dict)

    def bindings(self, catalogues: tuple[Catalogue, ...]) -> dict[str, Binding]:
        """The catalogue entries that apply to each file, bound to its imports."""
        if not self._bindings:
            packages = self.index.packages()
            own_classes = self.index.class_names()
            origins = Origins(self.index)
            indexed = {
                language: Entries(catalogues, language, packages)
                for language in {module.language for module in self.index.modules.values()}
            }
            self._bindings = {
                path: Binding(
                    catalogues,
                    module.aliases,
                    module.language,
                    packages=packages,
                    internal=self.index.internal_names(path),
                    own_classes=own_classes,
                    narrowed=partial(self.index.narrowed, path),
                    entries=indexed[module.language],
                    origins=origins,
                )
                for path, module in self.index.modules.items()
            }
        return self._bindings


_HANDED_OVER: Final[WeakKeyDictionary[RunLog, LoadedProject]] = WeakKeyDictionary()
"""At most one project per running scan, gone with the scan if nobody takes it."""


def hand_over(ctx: RunContext, project: LoadedProject) -> None:
    """Keep ``project`` in memory for the next stage of this scan that asks for it."""
    _HANDED_OVER[ctx.run_log] = project


def load_project(ctx: RunContext) -> LoadedProject:
    """The project another stage of this scan built, else one built now.

    A file that cannot be lowered is recorded as a failed item and left out.
    """
    known = _HANDED_OVER.pop(ctx.run_log, None)
    if known is not None:
        return known
    files = sorted(
        (f for f in ctx.artefacts.get_list(keys.FILES, SourceFile) if f.language in LANGUAGES),
        key=lambda f: f.path,
    )
    symbols = ctx.artefacts.get(keys.SYMBOLS, SymbolsArtefact)
    ast = _ast(ctx)
    loaded: list[LoadedFile] = []
    unavailable: set[Language] = set()
    for done, file in enumerate(files, start=1):
        ctx.check_cancelled()
        if file.path in symbols.skipped:
            continue
        try:
            loaded.append(_load(ctx, file, ast, symbols.tables.get(file.path)))
        except LoweringUnavailable:
            unavailable.add(file.language)
        except Exception:  # noqa: BLE001 - a broken file must not lose the others
            _log.warning("taint_file_failed", file=file.sha256[:16])
            ctx.fail_item(f"file:{file.sha256[:16]}", FILE_ERROR)
        if done % 100 == 0:
            ctx.emit_progress(done, len(files), "files")
    for language in sorted(unavailable, key=lambda item: item.value):
        _log.info("taint_language_unavailable", language=language.value)
    index = ProjectIndex(
        path_aliases=load_path_aliases(
            ctx.source_root,
            [i.module.path for i in loaded if i.file.language is not Language.PYTHON],
        ),
        root_name=ctx.source_root.resolve().name,
    )
    for item in loaded:
        index.add(item.module)
    index.settle()
    loaded = [replace(item, module=index.modules[item.module.path]) for item in loaded]
    return LoadedProject(loaded, index)


def _load(
    ctx: RunContext,
    file: SourceFile,
    ast: Mapping[str, ParsedFile] | None,
    table: SymbolTable | None,
) -> LoadedFile:
    settings = ctx.config.taint
    lowering = get_lowering(file.language, settings)
    parsed = parsed_file(file, ast, ctx.source_root, ctx)
    module = lower_cached(
        ctx.memo,
        file.sha256,
        parsed,
        table if table is not None else own_table(parsed, ctx),
        lowering,
        settings,
    )
    lines = split_lines(parsed.source.expose())
    return LoadedFile(file, module, lines, cache_key(file.sha256, parsed, lowering, settings))


def parsed_file(
    file: SourceFile, ast: Mapping[str, ParsedFile] | None, root: Path, ctx: RunContext
) -> ParsedFile:
    """``file`` as the parse stage left it, or parsed again with the same limits."""
    if ast is not None:
        try:
            return ast[file.path]
        except KeyError:
            pass  # the parse stage skipped it; try once ourselves, with the same limits
    text = (root / file.path).read_bytes().decode(file.encoding or "utf-8", errors="replace")
    return parse(file.path, file.language, text, settings=ctx.config.parsing)


def own_table(parsed: ParsedFile, ctx: RunContext) -> SymbolTable:
    """A symbol table with imports, for a file the parse stage left out."""
    table = build_symbol_table(parsed, REGISTRY.get(parsed.language))
    resolver = DefaultImportResolver(parsed.language)
    return attach_imports(table, parsed, resolver, project_root=ctx.source_root)


def _ast(ctx: RunContext) -> Mapping[str, ParsedFile] | None:
    if not ctx.artefacts.has(keys.AST):
        return None
    try:
        value = ctx.artefacts.get_object(keys.AST)
    except ArtefactMissingError:
        return None
    return value if isinstance(value, Mapping) else None


__all__ = [
    "LANGUAGES",
    "LoadedFile",
    "LoadedProject",
    "hand_over",
    "load_project",
    "own_table",
    "parsed_file",
]
