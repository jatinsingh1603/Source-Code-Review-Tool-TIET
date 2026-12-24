"""The per-scan, read-only view of the parsed repository that a slicing strategy works on.

Owning epic: E11.

``ParseIndex`` holds references to what the earlier stages produced (files, syntax trees, symbol
tables, the call graph) and copies none of it; it is built once per scan. Its accessors answer the
questions a strategy asks: the source of a file, the functions it defines with exact ranges, the
function around a location, where a name is defined, and whether a file may be sliced at all.

``is_excluded`` consults three sources and returns the reason, so a slice can record why a callee
was not expanded and a refusal can name its cause: the ``never-send`` rules, the ingestion flags
for vendored, generated and minified files, and the file inventory itself (a path the scan never
saw is excluded). Sending third-party code is a free re-identification for an adversary, which is
why vendored files are excluded and not merely deprioritised.
"""

import contextlib
import copy
from collections.abc import Callable, Iterator, Mapping
from typing import Any, Final, Self

from tree_sitter import Node

from codekavach.config import Settings
from codekavach.core.models import Language, Location, RawCode, RepoPath
from codekavach.core.models.effects import FunctionEffects, TaintEffects
from codekavach.ingest.models import SourceFile
from codekavach.parsing.callgraph import module_ids
from codekavach.parsing.functions import FunctionRange, function_ranges
from codekavach.parsing.imports import is_module_file, module_path
from codekavach.parsing.models import ParsedFile
from codekavach.parsing.spec import REGISTRY, UnknownLanguageError
from codekavach.parsing.symbols import SymbolTable
from codekavach.privacy.policy.resolve import PolicyResolver
from codekavach.privacy.slicing.defuse import DefUseIndex
from codekavach.privacy.slicing.forms import StructuredForm, form_of

NeverSend = Callable[[str], bool]
ReadText = Callable[[str], str]
_EMPTY_TABLE: Final = SymbolTable(scopes=(), symbols=())


def never_send_matcher(settings: Settings) -> NeverSend:
    """A predicate over repository paths built from the ``never_send`` settings.

    The rules and their glob semantics belong to ``PolicyResolver`` (E13-02); this is its
    ``is_never_send`` as a plain predicate. Both ``privacy.never_send`` and the ``privacy.paths``
    rules with ``never_send = true`` count.
    """
    return PolicyResolver(settings).is_never_send


def _not_counted(file: SourceFile) -> bool:
    """Third-party or machine-written code: in no exposure numerator or denominator."""
    return bool(file.is_vendored or file.is_generated or file.is_minified)


class ParseIndex:
    """Read-only access to files, symbols, syntax trees and the call graph of one scan."""

    def __init__(
        self,
        *,
        files: Mapping[str, SourceFile],
        ast: Mapping[str, ParsedFile],
        symbols: Mapping[str, SymbolTable] | None = None,
        callgraph: Any = None,
        never_send: NeverSend | None = None,
        read_structured: ReadText | None = None,
        effects: TaintEffects | None = None,
    ) -> None:
        self._files = files
        self._ast = ast
        self._symbols = symbols or {}
        self._callgraph = callgraph
        self._never_send: NeverSend = never_send or (lambda _path: False)
        self._read = read_structured
        self._texts: dict[str, RawCode | None] = {}
        self._ranges: dict[str, tuple[FunctionRange, ...]] = {}
        self._defuse: dict[str, DefUseIndex] = {}
        self._calls: dict[str, list[Node]] = {}
        self._modules: dict[str, str | None] = {}
        effects = effects or TaintEffects()
        self._effects: dict[tuple[str, str], list[FunctionEffects]] = {}
        for each in effects.functions:
            self._effects.setdefault((each.path, each.name), []).append(each)
        self._calls_into = {each.path: each.calls for each in effects.files}
        self._behind: dict[str, frozenset[str]] = {}

    def withholding(self, never_send: NeverSend) -> Self:
        """This index with ``never_send`` added to what is excluded; the caches are shared.

        Used for one candidate: a file whose own policy is stricter than the level the candidate
        is sent at (it is pinned to L4, for example) must not reach the payload through a taint
        path, a stub or a context round.
        """
        base = self._never_send
        view = copy.copy(self)
        view._never_send = lambda path: base(path) or never_send(path)
        return view

    @property
    def callgraph(self) -> Any:
        """The call graph of the scan, or ``None`` when the stage was not run."""
        return self._callgraph

    @property
    def total_lines(self) -> int:
        """Lines over every file of the inventory: the denominator of a repository fraction."""
        return sum(file.line_count for file in self._files.values())

    def exposure_inventory(self) -> tuple[int, int, int]:
        """Files with a detected language, their functions and methods, and their lines.

        The denominators of the exposure budget (E26-01): vendored, generated and minified files
        and files of no detected language count in none of the three. Functions are counted only
        in parsed files.
        """
        files = symbols = lines = 0
        for path, file in self._files.items():
            if file.language is Language.UNKNOWN or _not_counted(file):
                continue
            files += 1
            lines += file.line_count
            if path in self._ast:
                symbols += len(self.function_ranges_of(path))
        return files, symbols, lines

    def effects_of(self, path: str, function: FunctionRange) -> FunctionEffects | None:
        """What the taint analysis found about ``function`` of ``path``, if it may be told.

        A relation can rest on code that the function calls. When a file that must not be sent may
        be part of that code there is no answer, because it would tell what that file does.
        """
        line = function.header.start_line
        found = [
            each
            for each in self._effects.get((path, function.symbol_name), ())
            if each.start_line <= line <= each.end_line
        ]
        if not found or any(self.is_excluded(other)[0] for other in self._files_behind(path)):
            return None
        return max(found, key=lambda each: each.start_line)  # the innermost of its name

    def _files_behind(self, path: str) -> frozenset[str]:
        """``path`` and every file whose functions run when one of ``path`` is called."""
        known = self._behind.get(path)
        if known is None:
            seen, left = {path}, [path]
            while left:
                for other in self._calls_into.get(left.pop(), ()):
                    if other not in seen:
                        seen.add(other)
                        left.append(other)
            known = self._behind[path] = frozenset(seen)
        return known

    def line_count_of(self, path: str) -> int:
        """Lines of ``path`` according to the inventory; ``0`` for a path the scan did not see."""
        file = self._files.get(path)
        return file.line_count if file is not None else 0

    def functions_named(self, name: str) -> tuple[tuple[RepoPath, FunctionRange], ...]:
        """Every function or method called ``name`` in any parsed file, in path then line order."""
        found: list[tuple[RepoPath, FunctionRange]] = []
        for path in sorted(self._ast):
            found.extend((path, r) for r in self.function_ranges_of(path) if r.symbol_name == name)
        return tuple(found)

    def paths_defining(
        self, name: str, kinds: frozenset[str] | None = None
    ) -> tuple[RepoPath, ...]:
        """The files whose symbol table defines ``name``, in path order; nothing is parsed.

        With ``kinds`` only definitions of those symbol kinds count.
        """
        return tuple(
            path
            for path in sorted(self._symbols)
            if any(
                s.name == name and s.is_definition and (kinds is None or s.kind in kinds)
                for s in self._symbols[path].symbols
            )
        )

    def paths_mentioning(self, name: str, language: Language) -> tuple[RepoPath, ...]:
        """The files of ``language`` whose symbol table has ``name``; nothing is parsed."""
        return tuple(
            path
            for path in sorted(self._symbols)
            if self.language_of(path) is language
            and any(s.name == name for s in self._symbols[path].symbols)
        )

    def names(self) -> Iterator[str]:
        """Every name in the symbol tables and every part of a path, with repetitions."""
        for path, table in self._symbols.items():
            yield from (symbol.name for symbol in table.symbols)
            yield from (part for item in path.split("/") for part in item.split("."))

    def module_of(self, node: str) -> tuple[RepoPath, str] | None:
        """The file and the qualified name behind a call graph node, or ``None``.

        A node is ``<module>.<qualified name>``, or the module alone for module-level code. A
        module name that two files share stands for neither.
        """
        if not self._modules:
            for path, file in self._files.items():
                for module in module_ids(path, file.language):
                    self._modules[module] = None if module in self._modules else path
        head, rest = node, ""
        while head:
            if head in self._modules:
                found = self._modules[head]
                return None if found is None else (found, rest)
            head, dot, tail = head.rpartition(".")
            if not dot:
                return None
            rest = f"{tail}.{rest}" if rest else tail
        return None

    def is_excluded(self, path: str) -> tuple[bool, str]:
        """Whether ``path`` must not be sliced, and the reason (``""`` when it may be)."""
        if self._never_send(path):
            return True, "policy_never_send"
        file = self._files.get(path)
        if file is None:
            return True, "unknown_file"
        if file.is_vendored:
            return True, "vendored"
        if file.is_generated:
            return True, "generated"
        if file.is_minified:
            return True, "minified"
        return False, ""

    def language_of(self, path: str) -> Language:
        """The language the inventory gives ``path``, parsed or not."""
        file = self._files.get(path)
        return Language.UNKNOWN if file is None else file.language

    def has_parsed(self, path: str) -> bool:
        """Whether the scan parsed ``path`` (an excluded or unsupported file may be unparsed)."""
        return path in self._ast

    def parsed_of(self, path: str) -> ParsedFile:
        """The parsed file; ``KeyError`` when the scan did not parse it."""
        return self._ast[path]

    def source_of(self, path: RepoPath) -> RawCode:
        """The text of ``path``."""
        return self._ast[path].source

    def structured_form(self, path: str) -> StructuredForm | None:
        """The form of a configuration file or an SQL file, or ``None`` when it may not be read.

        ``None`` too for every file of a scan with ``privacy.structured.enabled`` off.
        """
        return None if self._read is None else form_of(path, self.language_of(path))

    def structured_text(self, path: str) -> RawCode | None:
        """The text of such a file, which no parser read; ``None`` when it cannot be read."""
        if path not in self._texts:
            text = None
            if self._read is not None and self.structured_form(path) is not None:
                with contextlib.suppress(OSError):
                    text = RawCode(self._read(path))
            self._texts[path] = text
        return self._texts[path]

    def symbols_of(self, path: RepoPath) -> SymbolTable:
        """The symbol table of ``path``; an empty table when the scan built none."""
        return self._symbols.get(path, _EMPTY_TABLE)

    def function_ranges_of(self, path: RepoPath) -> tuple[FunctionRange, ...]:
        """Every named function and method of ``path`` with exact ranges, in source order."""
        cached = self._ranges.get(path)
        if cached is None:
            parsed = self._ast[path]
            try:
                spec = REGISTRY.get(parsed.language)
            except UnknownLanguageError:
                spec = None
            cached = function_ranges(parsed, spec)
            self._ranges[path] = cached
        return cached

    def calls_of(self, path: RepoPath, find: Callable[[Node], list[Node]]) -> list[Node]:
        """Every call node of ``path`` in source order; ``find`` walks the tree once per file."""
        cached = self._calls.get(path)
        if cached is None:
            tree = self._ast[path].tree
            cached = [] if tree is None else find(tree.root_node)
            self._calls[path] = cached
        return cached

    def defuse_of(self, path: RepoPath) -> DefUseIndex:
        """The def-use index of ``path``, built once per file and cached (E11-03)."""
        cached = self._defuse.get(path)
        if cached is None:
            cached = DefUseIndex(
                self._ast[path], self.symbols_of(path), self.function_ranges_of(path)
            )
            self._defuse[path] = cached
        return cached

    def enclosing_function(self, location: Location) -> FunctionRange | None:
        """The innermost function or method whose full range contains the lines of ``location``."""
        best: FunctionRange | None = None
        for candidate in self.function_ranges_of(location.path):
            if not (
                candidate.full.start_line <= location.start_line
                and location.end_line <= candidate.full.end_line
            ):
                continue
            if best is None or (
                candidate.full.start_line >= best.full.start_line
                and candidate.full.end_line <= best.full.end_line
            ):
                best = candidate
        return best

    def definition_of(
        self, symbol_name: str, from_path: RepoPath
    ) -> tuple[RepoPath, FunctionRange] | None:
        """Where the function ``symbol_name`` used in ``from_path`` is defined, if it is known.

        The file itself is searched first; otherwise the import that binds the name is followed
        to an internal module whose path ends with the module's path. The answer is a best
        effort by name (see the call graph's own caveat) and ``None`` when it is not unique.
        """
        local = [r for r in self.function_ranges_of(from_path) if r.symbol_name == symbol_name]
        if len(local) == 1:
            return from_path, local[0]
        if local:
            return None
        for ref in self.symbols_of(from_path).imports:
            if ref.bound != symbol_name or ref.origin != "internal":
                continue
            suffix = module_path(ref.module)
            matches = [
                path
                for path in self._files
                # The name test first: `in` on the lazy AST parses the file (cache of 32), so
                # testing every file of a large project made each lookup re-parse all of it.
                if suffix and is_module_file(path, suffix) and path in self._ast
            ]
            found = [
                (path, r)
                for path in sorted(matches)
                for r in self.function_ranges_of(path)
                if r.symbol_name == (ref.imported or symbol_name)
            ]
            if len(found) == 1:
                return found[0]
        return None

    def member_of_import(
        self, receiver: str, name: str, from_path: RepoPath
    ) -> tuple[RepoPath, FunctionRange] | None:
        """Where ``receiver.name(...)`` is defined when ``receiver`` is a module of the project.

        A module that no import rule knows as the project's own (``import accounts`` in a service
        that is started from its own directory) counts only when its file is next to ``from_path``:
        a file elsewhere may share its name with a package.
        """
        for ref in self.symbols_of(from_path).imports:
            if ref.bound != receiver:
                continue
            within = module_path(ref.module)
            taken = ref.imported if ref.imported not in {None, "*", "default"} else None
            suffix = "/".join(part for part in (within, taken) if part)  # ``from app import db``
            here = from_path.rpartition("/")[0]
            beside = f"{here}/{suffix}" if here else suffix
            paths = [path for path in self._files if suffix and is_module_file(path, suffix)]
            near = [path for path in paths if path.rsplit(".", 1)[0] == beside]
            paths = near or (paths if ref.origin == "internal" else [])
            found = [
                (path, function)
                for path in sorted(paths)
                if path in self._ast
                for function in self.function_ranges_of(path)
                if function.qualified_name == name
            ]
            if len(found) == 1:
                return found[0]
        return None
