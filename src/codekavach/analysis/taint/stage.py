"""``AnalyseTaintStage``: from ``files`` and ``symbols`` to a part of ``candidates.raw`` (E17-02).

Owning epic: E17. For every file of a language in ``LANGUAGES`` the stage lowers each function
(E17-01), propagates taint from the catalogue sources to the catalogue sinks and publishes one
candidate per flow, with a ``TaintPath`` in execution order, as this stage's part of the
multi-provider ``candidates.raw`` key. Category ``ANALYSE`` degrades: a function that raises is
recorded as ``taint_error`` and one that exceeds its time budget as ``taint_timeout``, and the
rest of the file is still analysed, so one pathological function never fails the stage. A language
without a lowering is skipped and logged once.

Candidates carry ``engine="codekavach-taint"`` and ``rule_id="taint.<source kind>.<sink kind>"``
(for example ``taint.http_param.sql``); the CWE and severity come from the sink class in
``catalogue.py``. A flow through an unmodelled call carries ``taint.uncertain=true``; a path cut to
the step cap carries ``taint.path_trimmed=true``; a sink recognised only by method name carries
``taint.sink_match=method`` and a lower confidence.

The stage also publishes ``taint.coverage``: how many calls ``taint.unknown_callee = block`` made
clean, how many functions got no summary because ``taint.max_summarised_functions`` was reached,
and how many were too large or too slow to analyse. The counts go through the scan summary to the
limitations of the report, because a blocked call or a function left out produces no candidate
that could say so.

When discovery is on (``llm.tasks`` names ``discover``) the stage also publishes
``taint.reachable``, the functions an entry point of the project reaches (``reach.py``); the list is
empty otherwise.

``engines.native.taint = false`` makes the stage publish an empty part and analyse nothing.
``taint.explain`` writes the explain dump under the scan state directory only (``explain.py``).
"""

from collections.abc import Mapping
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path
from typing import Final

from codekavach.analysis.rules.loader import load_packs
from codekavach.analysis.rules.pack import Catalogue, RulePack
from codekavach.analysis.taint.cache import cache_key, catalogue_digest, lower_cached
from codekavach.analysis.taint.catalogue import Binding, Entries
from codekavach.analysis.taint.explain import Trace, write_dump, write_summary_dump
from codekavach.analysis.taint.frameworks import EntryPoints
from codekavach.analysis.taint.interproc import (
    ProjectIndex,
    SummaryCache,
    call_graph,
    compute_summaries,
    make_lookup,
)
from codekavach.analysis.taint.ir import IRFunction, IRModule
from codekavach.analysis.taint.lowering import LoweringUnavailable, get_lowering
from codekavach.analysis.taint.path import PathResult, build_path_result
from codekavach.analysis.taint.propagate import (
    Budget,
    BudgetExceededError,
    FlowWitness,
    SummaryLookup,
    propagate_bound,
)
from codekavach.analysis.taint.reach import reachable_functions
from codekavach.core.log import get_logger
from codekavach.core.models import (
    Candidate,
    Confidence,
    Language,
    Location,
)
from codekavach.core.models.discovery import ReachableFunction
from codekavach.core.models.enums import CandidateKind
from codekavach.core.models.fingerprint import FingerprintParts, fingerprint_fields, snippet_hash
from codekavach.core.models.summary import TaintCoverage
from codekavach.core.models.text import split_lines
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.memo import memo_key
from codekavach.core.pipeline.stage import StageCategory
from codekavach.core.store.base import ArtefactMissingError
from codekavach.ingest.models import SourceFile
from codekavach.parsing.imports import DefaultImportResolver, attach_imports, load_path_aliases
from codekavach.parsing.models import ParsedFile
from codekavach.parsing.parser import parse
from codekavach.parsing.spec import REGISTRY
from codekavach.parsing.symbols import SymbolsArtefact, SymbolTable, build_symbol_table

TAINT_ENGINE: Final = "codekavach-taint"
TAINT_ERROR: Final = "taint_error"
TAINT_TIMEOUT: Final = "taint_timeout"
LANGUAGES: Final = frozenset(
    {
        Language.PYTHON,
        Language.JAVASCRIPT,
        Language.TYPESCRIPT,
        Language.JAVA,
        Language.GO,
        Language.PHP,
    }
)
_log = get_logger("codekavach.analysis.taint.stage")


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


def _class_names(catalogues: tuple[Catalogue, ...]) -> frozenset[str]:
    """The segments of the catalogue symbols that can name a class a project defines too."""
    entries = (entry for item in catalogues for entry in item.items() if entry.symbol)
    return frozenset(name for entry in entries for name in str(entry.symbol).split("."))


def rule_id_of(flow: FlowWitness) -> str:
    """``taint.<source kind>.<sink kind>``."""
    return f"taint.{flow.label}.{flow.sink.kind}"


def _confidence(flow: FlowWitness) -> Confidence:
    weakened = int(flow.uncertain) + int(not flow.sink.exact)
    return (Confidence.HIGH, Confidence.MEDIUM, Confidence.LOW)[weakened]


SOURCE_WORDS: Final = {
    "http_param": "a request parameter",
    "http_body": "the request body",
    "http_cookie": "a cookie",
    "http_header": "a request header",
    "http_upload": "an uploaded file",
    "http": "an HTTP request",
    "http_handler": "a request handler argument",
    "cli": "a command-line argument",
    "environment": "an environment variable",
    "stdin": "standard input",
    "network": "network input",
    "message": "a queued message",
}
"""Source label to the words a finding title uses; others read as "untrusted input"."""

SINK_WORDS: Final = {
    "sql": "an SQL query",
    "nosql": "a database query filter",
    "shell": "a shell command",
    "code": "code evaluation",
    "deserialise": "deserialisation",
    "deserialisation": "deserialisation",
    "template": "a template",
    "path": "a file path",
    "http": "an outbound request",
    "url": "an outbound request",
    "redirect": "a redirect",
    "xml": "an XML parser",
    "html": "HTML output",
    "js": "script output",
    "ldap": "an LDAP query",
    "xpath": "an XPath query",
    "header": "a response header",
    "log": "a log entry",
}
"""Sink kind to the words a finding title uses (the kinds of ``SINK_CLASSES``)."""


def _message(flow: FlowWitness) -> str:
    source = SOURCE_WORDS.get(flow.label, "untrusted input")
    sink = SINK_WORDS.get(flow.sink.kind, f"a {flow.sink.kind.replace('_', ' ')} sink")
    return f"Data from {source} reaches {sink} ({flow.sink_callee})"


def candidate_properties(flow: FlowWitness, result: PathResult) -> tuple[tuple[str, str], ...]:
    """The engine-specific properties of the candidate of ``flow``."""
    properties = [("taint.sink", flow.sink.entry.id), ("taint.source", flow.source_id)]
    if flow.entry is not None:
        properties.append(("taint.entry_point", flow.entry[0]))
    if flow.uncertain:
        properties.append(("taint.uncertain", "true"))
    if result.trimmed:
        properties.append(("taint.path_trimmed", "true"))
    if not flow.sink.exact:
        properties.append(("taint.sink_match", "method"))
    if flow.depth:
        properties.append(("taint.interprocedural", "true"))
        properties.append(("taint.depth", str(flow.depth)))
    if flow.uncertain:
        properties.append(("taint.unknown_callee", "propagate"))
    if flow.guards:
        properties.append(("taint.guards", ",".join(str(line) for line in flow.guards)[:400]))
    if result.path.is_sanitised:
        properties.append(("taint.sanitised", "inadequate"))
    return tuple(properties)


def candidates_for(  # noqa: PLR0917 - the arguments are the facts of one file and function
    flows: list[FlowWitness],
    function: IRFunction,
    parsed_lines: list[str],
    language: Language,
    path: str,
    max_steps: int,
    lines_by_path: Mapping[str, list[str]] | None = None,
) -> list[Candidate]:
    """One candidate per flow whose path is valid; the flows are already capped per sink."""
    built: list[tuple[FlowWitness, PathResult]] = []
    for flow in flows:
        result = build_path_result(flow, function, max_steps)
        if result is not None:
            built.append((flow, result))
    lines_of = lines_by_path or {}
    parts = [
        FingerprintParts(
            engine=TAINT_ENGINE,
            rule_id=rule_id_of(flow),
            path=flow.sink_location.path if flow.depth else path,
            symbol=result.path.sink.location.symbol,
            snippet_hash=snippet_hash(
                (
                    lines_of.get(flow.sink_location.path, parsed_lines)
                    if flow.depth
                    else parsed_lines
                )[flow.sink_location.start_line - 1 : flow.sink_location.end_line]
            ),
            start_line=flow.sink_location.start_line,
        )
        for flow, result in built
    ]
    found: list[Candidate] = []
    for (flow, result), identity in zip(built, fingerprint_fields(parts), strict=True):
        weakness = flow.sink.weakness
        sink_location: Location = result.path.sink.location
        found.append(
            Candidate.create(
                rule_id=rule_id_of(flow),
                engine=TAINT_ENGINE,
                cwe=weakness.cwe,
                locations=(sink_location,),
                taint_path=result.path,
                engine_severity=weakness.severity,
                engine_confidence=_confidence(flow),
                **identity,
                kind=CandidateKind.VULNERABILITY,
                language=language,
                message=_message(flow),
                properties=candidate_properties(flow, result),
            )
        )
    return found


@dataclass(frozen=True)
class _Loaded:
    """One lowered file with its source lines."""

    file: SourceFile
    module: IRModule
    lines: list[str]
    key: str  # the lowering key: identifies this file's content for the summary cache


class AnalyseTaintStage:
    """Taint analysis of Python, JavaScript and TypeScript projects (E17-02, E17-03)."""

    name = "analyse-taint"
    version = "9"
    requires = frozenset({keys.FILES, keys.SYMBOLS})
    optional_requires = frozenset({keys.AST, keys.CALL_GRAPH})
    provides = frozenset({keys.CANDIDATES_RAW, keys.TAINT_COVERAGE, keys.REACHABLE})
    category = StageCategory.ANALYSE

    def __init__(self, packs: tuple[RulePack, ...] | list[RulePack] | None = None) -> None:
        self._packs = packs

    def run(self, ctx: RunContext) -> None:
        """Publish this stage's part of ``candidates.raw``."""
        if not ctx.config.engines.native.taint:
            _log.info("native_taint_disabled")
            ctx.artefacts.put_part(keys.CANDIDATES_RAW, self.name, [])
            ctx.artefacts.put(keys.TAINT_COVERAGE, TaintCoverage())
            ctx.artefacts.put(keys.REACHABLE, [])
            return
        catalogues = self._catalogues(ctx)
        files = sorted(
            (f for f in ctx.artefacts.get_list(keys.FILES, SourceFile) if f.language in LANGUAGES),
            key=lambda f: f.path,
        )
        symbols = ctx.artefacts.get(keys.SYMBOLS, SymbolsArtefact)
        ast = self._ast(ctx)
        loaded: list[_Loaded] = []
        unavailable: set[Language] = set()
        for done, file in enumerate(files, start=1):
            ctx.check_cancelled()
            if file.path in symbols.skipped:
                continue
            try:
                loaded.append(self._load(ctx, file, ast, symbols.tables.get(file.path)))
            except LoweringUnavailable:
                unavailable.add(file.language)
            except Exception:  # noqa: BLE001 - a broken file must not lose the others
                _log.warning("taint_file_failed", file=file.sha256[:16])
                ctx.fail_item(f"file:{file.sha256[:16]}", TAINT_ERROR)
            if done % 100 == 0:
                ctx.emit_progress(done, len(files), "files")
        for language in sorted(unavailable, key=lambda item: item.value):
            _log.info("taint_language_unavailable", language=language.value)
        candidates, coverage = self._analyse(ctx, loaded, catalogues)
        ctx.emit_progress(len(files), len(files), "files")
        ctx.artefacts.put_part(keys.CANDIDATES_RAW, self.name, candidates)
        ctx.artefacts.put(keys.TAINT_COVERAGE, coverage)

    def _catalogues(self, ctx: RunContext) -> tuple[Catalogue, ...]:
        packs = self._packs if self._packs is not None else load_packs(ctx.config)
        return tuple(catalogue for pack in packs for catalogue in pack.catalogues)

    def _load(
        self,
        ctx: RunContext,
        file: SourceFile,
        ast: Mapping[str, ParsedFile] | None,
        table: SymbolTable | None,
    ) -> "_Loaded":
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
        key = cache_key(file.sha256, parsed, lowering, settings)
        return _Loaded(file, module, lines, key)

    def _analyse(
        self, ctx: RunContext, loaded: list["_Loaded"], catalogues: tuple[Catalogue, ...]
    ) -> tuple[list[Candidate], TaintCoverage]:
        """Summaries over the whole project first, then every function with them."""
        settings = ctx.config.taint
        block = settings.unknown_callee == "block"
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
        packages = index.packages()
        own_classes = index.class_names()
        indexed = {
            language: Entries(catalogues, language, packages)
            for language in {module.language for module in index.modules.values()}
        }
        bindings = {
            path: Binding(
                catalogues,
                module.aliases,
                module.language,
                packages=packages,
                internal=index.internal_names(path),
                own_classes=own_classes,
                narrowed=partial(index.narrowed, path),
                entries=indexed[module.language],
            )
            for path, module in index.modules.items()
        }
        named = {name for item in catalogues for e in item.items() for name in e.requires}
        cache = SummaryCache(
            ctx.memo,
            {
                item.module.path: memo_key(item.key, *sorted(bindings[item.module.path].internal))
                for item in loaded
            },
            memo_key(
                catalogue_digest(catalogues),
                *sorted(packages & named),
                "classes",
                *sorted(own_classes & _class_names(catalogues)),
            ),
        )
        try:
            summaries = compute_summaries(
                index,
                bindings.__getitem__,
                settings,
                block_unknown=block,
                cache=cache,
            )
        except Exception:  # noqa: BLE001 - fall back to intraprocedural analysis
            _log.warning("taint_summaries_failed")
            summaries = {}
        skipped = sum(not function.is_analysed for function in index.functions.values())
        unsummarised = len(index.functions) - len(summaries) - skipped
        if unsummarised:
            _log.warning("taint_functions_unsummarised", functions=unsummarised)
        if settings.explain and ctx.state_dir is not None:
            write_summary_dump(ctx.state_dir, call_graph(index), summaries)
        entries = EntryPoints(catalogues, index, packages, summaries)
        ctx.artefacts.put(keys.REACHABLE, self._reachable(ctx, index, entries))
        lines_by_path = {item.module.path: item.lines for item in loaded}
        found: list[tuple[_Loaded, IRFunction, int, FlowWitness]] = []
        calls_blocked = 0
        for item in loaded:
            ctx.check_cancelled()
            lookup = make_lookup(index, summaries, item.module.path)
            for position, function in enumerate(item.module.functions):
                binding = bindings[item.module.path]
                dropped: set[tuple[int, int]] | None = set() if block else None
                flows = self._function(
                    ctx, item, function, position, binding, lookup, entries, dropped
                )
                if dropped is not None:
                    # the summary seeds every parameter, so it sees calls this pass does not
                    summary = summaries.get((item.module.path, function.qualname))
                    seen = 0 if summary is None else summary.blocked_calls
                    calls_blocked += max(len(dropped), seen)
                found.extend((item, function, position, flow) for flow in flows)
        kept = self._cap(found, settings.max_paths_per_sink)
        candidates: list[Candidate] = []
        grouped: dict[tuple[str, int], list[FlowWitness]] = {}
        owners: dict[tuple[str, int], tuple[_Loaded, IRFunction]] = {}
        for item, function, position, flow in kept:
            key = (item.module.path, position)
            grouped.setdefault(key, []).append(flow)
            owners[key] = (item, function)
        for key in sorted(grouped):
            item, function = owners[key]
            candidates.extend(
                candidates_for(
                    grouped[key],
                    function,
                    item.lines,
                    item.file.language,
                    item.module.path,
                    settings.max_path_steps,
                    lines_by_path,
                )
            )
        return candidates, TaintCoverage(
            calls_blocked=calls_blocked if block else None,
            functions_unsummarised=unsummarised,
            functions_skipped=skipped,
        )

    @staticmethod
    def _reachable(
        ctx: RunContext, index: ProjectIndex, entries: EntryPoints
    ) -> list[ReachableFunction]:
        """What discovery may look at; nothing when it is off or the graph cannot be built."""
        if not ctx.config.llm.discovers:
            return []
        try:
            return reachable_functions(index, entries)
        except Exception:  # noqa: BLE001 - discovery is extra; the analysis must not fail for it
            _log.warning("taint_reachability_failed")
            return []

    @staticmethod
    def _cap(
        found: list[tuple["_Loaded", IRFunction, int, FlowWitness]], limit: int
    ) -> list[tuple["_Loaded", IRFunction, int, FlowWitness]]:
        """At most ``limit`` flows per sink occurrence across the project, the shortest first."""
        groups: dict[
            tuple[str, int, int, str], list[tuple[_Loaded, IRFunction, int, FlowWitness]]
        ] = {}
        for entry in found:
            loc = entry[3].sink_location
            groups.setdefault(
                (loc.path, loc.start_line, loc.start_col or 0, entry[3].sink.entry.id), []
            ).append(entry)
        kept: list[tuple[_Loaded, IRFunction, int, FlowWitness]] = []
        for key in sorted(groups):
            ranked = sorted(groups[key], key=lambda e: (e[3].sort_key, e[0].module.path, e[2]))
            kept.extend(ranked[:limit])
        return kept

    @staticmethod
    def _function(  # noqa: PLR0917 - one call site; a bundle type would only rename the list
        ctx: RunContext,
        item: "_Loaded",
        function: IRFunction,
        index: int,
        binding: Binding,
        lookup: SummaryLookup,
        entries: EntryPoints,
        dropped: set[tuple[int, int]] | None,
    ) -> list[FlowWitness]:
        settings = ctx.config.taint
        file = item.file
        label = f"file:{file.sha256[:16]}:fn{index}"
        if not function.is_analysed:
            _log.info("taint_function_skipped", reason=function.skipped_reason)
            return []
        trace = Trace()
        try:
            entry = entries.of(item.module.path, function)
            flows = propagate_bound(
                function,
                binding,
                budget=Budget.of(settings.timeout_seconds),
                settings=settings,
                observe=trace.record if settings.explain else None,
                seeds=entry.seeds if entry is not None else None,
                objects=entry.objects if entry is not None else None,
                lookup=lookup,
                block_unknown=dropped is not None,
                blocked=dropped,
            )
            around = entries.around(item.module.path, function) if flows else None
            if around is not None:
                flows = [replace(flow, entry=(around.kind, around.line)) for flow in flows]
            if settings.explain and ctx.state_dir is not None:
                write_dump(ctx.state_dir, file.sha256, function, flows, trace)
            return flows
        except BudgetExceededError:
            ctx.fail_item(label, TAINT_TIMEOUT)
        except Exception:  # noqa: BLE001 - one pathological function must not fail the stage
            _log.warning("taint_function_failed", file=file.sha256[:16], index=index)
            ctx.fail_item(label, TAINT_ERROR)
        return []

    @staticmethod
    def _ast(ctx: RunContext) -> Mapping[str, ParsedFile] | None:
        if not ctx.artefacts.has(keys.AST):
            return None
        try:
            value = ctx.artefacts.get_object(keys.AST)
        except ArtefactMissingError:
            return None
        return value if isinstance(value, Mapping) else None
