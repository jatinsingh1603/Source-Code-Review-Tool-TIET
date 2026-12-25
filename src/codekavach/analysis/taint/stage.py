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

``taint.effects`` holds what the summaries say about the arguments of a function (``effects.py``);
the stub of a callee states it.

``engines.native.taint = false`` makes the stage publish an empty part and analyse nothing.
``taint.explain`` writes the explain dump under the scan state directory only (``explain.py``).
"""

from collections.abc import Mapping
from dataclasses import replace
from typing import Final

from codekavach.analysis.decisions import declared_functions, declared_property
from codekavach.analysis.rules.loader import load_packs
from codekavach.analysis.rules.pack import Catalogue, RulePack
from codekavach.analysis.taint.cache import catalogue_digest
from codekavach.analysis.taint.catalogue import Binding
from codekavach.analysis.taint.effects import effects_of
from codekavach.analysis.taint.explain import Trace, write_dump, write_summary_dump
from codekavach.analysis.taint.frameworks import EntryPoints
from codekavach.analysis.taint.interproc import (
    FunctionKey,
    ProjectIndex,
    SummaryCache,
    call_graph,
    compute_summaries,
    make_lookup,
)
from codekavach.analysis.taint.ir import IRFunction
from codekavach.analysis.taint.load import (
    LANGUAGES,
    LoadedFile,
    LoadedProject,
    hand_over,
    load_project,
)
from codekavach.analysis.taint.path import PathResult, build_path_result
from codekavach.analysis.taint.propagate import (
    Budget,
    BudgetExceededError,
    FlowWitness,
    SummaryLookup,
    propagate_bound,
)
from codekavach.analysis.taint.reach import reachable_functions
from codekavach.analysis.taint.summary import FunctionSummary
from codekavach.core.log import get_logger
from codekavach.core.models import (
    Candidate,
    Confidence,
    Language,
    Location,
)
from codekavach.core.models.discovery import ReachableFunction
from codekavach.core.models.effects import TaintEffects
from codekavach.core.models.enums import CandidateKind
from codekavach.core.models.fingerprint import FingerprintParts, fingerprint_fields, snippet_hash
from codekavach.core.models.summary import TaintCoverage
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.memo import memo_key
from codekavach.core.pipeline.stage import StageCategory

TAINT_ENGINE: Final = "codekavach-taint"
TAINT_ERROR: Final = "taint_error"
TAINT_TIMEOUT: Final = "taint_timeout"
_log = get_logger("codekavach.analysis.taint.stage")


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
    return (*properties, *declared_property(flow.marks))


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


def _marked_on_every_way(
    found: list[tuple[LoadedFile, IRFunction, int, FlowWitness]],
) -> list[tuple[LoadedFile, IRFunction, int, FlowWitness]]:
    """``found`` with a decision only on sinks that no flow reaches around its function.

    Reports show at most ``taint.max_paths_per_sink`` flows of one sink, so a flow that is left out
    must still speak for the others.
    """
    common: dict[tuple[str, int, int, str], frozenset[str]] = {}
    for *_, flow in found:
        key = _sink_of(flow)
        common[key] = common.get(key, flow.marks) & flow.marks
    return [
        (item, function, position, replace(flow, marks=common[_sink_of(flow)]))
        if flow.marks
        else (item, function, position, flow)
        for item, function, position, flow in found
    ]


def _sink_of(flow: FlowWitness) -> tuple[str, int, int, str]:
    place = flow.sink_location
    return (place.path, place.start_line, place.start_col or 0, flow.sink.kind)


class AnalyseTaintStage:
    """Taint analysis of Python, JavaScript and TypeScript projects (E17-02, E17-03)."""

    name = "analyse-taint"
    version = "14"
    requires = frozenset({keys.FILES, keys.SYMBOLS})
    optional_requires = frozenset({keys.AST, keys.CALL_GRAPH})
    provides = frozenset(
        {keys.CANDIDATES_RAW, keys.TAINT_COVERAGE, keys.REACHABLE, keys.TAINT_EFFECTS}
    )
    category = StageCategory.ANALYSE
    # The catalogues come from the rule packs on disk; lowering and summaries stay in the memo.
    cacheable = False

    def __init__(self, packs: tuple[RulePack, ...] | list[RulePack] | None = None) -> None:
        self._packs = packs

    def run(self, ctx: RunContext) -> None:
        """Publish this stage's part of ``candidates.raw``."""
        if not ctx.config.engines.native.taint:
            _log.info("native_taint_disabled")
            ctx.artefacts.put_part(keys.CANDIDATES_RAW, self.name, [])
            ctx.artefacts.put(keys.TAINT_COVERAGE, TaintCoverage())
            ctx.artefacts.put(keys.REACHABLE, [])
            ctx.artefacts.put(keys.TAINT_EFFECTS, TaintEffects())
            return
        catalogues = self._catalogues(ctx)
        project = load_project(ctx)
        loaded = project.files
        candidates, coverage = self._analyse(ctx, project, catalogues)
        ctx.emit_progress(len(loaded), len(loaded), "files")
        ctx.artefacts.put_part(keys.CANDIDATES_RAW, self.name, candidates)
        ctx.artefacts.put(keys.TAINT_COVERAGE, coverage)

    def _catalogues(self, ctx: RunContext) -> tuple[Catalogue, ...]:
        packs = self._packs if self._packs is not None else load_packs(ctx.config)
        return tuple(catalogue for pack in packs for catalogue in pack.catalogues)

    def _analyse(
        self, ctx: RunContext, project: LoadedProject, catalogues: tuple[Catalogue, ...]
    ) -> tuple[list[Candidate], TaintCoverage]:
        """Summaries over the whole project first, then every function with them."""
        settings = ctx.config.taint
        block = settings.unknown_callee == "block"
        loaded, index = project.files, project.index
        packages = index.packages()
        own_classes = index.class_names()
        bindings = project.bindings(catalogues)
        named = {name for item in catalogues for e in item.items() for name in e.requires}
        cache = SummaryCache(
            ctx.memo,
            {
                item.module.path: memo_key(
                    item.key,
                    *sorted(bindings[item.module.path].internal),
                    "origins",
                    *bindings[item.module.path].origins_in(item.module.functions),
                )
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
                declared=declared_functions(ctx, "sanitiser"),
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
        ctx.artefacts.put(keys.TAINT_EFFECTS, self._effects(ctx, index, summaries))
        lines_by_path = {item.module.path: item.lines for item in loaded}
        found: list[tuple[LoadedFile, IRFunction, int, FlowWitness]] = []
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
        kept = self._cap(_marked_on_every_way(found), settings.max_paths_per_sink)
        if ctx.config.engines.native.authz:  # the next stage reads the same project
            hand_over(ctx, project)
        candidates: list[Candidate] = []
        grouped: dict[tuple[str, int], list[FlowWitness]] = {}
        owners: dict[tuple[str, int], tuple[LoadedFile, IRFunction]] = {}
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
    def _effects(
        ctx: RunContext, index: ProjectIndex, summaries: Mapping[FunctionKey, FunctionSummary]
    ) -> TaintEffects:
        """What the stubs of a payload may say about a callee; nothing when no model is asked."""
        if not ctx.config.llm.enabled:
            return TaintEffects()
        try:
            return effects_of(index, summaries)
        except Exception:  # noqa: BLE001 - a stub is extra; the analysis must not fail for it
            _log.warning("taint_effects_failed")
            return TaintEffects()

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
        found: list[tuple[LoadedFile, IRFunction, int, FlowWitness]], limit: int
    ) -> list[tuple[LoadedFile, IRFunction, int, FlowWitness]]:
        """At most ``limit`` flows per sink occurrence across the project, the shortest first."""
        groups: dict[
            tuple[str, int, int, str], list[tuple[LoadedFile, IRFunction, int, FlowWitness]]
        ] = {}
        for entry in found:
            loc = entry[3].sink_location
            groups.setdefault(
                (loc.path, loc.start_line, loc.start_col or 0, entry[3].sink.entry.id), []
            ).append(entry)
        kept: list[tuple[LoadedFile, IRFunction, int, FlowWitness]] = []
        for key in sorted(groups):
            ranked = sorted(groups[key], key=lambda e: (e[3].sort_key, e[0].module.path, e[2]))
            kept.extend(ranked[:limit])
        return kept

    @staticmethod
    def _function(  # noqa: PLR0917 - one call site; a bundle type would only rename the list
        ctx: RunContext,
        item: LoadedFile,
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


__all__ = ["LANGUAGES", "TAINT_ENGINE", "AnalyseTaintStage", "candidates_for"]
