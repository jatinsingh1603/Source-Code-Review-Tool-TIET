"""The rate stage: candidates and their restored verdicts become rated findings.

Owning epic: E13. MVP; extended by E29: every finding now carries a CVSS v4.0 and v3.1 vector and
score proposed from its weakness family and adjusted with code evidence, an OWASP risk rating, a
cell on the five-by-five matrix (``impact.level`` and ``likelihood.level``), a severity under the
configurable policy (``codekavach.risk.severity``), and its OWASP Top 10, ASVS, CAPEC, CWE Top 25
and compliance references with default remediation text from the knowledge base under ``data/``.
When the knowledge base is unavailable the rating still runs with a generic family.

Deterministic findings are never discarded (``docs/research/INSIGHTS.md`` section 2.2 item 3). A
verdict that calls a candidate not vulnerable leaves the severity and the status alone, because the
lifecycle (E02-16) gives no model a path to ``false_positive``: only a human may set it. What the
verdict changes is the finding's confidence (``codekavach.risk.confidence``), which ranks it lower,
and its provenance records the answer and the reasoning. A scan in which the model dismisses
everything therefore still reports every deterministic finding. With no restored verdicts at all
(the model was disabled, blocked or failed) every candidate still becomes a finding.
"""

from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import date
from pathlib import Path
from typing import Final, Literal

from pydantic import JsonValue

from codekavach import __version__
from codekavach.analysis.aggregate.rule_files import scanned_directory
from codekavach.analysis.decisions import (
    by_candidate,
    decisions_of,
    rewritten_by_the_change,
)
from codekavach.analysis.iac.directives import RULE_DIRECTIVE, RULE_HIDDEN_TEXT
from codekavach.analysis.secrets.mask import mask_secret_values
from codekavach.analysis.taint.stage import LANGUAGES as TAINT_LANGUAGES
from codekavach.config.models.llm import ProviderKind
from codekavach.config.models.root import Settings
from codekavach.core.cwe import load_cwe_list
from codekavach.core.log import get_logger
from codekavach.core.models.candidate import Candidate
from codekavach.core.models.canonical import sha256_hex
from codekavach.core.models.change import AggregateDecisions, ChangeSet, FindingDecision
from codekavach.core.models.check import EvidenceCheck, VerdictCheck
from codekavach.core.models.disclosure import DisclosureRows
from codekavach.core.models.discovery import DiscoveryResults
from codekavach.core.models.enums import (
    CandidateKind,
    Confidence,
    DetectionOrigin,
    FindingStatus,
    Language,
    PrivacyLevel,
)
from codekavach.core.models.evidence import Evidence, SnippetLine
from codekavach.core.models.finding import (
    EngineRef,
    Finding,
    Impact,
    Likelihood,
    LLMReviewRef,
    Provenance,
    ReviewContextRequest,
)
from codekavach.core.models.ids import ScanId, new_finding_id
from codekavach.core.models.location import Location
from codekavach.core.models.summary import (
    EgressTotals,
    ScanSummary,
    SnapshotState,
    TaintCoverage,
)
from codekavach.core.models.text import RawCode
from codekavach.core.models.timeutil import utc_now
from codekavach.core.notices import (
    CHANGED_NOT_READ,
    DECISIONS_EXPIRED,
    DECISIONS_NOT_USED,
    NOT_REVIEWED,
    NOT_SENT,
    SETTLED,
    STEP_FAILED,
    VAULT_CLOSED,
    WITHHELD_BY_POLICY,
    changed_not_read_notice,
    code_findings_not_reviewed,
    decisions_expired_notice,
    decisions_not_used_notice,
    vault_remedy,
)
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.context import RunContext
from codekavach.core.pipeline.items import LLM_OUTPUT_INVALID, guard_extra, guard_item
from codekavach.core.pipeline.result import failed_stages, gaps
from codekavach.core.pipeline.stage import StageCategory
from codekavach.core.store.base import ArtefactTypeError
from codekavach.core.store.usage import replace_notice, write_review
from codekavach.ingest.encoding import read_source_text
from codekavach.ingest.models import SourceFile
from codekavach.privacy.egress.ledger import open_reader
from codekavach.privacy.policy.records import PolicyDecisionRow
from codekavach.privacy.restore.models import RestoredVerdict
from codekavach.risk.assets import AssetProfile
from codekavach.risk.context import RatingContext
from codekavach.risk.cwe import CweMapping, CweOrigin, settle
from codekavach.risk.details import MAX_MAPPINGS, RatingDetails
from codekavach.risk.exploit import (
    DependencySignals,
    ExploitSnapshot,
    SnapshotError,
    dependency_signals,
)
from codekavach.risk.gate import with_gates
from codekavach.risk.ranking import apply_verdict
from codekavach.risk.rating import RatingEngine
from codekavach.risk.severity import load_policy, policy_from_settings
from codekavach.risk.taxonomy.loader import Editions, load_knowledge_base
from codekavach.risk.taxonomy.mapper import EMPTY, Annotations, StandardsAnnotator
from codekavach.risk.taxonomy.standards import MODEL_WEAKNESSES, CodeFacts

_log = get_logger(__name__)

RATE_FAILED: Final = "rate_failed"
REACHED_KINDS: Final = frozenset({CandidateKind.VULNERABILITY, CandidateKind.HOTSPOT})
"""The findings about what code does, rather than about a file, a package or a secret in it."""
NATIVE_ENGINES: Final = "codekavach"
"""The engine names of this product start with it; every other engine is a third party's."""
OFFLINE_KINDS: Final = frozenset({ProviderKind.MOCK, ProviderKind.REPLAY})
VERIFY_STAGE: Final = "verify"
MAX_SHOWN_EXAMPLE: Final = 3500  # with the longest guidance it still fits a finding's remediation


def _restored(ctx: RunContext) -> dict[str, RestoredVerdict]:
    if not ctx.artefacts.has(keys.VERDICTS_RESTORED):
        return {}
    try:
        items = ctx.artefacts.get_list(keys.VERDICTS_RESTORED, RestoredVerdict)
    except ArtefactTypeError:
        value = ctx.artefacts.get_object(keys.VERDICTS_RESTORED)
        items = (
            [item for item in value if isinstance(item, RestoredVerdict)]
            if isinstance(value, list)
            else []
        )
    return {str(item.candidate_id): item for item in items}


def _checks(ctx: RunContext) -> dict[str, EvidenceCheck]:
    """What the verify stage found, by candidate; empty when it did not run."""
    if not ctx.artefacts.has(keys.VERDICT_CHECKS):
        return {}
    items = ctx.artefacts.get_list(keys.VERDICT_CHECKS, VerdictCheck)
    return {str(item.candidate_id): item.check for item in items}


def _unchecked(verdict: RestoredVerdict | None) -> EvidenceCheck | None:
    """What stands for the check of ``verdict`` when the verify stage broke down.

    An error must not be a way to rank a finding lower, so a dismissal nobody could test is set
    aside, as the stage itself does when the check of one answer fails.
    """
    if verdict is None or verdict.is_vulnerable is not False:
        return None
    return EvidenceCheck(rationale="unsupported", problem="check_failed", dismissal_set_aside=True)


def remediation_text(verdict: RestoredVerdict, check: EvidenceCheck | None) -> str:
    """The model's guidance and its corrected code, with what the check says about the code.

    Code in which the same flaw was found again is left out: only the guidance is shown.
    """
    parts = [verdict.remediation.strip()]
    example = verdict.secure_example
    if example is not None and len(example.code) > MAX_SHOWN_EXAMPLE:
        parts.append("The model also wrote a corrected example. It is too long to show here.")
    elif example is not None and check is not None and check.example == "still_present":
        parts.append(
            "The model also wrote a corrected example. It is left out, because "
            f"{check.example_text}."
        )
    elif example is not None:
        language = "".join(ch for ch in example.language.lower() if ch.isascii() and ch.isalnum())
        code = example.code.replace("```", "'''")
        said = (check.example_text if check is not None else "") or "could not be checked"
        parts.append(f"Secure example:\n```{language}\n{code}\n```\nCheck of this example: {said}.")
    return "\n\n".join(part for part in parts if part)


def steered_dismissal(verdict: RestoredVerdict) -> bool:
    """True for a "not vulnerable" about code that holds text written for the model (E24-01).

    Such text can be what brought the answer about, so the answer decides nothing: the finding
    keeps its rank and asks for a person.
    """
    return (
        verdict.is_vulnerable is False
        and verdict.provenance is not None
        and verdict.provenance.injection_suspected
    )


def _review_ref(
    usable: RestoredVerdict, check: EvidenceCheck | None = None, *, steered: bool = False
) -> LLMReviewRef | None:
    """The review of a finding, from the request that produced the verdict; never guessed."""
    source = usable.provenance
    if source is None:
        _log.warning("rate_verdict_without_provenance")
        return None
    undecided = usable.is_vulnerable is None
    abstract = source.level is PrivacyLevel.L4
    asked = usable.needs_context if undecided else ()
    return LLMReviewRef(
        provider=source.provider,
        model=source.model,
        task=source.task,
        prompt_version=source.prompt_version,
        prompt_hash=source.prompt_hash,
        level=source.level,
        ledger_seq=source.ledger_seq,
        from_cache=source.from_cache,
        context_rounds=source.context_rounds,
        injection_suspected=source.injection_suspected,
        steered_dismissal=steered,
        is_vulnerable=usable.is_vulnerable,
        confidence=usable.confidence,
        reasoning=usable.reasoning[:4000],
        consensus=usable.consensus,
        others=usable.others,
        exploit_preconditions=usable.exploit_preconditions[:5],
        missing_facts=tuple(item.symbol for item in asked)[:9] if abstract else (),
        context_requests=()
        if abstract
        else tuple(
            ReviewContextRequest(
                kind=item.kind, symbol=item.symbol[:512], reason=item.reason[:1000]
            )
            for item in asked[:3]
        ),
        discovered=usable.discovered[:5],
        check=check,
    )


def _discovery(ctx: RunContext) -> DiscoveryResults | None:
    """What the model suggested where no rule fired; ``None`` when nothing was restored."""
    if not ctx.artefacts.has(keys.DISCOVERY):
        return None
    return ctx.artefacts.get(keys.DISCOVERY, DiscoveryResults)


def _context_figures(ctx: RunContext) -> tuple[int, int]:
    """The context rounds of the scan and the pieces of code they added, as recorded."""
    if not ctx.artefacts.has(keys.DISCLOSED):
        return 0, 0
    rows = ctx.artefacts.get(keys.DISCLOSED, DisclosureRows)
    return int(rows.get("context_rounds")), int(rows.get("context_expansions"))


def _taint_coverage(ctx: RunContext) -> TaintCoverage:
    """What taint analysis did not follow, as its stage recorded; nothing when it did not run."""
    if not ctx.artefacts.has(keys.TAINT_COVERAGE):
        return TaintCoverage()
    return ctx.artefacts.get(keys.TAINT_COVERAGE, TaintCoverage)


CODE_STAGES: Final = frozenset({"analyse-rules", "analyse-taint", "analyse-secrets", "analyse-iac"})
"""The stages that read the code itself and record what they could not finish by file or rule."""


def _left_out(ctx: RunContext) -> tuple[tuple[str, int], ...]:
    """Files and directories nothing looked at, by reason, as ingest and parse recorded them."""
    counts: Counter[str] = Counter()
    record = _record(ctx, keys.INGEST_COVERAGE)
    skipped = record.get("skipped")
    if isinstance(skipped, dict):
        counts.update({str(key): int(str(value)) for key, value in skipped.items()})
    counts["outside_diff"] = int(str(record.get("diff_excluded") or 0))
    counts["outside_subproject"] = int(str(record.get("subproject_excluded") or 0))
    submodules = record.get("submodules_not_scanned")
    counts["submodule"] = len(submodules) if isinstance(submodules, list) else 0
    failures = ctx.item_failures.snapshot()
    counts["not_parsed"] = len({item.item_id for item in failures if item.stage == "parse"})
    files, rules = set[str](), set[str]()
    for item in failures:
        if item.stage in CODE_STAGES:  # ``file:<hash>``, ``file:<hash>:<function>`` or a rule id
            kind, _, rest = item.item_id.partition(":")
            files.update({rest.partition(":")[0]} if kind == "file" else ())
            rules.update({item.item_id} if kind != "file" else ())
    counts["partly_analysed"], counts["rule_failed"] = len(files), len(rules)
    return tuple(sorted((key, count) for key, count in counts.items() if count))


# What a stage says of a whole file that it did not look at. A rule or a function that took too long
# is no such file: the other rules and functions were looked at, and the coverage notes name it. Nor
# is a configuration file one check could not read, as a template with placeholders.
_NOT_LOOKED_AT: Final[Mapping[str, frozenset[str]]] = {
    "parse": frozenset(
        {"unreadable", "too_large", "parse_timeout", "grammar_unavailable", "too_many_errors"}
    ),
    "analyse-rules": frozenset({"unreadable", "too_large", "matcher_failed"}),
    "analyse-secrets": frozenset({"unreadable", "detector_failed"}),
    "analyse-iac": frozenset({"unreadable", "too_large"}),
}


def _changed_unread(ctx: RunContext, files: Sequence[SourceFile]) -> int:
    """How many source files of the change nothing looked at; also told to the readers of the scan.

    Ingest names the files it could not read. A file can be read and still be too large to parse or
    no code the grammar knows, so a changed file that a stage gave up on as a whole counts as well.
    """
    if not ctx.artefacts.has(keys.CHANGE_SET):
        return 0
    change = ctx.artefacts.get(keys.CHANGE_SET, ChangeSet)
    if not change.asked:
        return 0
    failed = {
        item.item_id.partition(":")[2]
        for item in ctx.item_failures.snapshot()
        if item.error_code in _NOT_LOOKED_AT.get(item.stage, ())
    }
    touched = change.by_path()
    unread = {*change.unread} | {
        file.path
        for file in files
        if file.sha256[:16] in failed and (file.path in touched or not change.resolved)
    }
    if ctx.state_dir is not None:
        notice = changed_not_read_notice(len(unread), compared=change.resolved) if unread else None
        replace_notice(ctx.state_dir, str(ctx.scan_id), CHANGED_NOT_READ, notice)
    return len(unread)


def _record(ctx: RunContext, key: str) -> dict[str, JsonValue]:
    value = ctx.artefacts.get_json(key) if ctx.artefacts.has(key) else None
    return value if isinstance(value, dict) else {}


def _uncovered(
    ctx: RunContext, files: Sequence[SourceFile]
) -> tuple[tuple[tuple[str, int], ...], tuple[tuple[str, int], ...]]:
    """The scanned files without any code analysis, and those without data-flow analysis.

    An analysis the settings switched off is stated as such by the report, not per language.
    """
    if not ctx.artefacts.has(keys.RULES_COVERAGE):
        return (), ()
    names = ctx.artefacts.get_json(keys.RULES_COVERAGE)
    ruled = {str(name) for name in names} if isinstance(names, list) else set()
    native = ctx.config.engines.native
    nothing: Counter[str] = Counter()
    rules_only: Counter[str] = Counter()
    for file in files:
        language = file.language
        if not language.is_programming_language or (language in TAINT_LANGUAGES and native.taint):
            continue
        if language.value in ruled:
            rules_only[language.value] += native.taint
        else:
            nothing[language.value] += native.rules
    unsupported = _record(ctx, keys.INGEST_COVERAGE).get("unsupported")
    if isinstance(unsupported, dict):
        nothing.update({str(key): int(str(value)) for key, value in unsupported.items()})
    return _ranked(nothing), _ranked(rules_only)


def _ranked(counts: Counter[str]) -> tuple[tuple[str, int], ...]:
    return tuple(sorted((+counts).items(), key=lambda pair: (-pair[1], pair[0])))


def _totals(ctx: RunContext) -> EgressTotals:
    if ctx.state_dir is None:
        return EgressTotals.empty()
    try:
        return open_reader(ctx.state_dir, settings=ctx.config).totals(ctx.scan_id)
    except Exception:  # noqa: BLE001 - no readable ledger means nothing is claimed to have left
        return EgressTotals.empty()


# E24-01: text planted for a model reviewer is reported by file, line and a SHA-256 of the line,
# never quoted, so a report, an export or a synced issue cannot carry the instruction onward.
WITHHELD_EXCERPT_RULES: Final = frozenset({RULE_DIRECTIVE, RULE_HIDDEN_TEXT})


def withheld_evidence(source: RawCode, location: Location, language: Language) -> Evidence:
    """Evidence whose only line names the SHA-256 of the flagged line instead of quoting it."""
    lines = source.expose().splitlines()
    line = lines[location.start_line - 1] if location.start_line <= len(lines) else ""
    text = f"[line withheld: text addressed to a language model, sha256 {sha256_hex(line)}]"
    return Evidence(
        location=location.model_copy(update={"end_line": location.start_line}),
        language=language,
        lines=(SnippetLine(number=location.start_line, text=RawCode(text)),),
        masked=True,
    )


def _evidence(
    candidate: Candidate,
    root: Path,
    cache: dict[str, RawCode | None],
    settings: Settings | None = None,
) -> tuple[Evidence, ...]:
    """Snippets cut from the original files, so they carry real names and real line numbers."""
    items: list[Evidence] = []
    for location in candidate.locations:
        if location.path not in cache:
            try:
                text = read_source_text(root / location.path)
            except OSError:
                cache[location.path] = None
            else:
                if settings is not None:
                    # Credential values never reach a report: mask every detected secret.
                    text = mask_secret_values(text, location.path, candidate.language, settings)
                cache[location.path] = RawCode(text)
        source = cache[location.path]
        if source is None:
            continue
        if candidate.rule_id in WITHHELD_EXCERPT_RULES:
            items.append(withheld_evidence(source, location, candidate.language))
            continue
        try:
            item = Evidence.from_source(source, location, language=candidate.language)
            items.append(item.model_copy(update={"masked": True}) if settings else item)
        except ValueError:
            continue
    return tuple(items)


class Rater:
    """The rating engine and standards annotator shared by every finding of one run.

    Everything ``[risk]`` configures is read here once: the severity policy, the asset profile and
    the exploit snapshot, which is loaded when the first dependency finding asks for it.
    """

    def __init__(self, settings: Settings) -> None:
        lists = settings.risk.taxonomy
        knowledge_base = load_knowledge_base(
            editions=Editions(lists.owasp_edition, lists.cwe_top25_edition)
        )
        self._published = load_cwe_list()
        self._risk = settings.risk
        policy = load_policy(base=policy_from_settings(settings.risk.severity))
        self.engine = RatingEngine(knowledge_base, policy=policy)
        self.assets = AssetProfile.from_settings(settings.risk)
        self.snapshot_state: SnapshotState | None = None
        self.snapshot_date: date | None = None
        self._snapshot: ExploitSnapshot | None = None
        self.annotator = StandardsAnnotator(knowledge_base) if knowledge_base else None
        self.android = False
        """Whether the scanned project holds an Android manifest; the stage says so."""
        # Unmasked text read only for the context heuristics; kept apart from the evidence cache,
        # which holds secret-masked text, so a report never receives unmasked code from here.
        self.raw: dict[str, RawCode | None] = {}

    def signals(self, candidate: Candidate) -> DependencySignals | None:
        """The exploit signals of a dependency finding, ``None`` for any other."""
        if candidate.kind is not CandidateKind.DEPENDENCY:
            return None
        mission = self.assets.criticality_for(candidate.locations[0].path)
        return dependency_signals(candidate, self._exploits(), mission)

    def _exploits(self) -> ExploitSnapshot | None:
        configured = self._risk.exploit
        if configured.snapshot_dir is None or self.snapshot_state is not None:
            return self._snapshot
        try:
            self._snapshot = ExploitSnapshot.load(configured.snapshot_dir)
        except (SnapshotError, OSError, UnicodeDecodeError) as error:
            self.snapshot_state = "unreadable"
            _log.warning("exploit_snapshot_unreadable", reason=type(error).__name__)
            return None
        stale = self._snapshot.is_stale(utc_now().date(), configured.max_snapshot_age_days)
        self.snapshot_date = self._snapshot.snapshot_date
        self.snapshot_state = "stale" if stale else "current"
        return self._snapshot

    def weaknesses(
        self, candidate: Candidate, answered: tuple[int, ...]
    ) -> tuple[tuple[int, ...], tuple[CweMapping, ...]]:
        """The CWEs of a finding under MITRE's guidance: those of the rule, else of the model."""
        named = tuple(candidate.cwe) or answered
        if self._published is None:
            return named, ()
        native = candidate.engine.startswith(NATIVE_ENGINES)
        origin: CweOrigin = "model" if not candidate.cwe else "rule" if native else "engine"
        return settle(named, self._published, origin=origin)

    def annotations(
        self, cwe: tuple[int, ...], candidate: Candidate, context: RatingContext
    ) -> Annotations:
        """The taxonomy fields of ``cwe`` in ``candidate`` (empty without a knowledge base)."""
        if self.annotator is None:
            return EMPTY
        about_code = candidate.kind in REACHED_KINDS
        facts = CodeFacts.of(
            candidate.locations[0].path,
            candidate.language.value,
            network=about_code and context.entry_point == "network",
            android=self.android,
            model=(about_code and context.calls_model) or not MODEL_WEAKNESSES.isdisjoint(cwe),
        )
        return self.annotator.annotations(cwe, facts)


def _source(root: Path, path: str, cache: dict[str, RawCode | None]) -> RawCode | None:
    if path not in cache:
        try:
            text = read_source_text(root / path)
        except OSError:
            cache[path] = None
        else:
            cache[path] = RawCode(text)
    return cache[path]


def _context(
    ctx: RunContext,
    candidate: Candidate,
    cwe: tuple[int, ...],
    rater: Rater,
    signals: DependencySignals | None,
) -> RatingContext:
    path = candidate.locations[0].path

    def file_text(path: str) -> str | None:
        source = _source(ctx.source_root, path, rater.raw)
        return None if source is None else source.expose()

    def read_line(path: str, line: int) -> str | None:
        text = file_text(path)
        if text is None:
            return None
        lines = text.splitlines()
        return lines[line - 1] if 0 < line <= len(lines) else None

    context = RatingContext.for_candidate(
        candidate,
        read_line=read_line,
        file_text=file_text,
        asset_criticality=rater.assets.criticality_for(path),
        asset_known=rater.assets.rule_for(path) is not None,
        asset_data_classes=rater.assets.data_classes_for(path),
    )
    if signals is not None:
        context = context.evolve(kev=bool(signals.kev), epss=signals.epss)
    return context if context.cwe == cwe else context.evolve(cwe=cwe)


def _details(
    signals: DependencySignals | None, mapping: tuple[CweMapping, ...], catalogue: str | None
) -> RatingDetails:
    """What the report shows about the exploitation of a dependency's CVEs, and about the CWEs."""
    details = RatingDetails(
        cwe_mapping=mapping[:MAX_MAPPINGS], cwe_catalogue=catalogue if mapping else None
    )
    if signals is None:
        return details
    decided = signals.decision is not None
    return details.evolve(
        epss=signals.epss,
        epss_percentile=signals.epss_percentile,
        kev=signals.kev,
        kev_date_added=signals.kev_date_added,
        lev=signals.lev,
        ssvc_decision=signals.decision,
        ssvc_exploitation=signals.exploitation if decided else None,
        ssvc_automatable=signals.automatable if decided else None,
    )


def _likelihood_rationale(rating_owasp_band: str, has_path: bool, entry: str) -> str:
    parts = [f"OWASP likelihood {rating_owasp_band}"]
    if entry != "unknown":
        parts.append(f"entry point {entry}")
    parts.append("confirmed source-to-sink path" if has_path else "pattern match without a path")
    return "; ".join(parts)


def unsupported_dismissal(
    verdict: RestoredVerdict, candidate: Candidate, *, requires_citation: bool
) -> bool:
    """True for a dismissal that may not lower a high-confidence finding (E24-01).

    With ``llm.defence.dismissal_requires_citation`` on, a model that calls a candidate the
    engine rated high confidence "not vulnerable" must point at a line of the material that is
    still anchored after restoration; an answer that cites none leaves the finding as it was.
    """
    return (
        requires_citation
        and verdict.is_vulnerable is False
        and not verdict.cited_locations
        and candidate.engine_confidence is Confidence.HIGH
    )


def build_finding(
    ctx: RunContext,
    candidate: Candidate,
    verdict: RestoredVerdict | None,
    *,
    cache: dict[str, RawCode | None],
    rater: Rater | None = None,
    check: EvidenceCheck | None = None,
    decision: FindingDecision | None = None,
) -> Finding:
    """One finding from ``candidate`` and, when it has a usable answer, its restored verdict.

    A dismissal that ``check`` set aside, or that text in the code may have brought about
    (``steered_dismissal``), counts as an answer without a verdict. ``decision`` is the
    suppression or baseline entry that names it; the finding stays, and its status says whether the
    entry is in effect.
    """
    rater = rater or Rater(ctx.config)
    usable = verdict if verdict is not None and not verdict.verdict_dropped else None
    steered = usable is not None and steered_dismissal(usable)
    if usable is not None and (steered or (check is not None and check.dismissal_set_aside)):
        usable = usable.evolve(is_vulnerable=None)
    if steered:
        _log.info("llm_dismissal_set_aside", reason="injection_suspected")
    cwe, mapping = rater.weaknesses(candidate, tuple(usable.cwe) if usable else ())
    signals = rater.signals(candidate)
    context = _context(ctx, candidate, cwe, rater, signals)
    votes = usable.consensus if usable is not None else None
    applied = apply_verdict(
        candidate,
        usable,
        cited=bool(usable.cited_locations) if usable else False,
        requires_citation=ctx.config.llm.defence.dismissal_requires_citation,
        sanitiser_inadequate=context.sanitiser_inadequate,
        agreement=votes.agreement if votes is not None else 1.0,
        llm_weight=ctx.config.risk.confidence.llm_weight,
    )
    counted = None if applied.disposition == "ignored" else usable
    if applied.disposition == "ignored":
        _log.info("llm_dismissal_ignored", reason="no_cited_line")
    confidence = applied.confidence  # a dismissal ranks lower; status is untouched
    rating = rater.engine.rate(
        context,
        confidence=confidence,
        model_is_vulnerable=counted.is_vulnerable if counted else None,
        model_confidence=counted.confidence if counted else None,
    )
    severity = rating.severity
    emit_v31 = ctx.config.risk.cvss.emit_v31
    notes = rater.annotations(cwe, candidate, context)
    review = _review_ref(usable, check, steered=steered) if usable is not None else None
    impact_narrative = (usable.impact if usable else "") or (
        f"CVSS v4.0 {rating.cvss4_score} ({rating.nomenclature}); "
        f"OWASP impact {rating.owasp.impact_band}"
    )
    first_line = (candidate.message.splitlines() or [""])[0].strip()
    title = (first_line or candidate.rule_id)[:200]
    return Finding(
        id=new_finding_id(),
        title=title,
        severity=severity,
        cvss4_vector=rating.cvss4.to_string(),
        cvss4_score=rating.cvss4_score,
        cvss31_vector=rating.cvss31.to_string() if emit_v31 else None,
        cvss31_score=rating.cvss31_score if emit_v31 else None,
        cwe=cwe,
        owasp=notes.owasp,
        compliance=notes.compliance,
        taxonomy=(
            *notes.taxonomy,
            *_details(signals, mapping, rating.knowledge_base_version).to_taxonomy_refs(),
        ),
        references=notes.references,
        risk=rating.to_risk(),
        locations=candidate.locations,
        evidence=_evidence(candidate, ctx.source_root, cache, ctx.config),
        impact=Impact(level=rating.cell.impact_level, narrative=impact_narrative[:4000]),
        likelihood=Likelihood(
            level=rating.cell.likelihood_level,
            rationale=_likelihood_rationale(
                rating.owasp.likelihood_band, context.has_taint_path, context.entry_point
            )[:2000],
        ),
        remediation=((remediation_text(usable, check) if usable else "") or notes.remediation)[
            :8000
        ],
        status=(
            FindingStatus.SUPPRESSED
            if decision is not None and decision.in_effect
            else FindingStatus.OPEN
        ),
        change=candidate.change,
        decision=decision,
        provenance=Provenance(
            origin=DetectionOrigin.DETERMINISTIC,
            scan_id=ScanId(ctx.scan_id),
            candidate_ids=(candidate.id,),
            engines=(
                EngineRef(
                    engine=candidate.engine,
                    rule_id=candidate.rule_id,
                    engine_version=candidate.engine_version,
                ),
            ),
            llm_reviews=() if review is None else (review,),
            codekavach_version=__version__,
        ),
        fingerprint=candidate.fingerprint,
        fingerprint_path=candidate.fingerprint_basis.path if candidate.fingerprint_basis else None,
        earlier_fingerprints=candidate.earlier_fingerprints,
        confidence=confidence,
        description=candidate.message,
        taint_path=candidate.taint_path,
        kind=candidate.kind,
        language=candidate.language,
        created_at=utc_now(),
        first_seen_scan_id=ScanId(ctx.scan_id),
    )


def _decisions(ctx: RunContext) -> dict[str, FindingDecision]:
    """What a suppression or the baseline says about a candidate, by its id."""
    if not ctx.artefacts.has(keys.DECISIONS):
        return {}
    found = ctx.artefacts.get(keys.DECISIONS, AggregateDecisions)
    return {str(item.candidate_id): item.decision for item in found.decisions}


# Kinds that come with no code or configuration of the application to show a model.
WITHOUT_CODE: Final = frozenset({CandidateKind.SECRET, CandidateKind.DEPENDENCY})


# The stages between a candidate and its verdict; one that fails leaves every finding unreviewed.
REVIEW_STEPS: Final = frozenset({"privacy-prepare", "llm-review", "restore"})


# The errors of a vault that did not open, by name: this package may not import the vault (I3).
_VAULT_PROBLEMS: Final[Mapping[str, Literal["no_key", "wrong_key", "unusable"]]] = {
    "KeySourceUnavailable": "no_key",
    "VaultKeyError": "wrong_key",
    "VaultFormatError": "unusable",
    "VaultBusyError": "unusable",
    "ChangePendingError": "unusable",
}


def _vault_error(ctx: RunContext) -> str | None:
    """The error that kept the vault closed for ``privacy-prepare``, by its type name."""
    return next(
        (
            run.error_type
            for run in ctx.stage_runs()
            if run.stage == "privacy-prepare" and run.error_type in _VAULT_PROBLEMS
        ),
        None,
    )


def unreviewed(
    ctx: RunContext, candidates: Sequence[Candidate], verdicts: dict[str, RestoredVerdict]
) -> tuple[int, Counter[str]]:
    """The code findings of the scan, and why the model gave no answer about some of them."""
    answered = {key for key, verdict in verdicts.items() if not verdict.verdict_dropped}
    dropped = verdicts.keys() - answered
    failed = {item.item_id: item.error_code for item in ctx.item_failures.snapshot()}
    code = [
        str(each.id)
        for each in candidates
        if each.kind not in WITHOUT_CODE and failed.get(str(each.id)) not in SETTLED
    ]
    withheld: set[str] = set()
    if ctx.artefacts.has(keys.POLICY_DECISIONS):
        rows = ctx.artefacts.get_list(keys.POLICY_DECISIONS, PolicyDecisionRow)
        withheld = {str(row.candidate_id) for row in rows if row.withheld}
    left = [key for key in code if key not in answered]
    otherwise = NOT_SENT if ctx.no_send else "no_answer"
    if any(run.stage in REVIEW_STEPS and run.error_code for run in ctx.stage_runs()):
        otherwise = STEP_FAILED if _vault_error(ctx) is None else VAULT_CLOSED
    return len(code), Counter(
        LLM_OUTPUT_INVALID
        if key in dropped
        else WITHHELD_BY_POLICY
        if key in withheld
        else failed.get(key, otherwise)
        for key in left
    )


def _tell_unreviewed(
    ctx: RunContext, candidates: Sequence[Candidate], verdicts: dict[str, RestoredVerdict]
) -> None:
    """Keep with the scan how many code findings the model did not see, for every reader of it.

    Not for a scan without a model, for the dry run of a provider that answers on this machine, and
    not for the review of chosen findings, which leaves the others out on purpose.
    """
    llm = ctx.config.llm
    if ctx.state_dir is None or not llm.enabled or llm.review_only:
        return
    if ctx.config.privacy.level is PrivacyLevel.L0 and llm.local_review() is None:
        return
    chosen = (llm.selected_provider(), *llm.panel())
    offline = all(each.kind in OFFLINE_KINDS for _, each in chosen)
    if ctx.no_send and offline:
        return
    total, reasons = unreviewed(ctx, candidates, verdicts)
    vault, error = ctx.config.privacy.vault, _vault_error(ctx)
    remedy = (
        None
        if error is None
        else vault_remedy(
            str(vault.key_source),
            vault.passphrase,
            problem=_VAULT_PROBLEMS.get(error, "unusable"),
        )
    )
    notice = code_findings_not_reviewed(total, reasons, remedy=remedy) if reasons else None
    replace_notice(ctx.state_dir, str(ctx.scan_id), NOT_REVIEWED, notice)
    by_model = not offline or llm.local_review() is not None
    write_review(ctx.state_dir, str(ctx.scan_id), total, reasons, by_model=by_model)


def _gated(
    ctx: RunContext, findings: list[Finding], candidates: Sequence[Candidate]
) -> list[Finding]:
    """``findings`` with what each does by the gate rules and the decisions of the team."""
    decisions = decisions_of(ctx)
    result = with_gates(
        findings,
        ctx.config.gate,
        ctx.config.scan.fail_on,
        decisions.items,
        today=utc_now().date(),
        directory=scanned_directory(ctx),
        declared=by_candidate(candidates),
        changed=rewritten_by_the_change(ctx, decisions),
    )
    expired = sum(
        1 for f in result if f.gate and f.gate.decision and f.gate.decision.effect == "expired"
    )
    if ctx.state_dir is not None:
        problem, scan_id = decisions.problem, str(ctx.scan_id)
        not_used = decisions_not_used_notice(problem) if problem else None
        ended = decisions_expired_notice(expired) if expired else None
        with guard_extra(lambda: _log.warning("team_decisions_notice_not_written")):
            replace_notice(ctx.state_dir, scan_id, DECISIONS_NOT_USED, not_used)
            replace_notice(ctx.state_dir, scan_id, DECISIONS_EXPIRED, ended)
    return result


class RateStage:
    """Turns candidates and their restored verdicts into rated findings and a scan summary."""

    name = "rate"
    version = "7"
    requires = frozenset({keys.CANDIDATES})
    optional_requires = frozenset(
        {
            keys.VERDICTS_RESTORED,
            keys.VERDICT_CHECKS,
            keys.POLICY_DECISIONS,
            keys.FILES,
            keys.DISCLOSED,
            keys.DISCOVERY,
            keys.TAINT_COVERAGE,
            keys.RULES_COVERAGE,
            keys.INGEST_COVERAGE,
            keys.CHANGE_SET,
            keys.DECISIONS,
        }
    )
    provides = frozenset({keys.FINDINGS, keys.SCAN_SUMMARY})
    category = StageCategory.RATE
    # The summary states which stages of this very run failed, which is no input artefact.
    cacheable = False

    def run(self, ctx: RunContext) -> None:
        """Publish a finding per candidate that could be built, and a summary of them."""
        candidates = ctx.artefacts.get_list(keys.CANDIDATES, Candidate)
        verdicts = _restored(ctx)
        checks = _checks(ctx)
        broken = VERIFY_STAGE in failed_stages(ctx.stage_runs())
        decisions = _decisions(ctx)
        cache: dict[str, RawCode | None] = {}
        rater = Rater(ctx.config)
        files = (
            ctx.artefacts.get_list(keys.FILES, SourceFile) if ctx.artefacts.has(keys.FILES) else []
        )
        rater.android = any(file.path.endswith("AndroidManifest.xml") for file in files)
        findings: list[Finding] = []
        for candidate in candidates:
            ctx.check_cancelled()
            verdict = verdicts.get(str(candidate.id))
            check = checks.get(str(candidate.id)) or (_unchecked(verdict) if broken else None)
            with guard_item(ctx, str(candidate.id), RATE_FAILED):
                findings.append(
                    build_finding(
                        ctx,
                        candidate,
                        verdict,
                        cache=cache,
                        rater=rater,
                        check=check,
                        decision=decisions.get(str(candidate.id)),
                    )
                )
        findings = _gated(ctx, findings, candidates)
        findings.sort(key=Finding.sort_key)
        rounds, expansions = _context_figures(ctx)
        taint = _taint_coverage(ctx)
        without_rules, without_taint = _uncovered(ctx, files)
        summary = ScanSummary.from_findings(
            findings,
            files_scanned=len(files),
            lines_scanned=sum(file.line_count for file in files),
            candidates_total=len(candidates),
            candidates_reviewed_by_llm=sum(1 for v in verdicts.values() if not v.verdict_dropped),
            egress=_totals(ctx),
            duration_seconds=0.0,
            discovery=_discovery(ctx),
            context_rounds=rounds,
            context_expansions=expansions,
            taint_calls_blocked=taint.calls_blocked,
            taint_functions_unsummarised=taint.functions_unsummarised,
            taint_functions_skipped=taint.functions_skipped,
            exploit_snapshot=rater.snapshot_state,
            exploit_snapshot_date=rater.snapshot_date,
            files_left_out=_left_out(ctx),
            changed_files_unread=_changed_unread(ctx, files),
            fail_on=ctx.config.scan.fail_on,
            fail_on_unread=ctx.config.scan.fail_on_unread,
            analyses_failed=gaps(ctx.stage_runs(), ctx.item_failures.snapshot()),
            files_without_rules=without_rules,
            files_without_taint=without_taint,
        )
        with guard_extra(lambda: _log.warning("not_reviewed_notice_not_written")):
            _tell_unreviewed(ctx, candidates, verdicts)
        _log.info("findings_rated", findings=len(findings), candidates=len(candidates))
        ctx.artefacts.put(keys.FINDINGS, findings)
        ctx.artefacts.put(keys.SCAN_SUMMARY, summary)
