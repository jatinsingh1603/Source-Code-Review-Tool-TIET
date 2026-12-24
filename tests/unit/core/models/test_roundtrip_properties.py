"""Serialisation round-trip and invariant properties P1 to P8 for every exported model (E02-27)."""

from datetime import UTC, datetime
from typing import Annotated, Any, get_args

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from hypothesis.strategies import SearchStrategy
from pydantic import AwareDatetime, PlainSerializer

from codekavach.core import models
from codekavach.core.models import (
    AccessMap,
    AskedRoutes,
    CandidateVerdict,
    ConsensusSummary,
    ContextRequest,
    DiscoveredHotspot,
    DiscoveryAnswer,
    DiscoveryResults,
    Endpoint,
    EngineRef,
    FingerprintBasis,
    FingerprintParts,
    HighlightRange,
    Impact,
    Likelihood,
    LineMapEntry,
    LLMReviewRef,
    ModelDiscovery,
    ModelOpinion,
    ModelReading,
    OtherAnswer,
    PayloadFacts,
    PlaceholderRef,
    Provenance,
    ReachableFunction,
    Reference,
    ReviewContextRequest,
    ReviewHint,
    ReviewProvenance,
    RouteAnswer,
    RouteGuard,
    RouteSuggestion,
    SampleVote,
    SnippetLine,
    StageResult,
    StatusChange,
    Stub,
    TaintStep,
    TaxonomyRef,
    TokenCounts,
)
from codekavach.core.models.access import GuardKind, GuardStatus, OwnershipState, Protection
from codekavach.core.models.base import KavachModel, VersionedModel
from codekavach.core.models.candidate import Candidate
from codekavach.core.models.change import (
    AggregateDecisions,
    BaseAnalysis,
    BaseCandidate,
    CandidateDecision,
    ChangeSet,
    FileChange,
    FindingDecision,
)
from codekavach.core.models.check import (
    EXAMPLE_REASON_WORDS,
    PROBLEM_WORDS,
    EvidenceCheck,
    VerdictCheck,
)
from codekavach.core.models.egress import EgressRecord, EgressRecordV1, EgressRecordV2
from codekavach.core.models.enums import (
    Confidence,
    ContextKind,
    Language,
    PrivacyLevel,
    ScanStatus,
    SegmentRole,
    Severity,
)
from codekavach.core.models.evidence import Evidence
from codekavach.core.models.export import EXPORTED_MODELS
from codekavach.core.models.finding import Finding, RiskRating
from codekavach.core.models.location import CodeRegion, Location
from codekavach.core.models.payload import SanitisedPayload
from codekavach.core.models.scan import Project, Scan
from codekavach.core.models.slice import CodeSlice, SliceRecall, SliceSegment
from codekavach.core.models.summary import EgressTotals, ScanSummary
from codekavach.core.models.taint import TaintPath
from codekavach.core.models.text import RawCode, SanitisedText
from codekavach.core.models.verdict import ClaimedSanitiser, LLMVerdict, SecureExample
from tests.support import factories as f
from tests.support import strategies as s
from tests.support.model_properties import (
    check_all,
    check_p3,
    check_p6,
    check_p7,
    check_p8,
)

VOTES = st.builds(
    SampleVote,
    is_vulnerable=st.sampled_from([True, False, None]),
    confidence=st.sampled_from(Confidence),
    role=st.sampled_from(["sample", "second_look"]),
    ledger_seq=st.none() | st.integers(0, 10_000),
    from_cache=st.booleans(),
    provider=st.sampled_from([None, "mock", "lab"]),
    model=st.sampled_from([None, "mock-1", "org/model:8b"]),
)
OPINIONS = st.builds(
    ModelOpinion,
    provider=st.sampled_from(["mock", "lab"]),
    model=st.sampled_from(["", "org/model:8b"]),
    is_vulnerable=st.sampled_from([True, False, None]),
    confidence=st.none() | st.sampled_from(Confidence),
    samples=st.integers(0, 6),
    failure=st.sampled_from([None, "blocked", "over_budget"]),
)
PROVENANCE = st.builds(
    ReviewProvenance,
    provider=st.just("mock"),
    model=st.just("mock-1"),
    task=st.sampled_from(["triage", "review", "abstract_triage"]),
    prompt_version=st.sampled_from(["v1", "v2"]),
    prompt_hash=st.just("ab" * 32),
    level=st.sampled_from(PrivacyLevel),
    payload_hash=st.just("cd" * 32),
    ledger_seq=st.none() | st.integers(0, 10_000),
    from_cache=st.booleans(),
    context_rounds=st.integers(0, 5),
)
CHECKS = st.builds(
    EvidenceCheck,
    rationale=st.sampled_from(["supported", "unsupported", "not_checked"]),
    problem=st.none() | st.sampled_from(sorted(PROBLEM_WORDS)),
    dismissal_set_aside=st.booleans(),
    sanitiser=st.sampled_from(["", "shlex.quote", "श्रीमान.साफ़"]),
    sanitiser_location=st.none() | s.locations(),
    example=st.sampled_from([None, "no_longer_fires", "still_present", "not_checked"]),
    example_reason=st.none() | st.sampled_from(sorted(EXAMPLE_REASON_WORDS)),
    discoveries_dropped=st.integers(0, 50),
)
CONSENSUS = st.builds(
    ConsensusSummary,
    votes=st.lists(VOTES, min_size=1, max_size=6).map(tuple),
    decision=st.sampled_from([True, False, None]),
    tie=st.booleans(),
    second_look=st.sampled_from([None, "agreed", "disagreed", "unsupported", "unanswered"]),
    models=st.lists(OPINIONS, max_size=4).map(tuple),
)
OTHERS = st.builds(OtherAnswer, verdict=s.verdicts(), provenance=PROVENANCE)

FILE_CHANGES = st.builds(
    FileChange,
    path=st.sampled_from(["app/db.py", "app/views.py"]),
    previous_path=st.none() | st.just("app/old.py"),
    lines=st.none() | st.just(()) | st.just(((1, 4), (9, 9))),
    removed_after=st.just(()) | st.just((0, 7)),
)
DECISIONS = st.builds(
    FindingDecision,
    state=st.sampled_from(["suppressed", "known", "proposed", "refused"]),
    source=st.sampled_from(["inline", "file", "baseline", "operator_baseline"]),
    rule=st.text(max_size=20),
    justification=st.text(max_size=50),
    approved_by=st.none() | st.text(max_size=20),
    expires=st.none() | st.dates(),
    file=st.just(".codekavach/suppressions.yaml"),
    line=st.none() | st.integers(1, 500),
    reason=st.none() | st.text(max_size=50),
)
ROUTE_GUARDS = st.builds(
    RouteGuard,
    name=st.text(alphabet="abc_.", min_size=1, max_size=40),
    kind=st.sampled_from(get_args(GuardKind)),
    status=st.sampled_from(get_args(GuardStatus)),
    role=st.booleans(),
    seen=st.booleans(),
)
ENDPOINTS = st.builds(
    Endpoint,
    method=st.sampled_from(["GET", "POST", "ANY"]),
    path=st.text(alphabet="abc/<>:", max_size=40),
    handler=st.text(alphabet="abc_.", max_size=40),
    location=s.locations(),
    framework=st.sampled_from(["flask", "express"]),
    group=st.just("app/views.py:app"),
    guards=st.lists(ROUTE_GUARDS, max_size=3).map(tuple),
    parameters=st.lists(st.sampled_from(["order_id", "number"]), max_size=2).map(tuple),
    changes_state=st.booleans(),
    protection=st.sampled_from(get_args(Protection)),
    ownership=st.sampled_from(get_args(OwnershipState)),
    note=st.just(""),
    files=st.lists(st.sampled_from(["app/a.py", "app/b.py"]), max_size=2).map(tuple),
)
SUGGESTIONS = st.builds(
    RouteSuggestion,
    route_token=st.integers(1, 40).map("route_{}".format),
    missing_guard=st.booleans(),
    broken_object_level=st.booleans(),
    confidence=st.sampled_from(Confidence),
)

MODEL_STRATEGIES: dict[type[KavachModel], SearchStrategy[Any]] = {
    Location: s.locations(),
    CodeRegion: s.regions(),
    TaintPath: s.taint_paths(),
    Candidate: s.candidates(),
    CodeSlice: s.code_slices(),
    SanitisedPayload: s.sanitised_payloads(),
    LLMVerdict: s.verdicts(),
    Evidence: s.evidences(),
    Finding: s.findings(),
    EgressRecord: s.egress_chains(max_size=5).map(lambda chain: chain[-1]),
    EgressRecordV1: s.egress_chains(max_size=5, version=1).map(lambda chain: chain[-1]),
    EgressRecordV2: s.egress_chains(max_size=5, version=2).map(lambda chain: chain[-1]),
    Project: s.projects(),
    Scan: s.scans(),
    ScanSummary: s.summaries(),
    EgressTotals: s.egress_totals(),
    # Component models, drawn from the strategy of the document that contains them.
    TaintStep: s.taint_paths().map(lambda path: path.steps[0]),
    SnippetLine: s.evidences().map(lambda evidence: evidence.lines[0]),
    HighlightRange: s.evidences()
    .filter(lambda evidence: evidence.highlights)
    .map(lambda evidence: evidence.highlights[0]),
    SliceSegment: s.code_slices().map(lambda code_slice: code_slice.segments[0]),
    SliceRecall: st.integers(0, 50).flatmap(
        lambda total: st.integers(0, 50).flatmap(
            lambda found: st.builds(
                SliceRecall,
                path_steps_total=st.just(total),
                path_steps_included=st.integers(0, total),
                defuse_found=st.just(found),
                defuse_included=st.integers(0, found),
            )
        )
    ),
    LineMapEntry: s.sanitised_payloads()
    .filter(lambda payload: payload.line_map)
    .map(lambda payload: payload.line_map[0]),
    CandidateVerdict: st.builds(
        CandidateVerdict,
        candidate_id=st.just(f.CANDIDATE_ID),
        verdict=s.verdicts(),
        consensus=st.none() | CONSENSUS,
        others=st.lists(OTHERS, max_size=2).map(tuple),
    ),
    OtherAnswer: OTHERS,
    ModelOpinion: OPINIONS,
    ModelReading: st.builds(
        ModelReading,
        provider=st.just("lab"),
        model=st.just("org/model:8b"),
        reasoning=st.sampled_from(["", "The driver binds it.", "मान बंधा है"]),
        ledger_seq=st.none() | st.integers(0, 10_000),
        from_cache=st.booleans(),
    ),
    SampleVote: VOTES,
    SecureExample: st.builds(
        SecureExample, code=st.sampled_from(["fn_1(var_2)", "नाम = 1"]), language=st.just("Python")
    ),
    ClaimedSanitiser: st.builds(
        ClaimedSanitiser, name=st.sampled_from(["fn_1", "शुद्ध"]), line=st.integers(1, 400)
    ),
    EvidenceCheck: CHECKS,
    VerdictCheck: st.builds(VerdictCheck, candidate_id=st.just(f.CANDIDATE_ID), check=CHECKS),
    ConsensusSummary: CONSENSUS,
    ReviewHint: st.builds(
        ReviewHint,
        candidate_id=st.just(f.CANDIDATE_ID),
        engine_severity=st.none() | st.sampled_from(Severity),
        complete_path=st.booleans(),
    ),
    PayloadFacts: s.payload_facts(),
    PlaceholderRef: s.sanitised_payloads()
    .filter(lambda payload: payload.placeholders)
    .map(lambda payload: payload.placeholders[0]),
    ContextRequest: s.verdicts()
    .filter(lambda verdict: verdict.needs_context)
    .map(lambda verdict: verdict.needs_context[0]),
    TokenCounts: s.egress_chains(max_size=3).map(lambda chain: chain[0].token_counts),
    StatusChange: s.status_histories().filter(lambda pair: pair[1]).map(lambda pair: pair[1][-1]),
    Impact: s.findings().map(lambda finding: finding.impact),
    Likelihood: s.findings().map(lambda finding: finding.likelihood),
    Provenance: s.findings().map(lambda finding: finding.provenance),
    EngineRef: s.findings()
    .filter(lambda finding: finding.provenance.engines)
    .map(lambda finding: finding.provenance.engines[0]),
    LLMReviewRef: s.findings()
    .filter(lambda finding: finding.provenance.llm_reviews)
    .map(lambda finding: finding.provenance.llm_reviews[0]),
    ReviewContextRequest: st.builds(
        ReviewContextRequest,
        kind=st.sampled_from(ContextKind),
        symbol=st.text(alphabet="abc xyz_", min_size=1, max_size=40),
        reason=st.text(alphabet="abc xyz.", max_size=60),
    ),
    ReviewProvenance: PROVENANCE,
    TaxonomyRef: s.findings()
    .filter(lambda finding: finding.owasp)
    .map(lambda finding: finding.owasp[0]),
    Reference: s.findings()
    .filter(lambda finding: finding.references)
    .map(lambda finding: finding.references[0]),
    DiscoveredHotspot: st.builds(
        DiscoveredHotspot,
        line=st.integers(1, 100_000),
        cwe=st.integers(1, 1400),
        title=st.text(alphabet="abc xyz_", min_size=1, max_size=40),
        reason=st.text(alphabet="abc xyz.", max_size=60),
        task=st.sampled_from(["discover", "authz"]),
    ),
    ModelDiscovery: st.builds(
        ModelDiscovery,
        title=st.text(alphabet="abc xyz_", min_size=1, max_size=40),
        reason=st.text(alphabet="abc xyz.", max_size=60),
        cwe=st.integers(1, 1400),
        location=st.integers(1, 5000).map(
            lambda line: Location(path="app/views.py", start_line=line, end_line=line)
        ),
        task=st.sampled_from(["discover", "authz"]),
    ),
    DiscoveryAnswer: st.builds(
        DiscoveryAnswer,
        candidate_id=st.just(f.CANDIDATE_ID),
        provenance=PROVENANCE,
        hotspots=st.lists(
            st.builds(
                DiscoveredHotspot,
                line=st.integers(1, 100_000),
                cwe=st.integers(1, 1400),
                title=st.just("No lower bound"),
                reason=st.just(""),
                verification=st.sampled_from(["confirmed", "not_confirmed", "not_checked"]),
            ),
            max_size=3,
        ).map(tuple),
    ),
    RouteGuard: ROUTE_GUARDS,
    Endpoint: ENDPOINTS,
    AccessMap: st.builds(
        AccessMap,
        endpoints=st.lists(ENDPOINTS, max_size=3).map(tuple),
        omitted=st.integers(0, 500),
    ),
    AskedRoutes: st.builds(
        AskedRoutes,
        candidate_id=st.just(f.CANDIDATE_ID),
        files=st.just(("app/views.py",)),
        routes=st.integers(1, 500),
        guarded=st.integers(0, 500),
        public=st.integers(0, 500),
        endpoints=st.lists(ENDPOINTS, min_size=1, max_size=3).map(tuple),
    ),
    RouteSuggestion: SUGGESTIONS,
    RouteAnswer: st.builds(
        RouteAnswer,
        candidate_id=st.just(f.CANDIDATE_ID),
        provenance=PROVENANCE,
        suggestions=st.lists(SUGGESTIONS, max_size=3).map(tuple),
    ),
    ReachableFunction: st.builds(
        ReachableFunction,
        function=st.text(alphabet="abc_.", min_size=1, max_size=40),
        location=st.just(Location(path="app/views.py", start_line=3, end_line=9)),
        entry=st.sampled_from(["http_handler", "message_consumer", "scheduled_task", "cli_entry"]),
        calls=st.integers(0, 50),
    ),
    DiscoveryResults: st.builds(
        DiscoveryResults,
        planned=st.none() | st.integers(0, 500),
        reviewed=st.integers(0, 500),
        routers_planned=st.none() | st.integers(0, 500),
        routers_reviewed=st.integers(0, 500),
        dropped=st.integers(0, 500),
        issues=st.lists(
            st.builds(
                ModelDiscovery,
                title=st.just("No lower bound"),
                cwe=st.integers(1, 1400),
                location=st.just(Location(path="app/views.py", start_line=3, end_line=3)),
                ledger_seq=st.none() | st.integers(0, 500),
            ),
            max_size=3,
        ).map(tuple),
    ),
    RiskRating: st.builds(
        RiskRating,
        method_version=st.just("risk-1"),
        cvss4_macrovector=st.none() | st.from_regex(r"[0-2]{6}", fullmatch=True),
        owasp_likelihood=st.floats(0.0, 9.0, allow_nan=False),
        owasp_impact=st.floats(0.0, 9.0, allow_nan=False),
        owasp_likelihood_band=st.sampled_from(["low", "medium", "high"]),
        owasp_impact_band=st.sampled_from(["low", "medium", "high"]),
        owasp_overall=st.sampled_from(["note", "low", "medium", "high", "critical"]),
        owasp_factors=st.lists(
            st.tuples(st.sampled_from(["skill", "motive", "loss"]), st.integers(0, 9)), max_size=3
        ).map(tuple),
        matrix_label=st.sampled_from(["Low", "Medium", "High"]),
        severity_source=st.sampled_from(["cvss4", "engine"]),
        top25_rank=st.none() | st.integers(1, 25),
    ),
    FileChange: FILE_CHANGES,
    ChangeSet: st.builds(
        ChangeSet,
        base=st.none() | st.just("main"),
        kind=st.none() | st.sampled_from(["commit", "tree", "scan", "files"]),
        commit=st.none() | st.from_regex(r"[0-9a-f]{40}", fullmatch=True),
        files_only=st.booleans(),
        files=st.lists(FILE_CHANGES, max_size=3).map(tuple),
        deleted=st.just(("old/gone.py",)),
        tree=st.none(),
    ),
    BaseAnalysis: st.builds(
        BaseAnalysis,
        compared=st.booleans(),
        reason=st.none() | st.just("base_not_found"),
        same_tool=st.booleans(),
        candidates=st.lists(
            st.builds(
                BaseCandidate,
                engine=st.just("codekavach-rules"),
                rule_id=st.just("python.sqli"),
                fingerprint=st.from_regex(r"ckfp1:[0-9a-f]{32}", fullmatch=True),
                path=st.none() | st.just("app/db.py"),
                symbol=st.none() | st.just("load"),
                snippet_hash=st.none() | st.from_regex(r"[0-9a-f]{64}", fullmatch=True),
                flow=st.none() | st.from_regex(r"[0-9a-f]{64}", fullmatch=True),
                silenced_inline=st.booleans(),
            ),
            max_size=2,
        ).map(tuple),
        unknown_engines=st.just(("opengrep",)),
        rule_files=st.sampled_from(["compared", "unchanged", "outside", "unknown"]),
        suppressions=st.none() | st.text(max_size=50),
        baseline=st.none() | st.text(max_size=50),
    ),
    FindingDecision: DECISIONS,
    AggregateDecisions: st.builds(
        AggregateDecisions,
        decisions=st.lists(
            st.builds(
                CandidateDecision,
                candidate_id=st.just("cand_01ARYZ6S410000000000000001"),
                fingerprint=st.from_regex(r"ckfp1:[0-9a-f]{32}", fullmatch=True),
                decision=DECISIONS,
            ),
            max_size=2,
        ).map(tuple),
        problems=st.lists(st.text(max_size=40), max_size=2).map(tuple),
        unjustified=st.just((("app/db.py", 3),)),
        rule_digests=st.just((("suppressions", ""),)),
        new=st.integers(0, 9),
    ),
    FingerprintBasis: st.builds(
        FingerprintBasis,
        path=st.from_regex(r"[a-z]{1,8}(/[a-z]{1,8}){0,4}[.]py", fullmatch=True),
        symbol=st.none() | st.from_regex(r"[A-Za-z_]{1,20}", fullmatch=True),
        snippet_hash=st.from_regex(r"[0-9a-f]{64}", fullmatch=True),
        occurrence=st.integers(0, 50),
    ),
}
EXEMPT: dict[type[KavachModel], str] = {
    KavachModel: "abstract base class; covered through every concrete model",
    VersionedModel: "abstract base class; covered through every versioned model",
    FingerprintParts: "input value object of compute_fingerprint; never persisted or exchanged",
    Stub: "no strategy produces stubs yet; the slicer (E10) adds them with its own strategy",
    StageResult: "only reachable through the slow scans() strategy; covered by the Scan round trip",
}
# Documents that embed several findings get a smaller share of the budget.
FINDING_PARTS = (Impact, Likelihood, Provenance, EngineRef, LLMReviewRef, TaxonomyRef, Reference)
MAX_EXAMPLES = {Scan: 60, ScanSummary: 60, Finding: 120, **dict.fromkeys(FINDING_PARTS, 60)}


@pytest.mark.parametrize("model", list(MODEL_STRATEGIES), ids=lambda model: model.__name__)
def test_properties(model: type[KavachModel]) -> None:
    budget = min(settings().max_examples, MAX_EXAMPLES.get(model, 200))

    @settings(max_examples=budget, deadline=None)
    @given(MODEL_STRATEGIES[model])
    def run(instance: KavachModel) -> None:
        check_all(model, instance)

    run()


def test_every_exported_model_is_covered() -> None:
    exported = {
        value
        for name in models.__all__
        if isinstance(value := getattr(models, name), type) and issubclass(value, KavachModel)
    }
    exported |= set(EXPORTED_MODELS)
    missing = exported - set(MODEL_STRATEGIES) - set(EXEMPT)
    assert not missing, f"models without a strategy: {sorted(m.__name__ for m in missing)}"
    assert all(reason.strip() for reason in EXEMPT.values())
    assert not set(EXEMPT) & set(MODEL_STRATEGIES)


# --- pinned edge cases: exercised on every run, whatever hypothesis draws -------------------

ZERO_US = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
MAX_US = datetime(2026, 1, 2, 3, 4, 5, 999_999, tzinfo=UTC)
NON_ASCII_PATH = "src/données/खाता सेवा/naïve.py"
AWKWARD_LINES = (
    "crlf line",
    "lone" + chr(13) + "carriage",
    "form" + chr(12) + "feed",
    "line" + chr(0x2028) + "separator",
)


def _awkward_slice() -> CodeSlice:
    text = "\r\n".join(AWKWARD_LINES)  # no trailing newline
    segment = SliceSegment(
        path=NON_ASCII_PATH,
        region=CodeRegion(start_line=1, end_line=len(AWKWARD_LINES)),
        text=RawCode(text),
        role=SegmentRole.PRIMARY,
    )
    return f.make_slice(segments=(segment,))


def _awkward_evidence() -> Evidence:
    source = RawCode("\r\n".join(AWKWARD_LINES))
    location = Location(path=NON_ASCII_PATH, start_line=2, end_line=3, start_col=1, end_col=5)
    return Evidence.from_source(source, location, language=Language.PYTHON, context_lines=1)


def _chain(first: datetime, second: datetime) -> EgressRecord:
    head = f.make_egress_chain(1)[0]
    genesis = EgressRecord.seal(
        prev=None,
        timestamp=first,
        scan_id=head.scan_id,
        candidate_id=None,
        provider="mock",
        model="mock-1",
        task=None,
        level=PrivacyLevel.L4,
        payload_hash=head.payload_hash,
        token_counts=head.token_counts,
        outcome=head.outcome,
    )
    return EgressRecord.seal(
        prev=genesis,
        timestamp=second,
        scan_id=head.scan_id,
        candidate_id=head.candidate_id,
        provider="p" * 128,
        model="m" * 128,
        task=head.task,
        level=head.level,
        payload_hash=head.payload_hash,
        token_counts=head.token_counts,
        outcome=head.outcome,
    )


def edge_cases() -> list[tuple[str, KavachModel]]:
    location = f.make_location(path=NON_ASCII_PATH, symbol=None)
    minimal_finding = f.make_finding(
        evidence=(),
        cvss4_vector=None,
        cvss4_score=None,
        cwe=(),
        owasp=(),
        compliance=(),
        references=(),
        taint_path=None,
        correlation_key=None,
        first_seen_scan_id=None,
        created_at=ZERO_US,
    )
    return [
        ("location_non_ascii", location),
        ("location_columns", f.make_location(start_col=1, end_col=1)),
        ("region_plain", f.make_region()),
        ("taint_same_location_twice", TaintPath.from_locations(location, location)),
        (
            "candidate_minimal",
            f.make_candidate(taint_path=None, cwe=(), engine_severity=None, properties=()),
        ),
        ("candidate_max_message", f.make_candidate(message="m" * 2000)),
        ("slice_awkward_text", _awkward_slice()),
        (
            "payload_l4_no_newline",
            f.make_payload(
                text=SanitisedText("fn_1 ( )\r\nvar_2"),
                level=PrivacyLevel.L4,
                slice_id=None,
                line_map=(),
                pseudonym_count=0,
            ),
        ),
        (
            "verdict_minimal",
            f.make_verdict(cwe=(), cited_lines=(), needs_context=(), impact="", remediation=""),
        ),
        ("verdict_max_reasoning", f.make_verdict(reasoning="r" * 4000)),
        ("evidence_awkward_text", _awkward_evidence()),
        ("finding_minimal_zero_us", minimal_finding),
        (
            "finding_max_strings_max_us",
            f.make_finding(title="t" * 200, description="d" * 8000, created_at=MAX_US),
        ),
        ("egress_microseconds", _chain(ZERO_US, MAX_US)),
        ("project_minimal", f.make_project(name="n" * 200, repository_url=None, root=None)),
        (
            "scan_pending",
            f.make_scan(
                status=ScanStatus.PENDING,
                finished_at=None,
                summary=None,
                stages=(),
                started_at=MAX_US,
                languages=(),
                provider=None,
                model=None,
            ),
        ),
        ("scan_completed", f.make_scan()),
        ("summary_sample", f.make_summary()),
        (
            "summary_empty",
            ScanSummary.from_findings(
                [],
                files_scanned=0,
                lines_scanned=0,
                candidates_total=0,
                candidates_reviewed_by_llm=0,
                egress=EgressTotals.empty(),
                duration_seconds=0.0,
            ),
        ),
        ("totals_empty", EgressTotals.empty()),
    ]


@pytest.mark.parametrize(("name", "instance"), edge_cases(), ids=lambda value: str(value)[:40])
def test_edge_cases(name: str, instance: KavachModel) -> None:
    check_all(type(instance), instance)


def test_edge_cases_cover_every_strategy_model() -> None:
    covered = {type(instance) for _, instance in edge_cases()}
    assert covered >= {*EXPORTED_MODELS, EgressTotals}


# --- the checks are live: broken toy models must fail -------------------------------------


def _drop_zero_padding(value: datetime) -> str:
    # Bug under test: milliseconds without zero padding, so 5 ms is written as ".5" (500 ms).
    return f"{value:%Y-%m-%dT%H:%M:%S}.{value.microsecond // 1000}Z"


class ToyTimestamp(KavachModel):
    at: Annotated[AwareDatetime, PlainSerializer(_drop_zero_padding, when_used="json")]


class ToyList(KavachModel):
    items: list[int]


class ToyUnhashable(KavachModel):
    data: dict[str, int]


class ToyDocument(VersionedModel):
    name: str


def test_check_p3_catches_lossy_timestamps() -> None:
    instance = ToyTimestamp(at=datetime(2026, 1, 1, microsecond=5000, tzinfo=UTC))
    with pytest.raises(AssertionError, match="P3"):
        check_p3(ToyTimestamp, instance)


def test_check_p6_catches_list_fields() -> None:
    with pytest.raises(AssertionError, match=r"P6: mutable container: ToyList\.items is a list"):
        check_p6(ToyList, ToyList(items=[1, 2]))


def test_check_p7_catches_unhashable_fields() -> None:
    with pytest.raises(AssertionError, match="P7"):
        check_p7(ToyUnhashable, ToyUnhashable(data={"a": 1}))


def test_check_p8_catches_documents_missing_a_field() -> None:
    broken = ToyDocument.model_construct(schema_version=1)  # type: ignore[call-arg]  # the bug under test
    with pytest.raises(AssertionError, match="P8"):
        check_p8(ToyDocument, broken)


def test_checks_pass_on_a_sound_toy_model() -> None:
    check_all(ToyDocument, ToyDocument(name="ok"))


@given(st.sampled_from([name for name, _ in edge_cases()]))
def test_edge_case_names_are_unique(name: str) -> None:
    assert [n for n, _ in edge_cases()].count(name) == 1
