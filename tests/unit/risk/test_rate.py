"""Severity mapping and the rate stage (E13-03)."""

import codecs
from pathlib import Path

import pytest

from codekavach.core.coverage import warning_notes
from codekavach.core.models.candidate import Candidate
from codekavach.core.models.check import EvidenceCheck, VerdictCheck
from codekavach.core.models.disclosure import DisclosureRows
from codekavach.core.models.enums import (
    Confidence,
    ContextKind,
    FindingStatus,
    PrivacyLevel,
    Severity,
)
from codekavach.core.models.finding import Finding
from codekavach.core.models.summary import ScanSummary
from codekavach.core.models.verdict import ReviewProvenance
from codekavach.core.pipeline import keys
from codekavach.core.pipeline.stage import FailurePolicy, StageCategory, describe_stage
from codekavach.core.store.memory import InMemoryArtefactStore
from codekavach.privacy.restore.models import RestoredContext, RestoredExample, RestoredVerdict
from codekavach.risk.confidence import compute_confidence
from codekavach.risk.severity import map_severity
from codekavach.risk.stage import RateStage
from tests.support.factories import (
    CANDIDATE_ID,
    SAMPLE_LINE,
    SAMPLE_PATH,
    make_candidate,
    make_location,
)
from tests.support.pipeline import make_run_context

# --- map_severity: one test per branch --------------------------------------------------------


def test_a_cvss_score_decides_before_anything_else() -> None:
    candidate = make_candidate(
        engine_severity=Severity.LOW, cwe=(89,), properties=(("cvss4_score", "9.3"),)
    )
    assert map_severity(candidate, None) is Severity.CRITICAL


@pytest.mark.parametrize("value", ["not-a-number", "11.0", "-1", "nan"])
def test_an_unusable_score_is_ignored(value: str) -> None:
    candidate = make_candidate(engine_severity=Severity.LOW, properties=(("cvss4_score", value),))
    assert map_severity(candidate, None) is Severity.LOW


def test_the_engine_severity_decides_without_a_score() -> None:
    assert map_severity(make_candidate(engine_severity=Severity.INFO), None) is Severity.INFO


def test_the_cwe_family_decides_without_a_score_or_an_engine_severity() -> None:
    candidate = make_candidate(engine_severity=None, cwe=(89,))
    assert map_severity(candidate, None) is Severity.HIGH
    assert map_severity(candidate.evolve(cwe=(209,)), None) is Severity.LOW


def test_an_unknown_cwe_falls_back_to_medium() -> None:
    candidate = make_candidate(engine_severity=None, cwe=(9999,))
    assert map_severity(candidate, None) is Severity.MEDIUM
    assert map_severity(candidate.evolve(cwe=()), None) is Severity.MEDIUM


# --- the stage --------------------------------------------------------------------------------


def declared() -> None:
    info = describe_stage(RateStage())
    assert info.name == "rate"
    assert set(info.requires) == {keys.CANDIDATES}
    assert keys.VERDICTS_RESTORED in info.optional_requires
    assert set(info.provides) == {keys.FINDINGS, keys.SCAN_SUMMARY}
    assert info.category is StageCategory.RATE


def test_the_stage_declares_the_documented_keys_and_degrades() -> None:
    declared()
    assert describe_stage(RateStage()).failure_policy is FailurePolicy.DEGRADE


def verdict(vulnerable: bool | None, **fields: object) -> RestoredVerdict:
    return RestoredVerdict(
        candidate_id=CANDIDATE_ID,
        verdict_dropped=False,
        is_vulnerable=vulnerable,
        confidence=Confidence.HIGH,
        reasoning="The query is built from user input.",
        impact="An attacker reads other customers' rows.",
        remediation="Use a parameterised query.",
        **fields,  # type: ignore[arg-type]
    )


def rate(
    tmp_path: Path,
    candidates: list[Candidate],
    verdicts: list[RestoredVerdict] | None = None,
    checks: list[EvidenceCheck] | None = None,
) -> tuple[list[Finding], ScanSummary, InMemoryArtefactStore]:
    source = tmp_path / SAMPLE_PATH
    source.parent.mkdir(parents=True)
    source.write_text(
        "".join(f"line_{number} = {number}\n" for number in range(1, SAMPLE_LINE + 10)),
        encoding="utf-8",
    )
    store = InMemoryArtefactStore()
    store.put(keys.CANDIDATES, candidates)
    if verdicts is not None:
        store.put(keys.VERDICTS_RESTORED, verdicts)
    if checks is not None:
        found = [VerdictCheck(candidate_id=CANDIDATE_ID, check=check) for check in checks]
        store.put(keys.VERDICT_CHECKS, found)
    ctx = make_run_context(store=store, project_root=tmp_path).for_stage("rate")
    RateStage().run(ctx)
    return (
        store.get_list(keys.FINDINGS, Finding),
        store.get(keys.SCAN_SUMMARY, ScanSummary),
        store,
    )


def test_without_restored_verdicts_every_candidate_still_becomes_a_finding(tmp_path: Path) -> None:
    findings, summary, _ = rate(tmp_path, [make_candidate()])
    assert len(findings) == 1 and summary.findings_total == 1
    # SQL injection on an unauthenticated path: the family's CVSS v4.0 vector scores critical.
    assert findings[0].severity is Severity.CRITICAL
    assert findings[0].cvss4_score is not None and findings[0].cvss4_score >= 9.0
    assert findings[0].provenance.llm_reviews == ()
    assert summary.candidates_reviewed_by_llm == 0


def test_a_dismissing_verdict_keeps_the_finding_open_and_records_the_reasoning(
    tmp_path: Path,
) -> None:
    findings, summary, _ = rate(tmp_path, [make_candidate()], [verdict(False)])
    (finding,) = findings
    assert finding.status is FindingStatus.OPEN
    assert finding.severity is Severity.CRITICAL  # the model never moves the severity by default
    assert finding.confidence is Confidence.LOW  # without the verdict it is medium
    assert finding.remediation == "Use a parameterised query."
    assert summary.findings_total == 1 and summary.candidates_reviewed_by_llm == 1


def test_an_uncited_dismissal_leaves_a_high_confidence_finding_as_it_was(tmp_path: Path) -> None:
    sure = make_candidate(engine_confidence=Confidence.HIGH)
    (alone,), _, _ = rate(tmp_path / "alone", [sure])
    (finding,), _, _ = rate(tmp_path / "dismissed", [sure], [verdict(False)])
    assert finding.confidence is alone.confidence is Confidence.MEDIUM
    assert finding.status is FindingStatus.OPEN


def test_a_cited_dismissal_still_lowers_the_confidence(tmp_path: Path) -> None:
    sure = make_candidate(engine_confidence=Confidence.HIGH)
    cited = verdict(False, cited_locations=(make_location(),))
    (finding,), _, _ = rate(tmp_path, [sure], [cited])
    assert finding.confidence is Confidence.LOW


def test_a_dismissal_that_was_set_aside_changes_nothing_and_asks_for_a_person(
    tmp_path: Path,
) -> None:
    cited = verdict(False, cited_locations=(make_location(),), provenance=produced_by())
    aside = EvidenceCheck(
        rationale="unsupported", problem="sanitiser_off_path", dismissal_set_aside=True
    )
    (alone,), _, _ = rate(tmp_path / "alone", [make_candidate()])
    (finding,), _, _ = rate(tmp_path / "aside", [make_candidate()], [cited], [aside])
    assert (finding.confidence, finding.risk) == (alone.confidence, alone.risk)
    assert (finding.severity, finding.likelihood) == (alone.severity, alone.likelihood)
    (review,) = finding.provenance.llm_reviews
    assert review.abstained and review.check == aside
    assert review.reasoning == cited.reasoning  # what the model said is still on record


def test_a_dismissal_of_code_that_addresses_the_model_changes_nothing(tmp_path: Path) -> None:
    steered = verdict(
        False,
        cited_locations=(make_location(),),
        provenance=produced_by(injection_suspected=True),
    )
    (alone,), _, _ = rate(tmp_path / "alone", [make_candidate()])
    (finding,), _, _ = rate(tmp_path / "steered", [make_candidate()], [steered])
    assert (finding.confidence, finding.risk) == (alone.confidence, alone.risk)
    (review,) = finding.provenance.llm_reviews
    assert review.abstained and review.steered_dismissal and review.injection_suspected
    assert review.reasoning == steered.reasoning  # what the model said is still on record


def test_a_confirmation_of_code_that_addresses_the_model_still_counts(tmp_path: Path) -> None:
    said = verdict(True, provenance=produced_by(injection_suspected=True))
    (finding,), _, _ = rate(tmp_path, [make_candidate()], [said])
    (review,) = finding.provenance.llm_reviews
    assert review.is_vulnerable is True
    assert review.injection_suspected and not review.steered_dismissal


def test_a_confirmation_without_support_is_marked_and_keeps_its_rank(tmp_path: Path) -> None:
    weak = EvidenceCheck(rationale="unsupported", problem="line_not_shown")
    given = verdict(True, provenance=produced_by())
    (plain,), _, _ = rate(tmp_path / "plain", [make_candidate()], [given])
    (marked,), _, _ = rate(tmp_path / "marked", [make_candidate()], [given], [weak])
    assert (marked.confidence, marked.risk) == (plain.confidence, plain.risk)
    (review,) = marked.provenance.llm_reviews
    assert review.is_vulnerable is True and review.check == weak


def test_the_corrected_code_is_shown_with_its_label_or_not_at_all(tmp_path: Path) -> None:
    code = "cursor.execute(QUERY, (name,))\nnote = '```'"
    answer = verdict(True, secure_example=RestoredExample(code=code, language="Python"))

    def text(name: str, *checks: EvidenceCheck) -> str:
        return rate(tmp_path / name, [make_candidate()], [answer], list(checks))[0][0].remediation

    quiet = text("quiet", EvidenceCheck(example="no_longer_fires"))
    assert quiet.startswith("Use a parameterised query.\n\nSecure example:\n```python\ncursor.")
    assert quiet.endswith(
        "\n```\nCheck of this example: the same rule no longer fires on this example."
    )
    assert quiet.count("```") == 2  # the example cannot close its own block
    hidden = text("hidden", EvidenceCheck(example="still_present"))
    assert "cursor.execute" not in hidden and hidden.startswith("Use a parameterised query.")
    assert "the same flaw is still present" in hidden
    unread = text("unread", EvidenceCheck(example="not_checked", example_reason="not_parseable"))
    assert "could not be checked: it is not complete code on its own" in unread
    assert "could not be checked." in text("without")  # the stage did not run


def test_a_dropped_verdict_adds_no_model_text(tmp_path: Path) -> None:
    dropped = RestoredVerdict(
        candidate_id=CANDIDATE_ID,
        verdict_dropped=True,
        is_vulnerable=None,
        confidence=Confidence.LOW,
    )
    findings, summary, _ = rate(tmp_path, [make_candidate()], [dropped])
    (finding,) = findings
    assert finding.remediation.startswith("Use parameterised queries")  # knowledge base default
    assert "attacker" not in finding.impact.narrative
    assert finding.impact.narrative.startswith("CVSS v4.0")
    assert summary.candidates_reviewed_by_llm == 0


def test_the_snippet_is_cut_from_the_original_file_at_the_real_line(tmp_path: Path) -> None:
    (finding,), _, _ = rate(tmp_path, [make_candidate()])
    (evidence,) = finding.evidence
    assert evidence.location.start_line == SAMPLE_LINE
    text = evidence.render_text()
    assert f"line_{SAMPLE_LINE} = {SAMPLE_LINE}" in text
    assert "var_" not in text and "fn_" not in text


def test_the_snippet_of_a_utf_16_file_is_readable_and_its_secrets_are_masked(
    tmp_path: Path,
) -> None:
    source = tmp_path / SAMPLE_PATH
    source.parent.mkdir(parents=True)
    text = "\n" * (SAMPLE_LINE - 1) + 'access_key = "AKIAIOSFODNN7EXAMPLE"\n'
    source.write_bytes(codecs.BOM_UTF16_LE + text.encode("utf-16-le"))
    store = InMemoryArtefactStore()
    store.put(keys.CANDIDATES, [make_candidate()])
    RateStage().run(make_run_context(store=store, project_root=tmp_path).for_stage("rate"))
    (finding,) = store.get_list(keys.FINDINGS, Finding)
    shown = finding.evidence[0].render_text()
    assert "access_key" in shown
    assert "\x00" not in shown
    assert "IOSFODNN7" not in shown


def test_a_candidate_whose_file_is_missing_still_becomes_a_finding_without_evidence(
    tmp_path: Path,
) -> None:
    store = InMemoryArtefactStore()
    store.put(keys.CANDIDATES, [make_candidate()])
    ctx = make_run_context(store=store, project_root=tmp_path).for_stage("rate")
    RateStage().run(ctx)
    (finding,) = store.get_list(keys.FINDINGS, Finding)
    assert finding.evidence == ()


# --- provenance of the review (E23-02, E23-03) -------------------------------------------------


def produced_by(**fields: object) -> ReviewProvenance:
    given: dict[str, object] = {
        "provider": "mock",
        "model": "mock-1",
        "task": "review",
        "prompt_version": "v2",
        "prompt_hash": "ab" * 32,
        "level": PrivacyLevel.L3,
        "payload_hash": "cd" * 32,
        "ledger_seq": 7,
        **fields,
    }
    return ReviewProvenance.model_validate(given)


def test_the_review_names_the_request_that_produced_the_verdict(tmp_path: Path) -> None:
    given = verdict(True, provenance=produced_by(context_rounds=1))
    (finding,), _, _ = rate(tmp_path, [make_candidate()], [given])
    (review,) = finding.provenance.llm_reviews
    assert (review.task, review.prompt_version, review.prompt_hash) == ("review", "v2", "ab" * 32)
    assert (review.ledger_seq, review.from_cache, review.context_rounds) == (7, False, 1)
    assert not review.abstained and review.context_requests == ()


def test_an_answer_from_the_cache_keeps_its_review(tmp_path: Path) -> None:
    given = verdict(True, provenance=produced_by(ledger_seq=None, from_cache=True))
    (finding,), _, _ = rate(tmp_path, [make_candidate()], [given])
    (review,) = finding.provenance.llm_reviews
    assert review.from_cache and review.ledger_seq is None


def test_an_undecided_review_is_an_abstention_that_says_what_was_missing(tmp_path: Path) -> None:
    asked = RestoredContext(kind=ContextKind.CALLER, symbol="load_account", reason="Who calls it?")
    given = verdict(None, needs_context=(asked,), provenance=produced_by())
    sure = make_candidate(engine_confidence=Confidence.HIGH)
    (finding,), summary, _ = rate(tmp_path, [sure], [given])
    (review,) = finding.provenance.llm_reviews
    assert review.abstained and review.missing_facts == ()
    ((kind, symbol, reason),) = [(r.kind, r.symbol, r.reason) for r in review.context_requests]
    assert (kind, symbol, reason) == (ContextKind.CALLER, "load_account", "Who calls it?")
    assert summary.candidates_abstained == 1 and summary.abstained_fact_kinds == ()
    # what the deterministic evidence alone gives
    assert finding.confidence is compute_confidence(sure, None) is Confidence.MEDIUM


def test_the_summary_counts_the_context_rounds_of_the_scan(tmp_path: Path) -> None:
    store = InMemoryArtefactStore()
    store.put(keys.CANDIDATES, [make_candidate()])
    rows = (("context_rounds", "3"), ("context_expansions", "4"))
    store.put(keys.DISCLOSED, DisclosureRows(rows=rows))
    RateStage().run(make_run_context(store=store, project_root=tmp_path).for_stage("rate"))
    summary = store.get(keys.SCAN_SUMMARY, ScanSummary)
    assert (summary.context_rounds, summary.context_expansions) == (3, 4)


def test_analyses_that_failed_or_ran_out_of_time_are_counted_by_file_and_by_rule(
    tmp_path: Path,
) -> None:
    store = InMemoryArtefactStore()
    store.put(keys.CANDIDATES, [])
    ctx = make_run_context(store=store, project_root=tmp_path)
    taint, rules = ctx.for_stage("analyse-taint"), ctx.for_stage("analyse-rules")
    taint.fail_item("file:aa11:fn0", "taint_timeout")
    taint.fail_item("file:aa11:fn7", "taint_timeout")
    rules.fail_item("file:bb22", "matcher_failed")
    rules.fail_item("java.sqli.statement-concat", "rule_timeout")
    ctx.for_stage("analyse-engines").fail_item("gosec", "engine_error")  # stated as an engine
    RateStage().run(ctx.for_stage("rate"))
    summary = store.get(keys.SCAN_SUMMARY, ScanSummary)
    assert summary.files_left_out == (("partly_analysed", 2), ("rule_failed", 1))
    (note, *_) = warning_notes(summary, None)
    assert "2 on which an analysis failed or ran out of time" in note
    assert "1 rules that failed or ran out of time on some file" in note
