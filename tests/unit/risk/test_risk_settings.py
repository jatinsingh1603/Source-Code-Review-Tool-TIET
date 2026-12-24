"""Every ``[risk]`` setting changes the rating stage or the report (issue 247, agentic review)."""

from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from codekavach.config.models.reporting import ReportingSettings
from codekavach.config.models.risk import RiskPostureSettings, RiskSeveritySettings
from codekavach.config.models.root import Settings
from codekavach.core.coverage import coverage_notes
from codekavach.core.models.candidate import Candidate
from codekavach.core.models.enums import CandidateKind, Confidence, Severity
from codekavach.core.models.finding import Finding
from codekavach.core.models.summary import ScanSummary
from codekavach.core.models.timeutil import utc_now
from codekavach.core.models.verdict import ConsensusSummary, SampleVote
from codekavach.core.pipeline import keys
from codekavach.core.store.memory import InMemoryArtefactStore
from codekavach.privacy.restore.models import RestoredVerdict
from codekavach.report.model.build import build_report_document
from codekavach.report.render.base import render_document
from codekavach.report.render.csv import CsvRenderer
from codekavach.report.render.html import HtmlRenderer, render_html
from codekavach.report.render.markdown import build_markdown
from codekavach.risk.details import RatingDetails
from codekavach.risk.severity import POLICY_ENV
from codekavach.risk.stage import RateStage
from tests.support.factories import (
    CANDIDATE_ID,
    SAMPLE_PATH,
    make_candidate,
    make_finding,
    make_location,
    make_scan,
)
from tests.support.pipeline import make_run_context

LISTED = "CVE-2021-44228"
MIRROR = (
    ("sca.kev.provenance", "source=cisa-kev; snapshot_date=2026-12-01; confidence_note=x"),
    ("sca.epss.provenance", "source=first-epss; snapshot_date=2026-12-01; confidence_note=x"),
)


def rate(
    root: Path,
    candidate: Candidate,
    risk: dict[str, Any] | None = None,
    verdict: RestoredVerdict | None = None,
) -> tuple[Finding, ScanSummary]:
    store = InMemoryArtefactStore()
    store.put(keys.CANDIDATES, [candidate])
    if verdict is not None:
        store.put(keys.VERDICTS_RESTORED, [verdict])
    settings = Settings.model_validate({"risk": risk or {}})
    ctx = make_run_context(store=store, project_root=root, settings=settings).for_stage("rate")
    RateStage().run(ctx)
    (finding,) = store.get_list(keys.FINDINGS, Finding)
    return finding, store.get(keys.SCAN_SUMMARY, ScanSummary)


def confirmed(votes: tuple[bool, ...] = (True,)) -> RestoredVerdict:
    asked = tuple(SampleVote(is_vulnerable=v, confidence=Confidence.HIGH) for v in votes)
    return RestoredVerdict(
        candidate_id=CANDIDATE_ID,
        verdict_dropped=False,
        is_vulnerable=True,
        confidence=Confidence.HIGH,
        cited_locations=(make_location(),),
        consensus=ConsensusSummary(votes=asked, decision=True),
    )


def dependency(**properties: str) -> Candidate:
    named = tuple((name.replace("__", "."), value) for name, value in properties.items())
    return make_candidate(
        kind=CandidateKind.DEPENDENCY,
        cwe=(1395,),
        taint_path=None,
        engine_severity=Severity.HIGH,
        properties=(("sca.cve", LISTED), *named),
    )


def snapshot(directory: Path, day: str) -> Path:
    directory.mkdir()
    (directory / f"kev-{day}.json").write_text(
        f'{{"vulnerabilities": [{{"cveID": "{LISTED}", "dateAdded": "2021-12-10"}}]}}', "utf-8"
    )
    (directory / f"epss-{day}.csv").write_text(f"cve,epss,percentile\n{LISTED},0.97,0.999\n")
    entry = f"{{source: synthetic, retrieved: {day}, licence: CC0-1.0}}"
    (directory / "PROVENANCE.yaml").write_text(
        f"kev-{day}.json: {entry}\nepss-{day}.csv: {entry}\n", "utf-8"
    )
    return directory


def test_the_weight_of_the_model_changes_the_confidence_of_the_same_finding(
    tmp_path: Path,
) -> None:
    candidate = make_candidate(engine_confidence=Confidence.HIGH)
    ignored, _ = rate(tmp_path, candidate, {"confidence": {"llm_weight": 0.0}}, confirmed())
    counted, _ = rate(tmp_path, candidate, {"confidence": {"llm_weight": 0.5}}, confirmed())
    assert (ignored.confidence, counted.confidence) == (Confidence.MEDIUM, Confidence.HIGH)


def test_a_split_vote_counts_for_less_than_a_unanimous_one(tmp_path: Path) -> None:
    candidate = make_candidate(engine_confidence=Confidence.HIGH)
    agreed, _ = rate(tmp_path, candidate, verdict=confirmed((True, True, True)))
    split, _ = rate(tmp_path, candidate, verdict=confirmed((True, True, False)))
    assert (agreed.confidence, split.confidence) == (Confidence.HIGH, Confidence.MEDIUM)


def test_the_cvss_31_vector_can_be_left_out(tmp_path: Path) -> None:
    kept, _ = rate(tmp_path, make_candidate())
    left_out, _ = rate(tmp_path, make_candidate(), {"cvss": {"emit_v31": False}})
    assert kept.cvss31_vector is not None and kept.cvss31_score is not None
    assert left_out.cvss31_vector is None and left_out.cvss31_score is None
    assert left_out.severity is kept.severity


BANDS = [
    {"severity": "critical", "min_score": 9.9},
    {"severity": "high", "min_score": 9.8},
    {"severity": "medium", "min_score": 1.0},
    {"severity": "low", "min_score": 0.5},
    {"severity": "info", "min_score": 0.0},
]


def test_the_severity_settings_are_the_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    default, _ = rate(tmp_path, make_candidate())
    banded, _ = rate(tmp_path, make_candidate(), {"severity": {"bands": BANDS}})
    assert default.severity is Severity.CRITICAL and banded.severity is Severity.MEDIUM
    policy = tmp_path / "policy.yaml"
    policy.write_text("severity: {source: cvss4}\n", "utf-8")
    monkeypatch.setenv(POLICY_ENV, str(policy))  # the file an operator names replaces the settings
    replaced, _ = rate(tmp_path, make_candidate(), {"severity": {"bands": BANDS}})
    assert replaced.severity is Severity.CRITICAL


def test_test_code_can_keep_its_severity(tmp_path: Path) -> None:
    in_tests = make_candidate(
        locations=(make_location(path="tests/test_accounts.py"),), taint_path=None
    )
    lowered, _ = rate(tmp_path, in_tests)
    kept, _ = rate(tmp_path, in_tests, {"severity": {"downgrade_test_code": False}})
    assert lowered.severity.rank == kept.severity.rank - 1


@pytest.mark.parametrize(
    "bands",
    [BANDS[:4], [*BANDS[:4], BANDS[0]], [*BANDS[:4], {"severity": "info", "min_score": 0.5}]],
)
def test_bands_that_cannot_rate_every_score_are_refused(bands: list[dict[str, Any]]) -> None:
    with pytest.raises(ValidationError, match=r"risk\.severity\.bands"):
        RiskSeveritySettings.model_validate({"bands": bands})


def test_the_asset_profile_sets_the_business_impact(tmp_path: Path) -> None:
    folder = SAMPLE_PATH.rsplit("/", 1)[0]

    def factors(risk: dict[str, Any] | None) -> dict[str, int]:
        finding, _ = rate(tmp_path, make_candidate(), risk)
        assert finding.risk is not None
        return {"band": finding.risk.owasp_impact, **dict(finding.risk.owasp_factors)}  # type: ignore[dict-item]

    rule = {"path_glob": f"{folder}/**", "criticality": "low"}
    unlisted = factors({"assets": [{"path_glob": "elsewhere/**", "criticality": "critical"}]})
    assert unlisted == factors(None)  # a rule for other files changes nothing here
    low = factors({"assets": [rule]})
    assert low["financial_damage"] == 1 and low["band"] < unlisted["band"]
    protected = factors({"assets": [{**rule, "data_classes": ["pii"]}]})
    assert (protected["privacy_violation"], protected["non_compliance"]) == (7, 7)


def test_the_mirror_signals_of_a_dependency_reach_the_report(tmp_path: Path) -> None:
    candidate = dependency(
        sca__kev=LISTED,
        sca__epss="0.94321",
        sca__cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    ).evolve()
    candidate = candidate.evolve(properties=(*candidate.properties, *MIRROR))
    finding, summary = rate(tmp_path, candidate)
    details = RatingDetails.from_finding(finding)
    assert (details.kev, details.epss, details.ssvc_decision) == (True, 0.94321, "act")
    assert summary.exploit_snapshot is None
    document = build_report_document(make_scan(), [finding], Settings())
    said = "listed in CISA KEV, EPSS 94.32%, SSVC act"
    assert said in render_html(document) and said in build_markdown(document)
    csv = CsvRenderer().render(document, tmp_path / "r.csv").read_text("utf-8")
    assert "0.94321" in csv and ",yes," in csv and ",act," in csv


def test_a_dependency_without_any_source_claims_nothing(tmp_path: Path) -> None:
    finding, _ = rate(tmp_path, dependency())
    nothing: dict[str, object] = {"cwe_mapping": (), "cwe_catalogue": None}
    assert RatingDetails.from_finding(finding).evolve(**nothing) == RatingDetails()
    code, _ = rate(tmp_path, make_candidate())
    assert RatingDetails.from_finding(code).evolve(**nothing) == RatingDetails()


def test_the_exploit_snapshot_adds_its_signals_and_says_when_it_is_old(tmp_path: Path) -> None:
    today = utc_now().date()
    fresh = snapshot(tmp_path / "fresh", today.isoformat())
    finding, summary = rate(tmp_path, dependency(), {"exploit": {"snapshot_dir": str(fresh)}})
    details = RatingDetails.from_finding(finding)
    assert (details.kev, details.epss, details.epss_percentile) == (True, 0.97, 0.999)
    assert finding.cvss4_vector is not None and "/E:A" in finding.cvss4_vector
    assert summary.exploit_snapshot == "current" and coverage_notes(summary, None) == ()

    day = today - timedelta(days=40)
    old = str(snapshot(tmp_path / "old", day.isoformat()))
    _, summary = rate(tmp_path, dependency(), {"exploit": {"snapshot_dir": old}})
    assert summary.exploit_snapshot == "stale"
    (note,) = coverage_notes(summary, None)
    assert day.isoformat() in note
    allowed = {"exploit": {"snapshot_dir": old, "max_snapshot_age_days": 60}}
    assert rate(tmp_path, dependency(), allowed)[1].exploit_snapshot == "current"


def test_an_unreadable_snapshot_is_reported_and_the_finding_stays(tmp_path: Path) -> None:
    missing = {"exploit": {"snapshot_dir": str(tmp_path / "nowhere")}}
    finding, summary = rate(tmp_path, dependency(), missing)
    assert finding.severity is Severity.HIGH and summary.exploit_snapshot == "unreadable"
    (note,) = coverage_notes(summary, None)
    assert "could not be read" in note


def test_the_posture_weights_change_the_score_of_the_report() -> None:
    finding = make_finding(severity=Severity.HIGH)
    settings = Settings.model_validate({"risk": {"posture": {"weights": {"high": 5.0}}}})
    default = build_report_document(make_scan(), [finding], Settings())
    changed = build_report_document(make_scan(), [finding], settings)
    assert default.posture is not None and changed.posture is not None
    assert changed.posture.score == default.posture.score + 10
    said = f"score {changed.posture.score} of 100, grade {changed.posture.grade}"
    assert said in render_html(changed) and said in build_markdown(changed)
    with pytest.raises(ValidationError, match="must not rise"):
        RiskPostureSettings.model_validate({"weights": {"low": 50.0}})


def test_the_chart_style_and_the_theme_reach_the_rendered_report(tmp_path: Path) -> None:
    document = build_report_document(make_scan(), [make_finding()], Settings())

    def page(name: str, **reporting: str) -> str:
        chosen = ReportingSettings.model_validate(reporting)
        target = tmp_path / f"{name}.html"
        return render_document(HtmlRenderer(), document, target, chosen).read_text("utf-8")

    colour, mono = page("colour"), page("mono", chart_style="monochrome")
    grey = 'fill="#404040"'  # the monochrome palette's "high"
    assert grey not in colour and grey in mono
    assert page("contrast", theme="high-contrast") != colour
