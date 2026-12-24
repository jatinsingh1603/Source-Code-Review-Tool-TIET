"""OWASP risk rating, matrix, severity policy, context heuristics and the rated finding."""

from pathlib import Path

import pytest

from codekavach.core.cwe import default_data_dir
from codekavach.core.models.enums import CandidateKind, Confidence, Severity
from codekavach.core.models.finding import Finding
from codekavach.core.pipeline import keys
from codekavach.core.store.memory import InMemoryArtefactStore
from codekavach.risk.context import RatingContext
from codekavach.risk.cvss.v4 import Cvss4Vector
from codekavach.risk.matrix import MATRIX_SEVERITY, impact_level, likelihood_level
from codekavach.risk.owasp import OVERALL, band, rate_owasp, technical_impact_from
from codekavach.risk.rating import RatingEngine
from codekavach.risk.severity import (
    DEFAULT_BANDS,
    DEFAULT_POLICY,
    SeverityBand,
    SeverityPolicy,
    load_policy,
    map_severity,
    step_down,
)
from codekavach.risk.stage import RateStage
from codekavach.risk.taxonomy.loader import CweEntry, Editions, parse_knowledge_base
from codekavach.risk.taxonomy.mapper import StandardsAnnotator
from codekavach.risk.templates import base_vectors_for
from tests.support.factories import SAMPLE_LINE, SAMPLE_PATH, make_candidate
from tests.support.pipeline import make_run_context

KB = parse_knowledge_base(default_data_dir())


# --- OWASP risk rating and the matrix ---------------------------------------------------------


def test_owasp_bands_and_overall_table_follow_the_methodology() -> None:
    assert (band(2.9), band(3.0), band(5.99), band(6.0)) == ("low", "medium", "medium", "high")
    assert OVERALL[("high", "high")] == "critical"
    assert OVERALL[("low", "low")] == "note"
    assert OVERALL[("medium", "high")] == "high"
    assert len(OVERALL) == 9


def test_technical_impact_maps_cvss_consequences() -> None:
    full = Cvss4Vector.parse("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    factors = technical_impact_from(full)
    assert factors.loss_of_confidentiality == 9 and factors.loss_of_accountability == 9
    xss = Cvss4Vector.parse("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N")
    factors = technical_impact_from(xss)
    assert factors.loss_of_confidentiality == 6 and factors.loss_of_accountability == 7


def test_context_moves_owasp_likelihood() -> None:
    family = KB.families["sql-injection"]
    cvss = Cvss4Vector.parse(family.cvss4)
    open_ = rate_owasp(RatingContext(entry_point="network"), cvss=cvss, threat=family.threat)
    guarded = rate_owasp(
        RatingContext(entry_point="network", authentication_required=True),
        cvss=cvss,
        threat=family.threat,
    )
    local = rate_owasp(RatingContext(entry_point="local"), cvss=cvss, threat=family.threat)
    assert open_.likelihood_score > guarded.likelihood_score > local.likelihood_score
    assert open_.overall in ("high", "critical")


def test_matrix_levels_and_labels() -> None:
    assert [impact_level(s) for s in (0.0, 3.9, 4.0, 8.9, 9.0)] == [1, 2, 3, 4, 5]
    assert likelihood_level(9.0, Confidence.HIGH) == 5
    assert likelihood_level(9.0, Confidence.LOW) == 4
    assert likelihood_level(0.0, Confidence.MEDIUM) == 1
    assert len(MATRIX_SEVERITY) == 25
    assert MATRIX_SEVERITY[(5, 5)] == "critical" and MATRIX_SEVERITY[(1, 1)] == "low"
    assert MATRIX_SEVERITY[(3, 3)] == "medium" and MATRIX_SEVERITY[(4, 4)] == "high"


# --- CVSS templates and context -----------------------------------------------------------------


def test_templates_adjust_vectors_with_evidence() -> None:
    family = KB.families["sql-injection"]
    v4, v31, rationale, adjustments = base_vectors_for(
        RatingContext(entry_point="local", authentication_required=True), family
    )
    assert v4.get("AV") == "L" and v4.get("PR") == "L"
    assert v31.as_dict["AV"] == "L" and v31.as_dict["PR"] == "L"
    assert {"local_entry_point", "authentication_required"} <= set(adjustments)
    assert dict(rationale)["AV"].startswith("untrusted data enters from a local")
    default4, *_ = base_vectors_for(RatingContext(), family)
    assert v4.score() < default4.score()


def test_engine_vector_wins_over_the_template() -> None:
    vector = "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
    v4, *_ = base_vectors_for(RatingContext(cvss4_vector=vector), KB.families["xss"])
    assert v4.to_string() == vector


@pytest.mark.parametrize(
    ("cwe", "cvss31", "cvss4"),
    [
        (601, 6.1, 5.1),  # open redirect, the usual scoring, not that of a forged request
        (90, 8.2, 8.8),
        (643, 7.5, 8.7),
        (208, 3.7, 6.3),
        (295, 7.4, 9.1),
        (776, 7.5, 8.7),
        (89, 9.4, 9.3),  # a weakness its family describes keeps the family's vector
        (352, 6.5, 6.9),
    ],
)
def test_a_weakness_its_family_does_not_describe_has_its_own_vector(
    cwe: int, cvss31: float, cvss4: float
) -> None:
    rating = RatingEngine(KB).rate(RatingContext(cwe=(cwe,)), confidence=Confidence.HIGH)
    assert (rating.cvss31_score, rating.cvss4_score) == (cvss31, cvss4)
    entry = KB.weaknesses[cwe]
    said = dict(rating.metric_rationale)["vector"]
    assert said == (
        f"default Base vector of CWE-{cwe}: {entry.cvss_reason}"
        if entry.cvss_reason
        else f"default Base vector of the {entry.family} weakness family"
    )


def test_own_vectors_are_adjusted_like_those_of_the_family_and_give_way_to_the_engine() -> None:
    entry, family = KB.weaknesses[601], KB.families["csrf"]
    guarded, guarded31, _, steps = base_vectors_for(
        RatingContext(authentication_required=True), family, entry
    )
    assert (guarded.get("PR"), guarded31.as_dict["PR"]) == ("L", "L")
    assert steps == ("authentication_required",)
    vector = "CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
    v4, *_ = base_vectors_for(RatingContext(cvss4_vector=vector), family, entry)
    assert v4.to_string() == vector


@pytest.mark.parametrize(
    "fields",
    [
        {"cvss31": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"},
        {
            "cvss4": KB.families["csrf"].cvss4,
            "cvss31": KB.families["csrf"].cvss31,
        },
        {
            "cvss4": "CVSS:4.0/AV:N",
            "cvss31": KB.families["csrf"].cvss31,
            "cvss_reason": "a vector without its metrics",
        },
    ],
)
def test_an_incomplete_own_vector_fails_the_load(fields: dict[str, str]) -> None:
    with pytest.raises(ValueError, match=r"together|CVSS|metric"):
        CweEntry.model_validate(
            {"id": 601, "name": "Open redirect", "abstraction": "base", "family": "csrf", **fields}
        )


def test_context_reads_entry_point_and_auth_guard() -> None:
    lines = {
        1: "from flask import request",
        2: "@app.route('/a')",
        3: "@login_required",
        4: "def handler():",
        5: "    q = request.args['q']",
        6: "    cursor.execute('select ' + q)",
    }
    text = "\n".join(lines[i] for i in sorted(lines))
    candidate = make_candidate()
    context = RatingContext.for_candidate(
        candidate,
        read_line=lambda _path, line: lines.get(line),
        file_text=lambda _path: "\n" * (SAMPLE_LINE - 7) + text + "\n" * 5,
    )
    assert context.entry_point == "network"
    assert context.authentication_required is True
    assert context.has_taint_path and not context.is_test_code
    test_context = RatingContext.for_candidate(
        candidate.evolve(
            locations=(candidate.locations[0].model_copy(update={"path": "tests/test_x.py"}),),
            taint_path=None,
        )
    )
    assert test_context.is_test_code


# --- severity policy ---------------------------------------------------------------------------


def test_policy_bands_downgrades_and_model_opt_in(tmp_path: Path) -> None:
    engine = RatingEngine(KB)
    production = engine.rate(RatingContext(cwe=(89,)), confidence=Confidence.HIGH)
    in_tests = engine.rate(RatingContext(cwe=(89,), is_test_code=True), confidence=Confidence.HIGH)
    assert production.severity is Severity.CRITICAL
    assert "policy:test_code_downgrade" in in_tests.adjustments
    dismissed = engine.rate(
        RatingContext(cwe=(89,)),
        confidence=Confidence.LOW,
        model_is_vulnerable=False,
        model_confidence=Confidence.HIGH,
    )
    assert dismissed.severity is Severity.CRITICAL  # default: the model does not move severity
    opt_in = RatingEngine(KB, policy=SeverityPolicy(model_downgrade=True)).rate(
        RatingContext(cwe=(89,)),
        confidence=Confidence.LOW,
        model_is_vulnerable=False,
        model_confidence=Confidence.HIGH,
    )
    assert opt_in.severity is step_down(Severity.CRITICAL)
    assert "policy:model_downgrade" in opt_in.adjustments
    strict = SeverityPolicy(
        bands=(
            SeverityBand(severity=Severity.CRITICAL, min_score=9.5),
            SeverityBand(severity=Severity.HIGH, min_score=6.0),
            SeverityBand(severity=Severity.MEDIUM, min_score=3.0),
            SeverityBand(severity=Severity.LOW, min_score=0.1),
            SeverityBand(severity=Severity.INFO, min_score=0.0),
        )
    )
    assert strict.from_score(9.3) is Severity.HIGH
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text("severity:\n  source: strictest\n  engine_floor: true\n")
    loaded = load_policy(policy_file)
    assert loaded.source == "strictest" and loaded.engine_floor
    policy_file.write_text("severity: [broken")
    assert load_policy(policy_file) is DEFAULT_POLICY
    with pytest.raises(ValueError, match=r"0\.0"):
        SeverityPolicy(bands=(SeverityBand(severity=Severity.HIGH, min_score=7.0),))


def test_map_severity_keeps_its_contract_with_a_rating() -> None:
    rating = RatingEngine(KB).rate(RatingContext(cwe=(79,)), confidence=Confidence.MEDIUM)
    assert map_severity(make_candidate(), None, rating=rating) is rating.severity


def test_rating_runs_without_a_knowledge_base() -> None:
    result = RatingEngine(None).rate(RatingContext(cwe=(89,)), confidence=Confidence.MEDIUM)
    assert result.cvss4_score > 0 and result.family is None
    assert result.to_risk().family is None


# --- the annotator and the rated finding --------------------------------------------------------


def test_annotator_fills_standards_and_compliance() -> None:
    notes = StandardsAnnotator(KB).annotations((89,))
    assert notes.owasp[0].id == "A05:2025" and notes.owasp[0].basis == "official"
    schemes = {ref.scheme for ref in notes.taxonomy}
    assert {"owasp-asvs", "capec", "cwe-top25"} <= schemes
    frameworks = {ref.scheme for ref in notes.compliance}
    assert {"pci-dss", "iso27001", "nist-ssdf", "rbi", "sebi"} <= frameworks
    assert all(ref.basis == "derived" for ref in notes.compliance)
    assert any(ref.url and "cwe.mitre.org" in ref.url for ref in notes.references)
    assert notes.remediation


def test_a_weakness_with_its_own_advice_does_not_get_the_family_cheat_sheets() -> None:
    notes = StandardsAnnotator(KB).annotations((829,))  # pull_request_target, family integrity
    titles = " ".join(ref.title or "" for ref in notes.references)
    assert "pull_request_target" in notes.remediation
    assert "Mass Assignment" not in titles and "Prototype" not in titles
    assert "cwe.mitre.org" in " ".join(ref.url or "" for ref in notes.references)


@pytest.mark.parametrize(
    ("cwe", "word"),
    [(942, "origin"), (489, "debug"), (326, "TLS 1.2"), (311, "encryption at rest")],
)
def test_configuration_weaknesses_get_advice_about_themselves(cwe: int, word: str) -> None:
    # CORS and debug mode got cookie and session advice; a TLS version and an unencrypted
    # database got password-hashing advice and the Password Storage Cheat Sheet.
    notes = StandardsAnnotator(KB).annotations((cwe,))
    titles = " ".join(ref.title or "" for ref in notes.references)
    assert word in notes.remediation
    assert "Session Management" not in titles and "Password Storage" not in titles
    assert "HttpOnly" not in notes.remediation and "Argon2id" not in notes.remediation


def test_the_stage_sees_the_login_in_front_of_a_finding(tmp_path: Path) -> None:
    source = tmp_path / SAMPLE_PATH
    source.parent.mkdir(parents=True)
    vectors = []
    for guard in ("@login_required\n", "@cached\n"):
        handler = f"from flask import request\n{guard}def handler():\n"
        blank = "\n" * (SAMPLE_LINE - 4)
        source.write_text(blank + handler + "    run()\n" * 5, encoding="utf-8")
        store = InMemoryArtefactStore()
        store.put(keys.CANDIDATES, [make_candidate(taint_path=None)])
        RateStage().run(make_run_context(store=store, project_root=tmp_path).for_stage("rate"))
        (finding,) = store.get_list(keys.FINDINGS, Finding)
        vectors.append(Cvss4Vector.parse(finding.cvss4_vector or "").get("PR"))
    assert vectors == ["L", "N"], "the guard was read from the redacted text of the file"


def test_the_stage_populates_every_rating_field(tmp_path: Path) -> None:
    source = tmp_path / SAMPLE_PATH
    source.parent.mkdir(parents=True)
    source.write_text("x = 1\n" * (SAMPLE_LINE + 10), encoding="utf-8")
    store = InMemoryArtefactStore()
    store.put(keys.CANDIDATES, [make_candidate()])
    RateStage().run(make_run_context(store=store, project_root=tmp_path).for_stage("rate"))
    (finding,) = store.get_list(keys.FINDINGS, Finding)
    assert finding.cvss4_vector and finding.cvss4_vector.startswith("CVSS:4.0/")
    assert finding.cvss31_vector and finding.cvss31_score is not None
    assert Cvss4Vector.parse(finding.cvss4_vector).score() == finding.cvss4_score
    assert finding.owasp and finding.compliance and finding.taxonomy and finding.references
    assert finding.remediation
    assert finding.risk is not None and finding.risk.family == "sql-injection"
    assert finding.risk.cvss4_nomenclature == "CVSS-B"
    assert 1 <= finding.likelihood.level <= 5 and finding.impact.level == 5
    assert finding.likelihood.rationale


def test_engine_rated_kinds_keep_the_engine_severity_and_a_matching_vector() -> None:
    engine = RatingEngine(KB)
    for severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW):
        result = engine.rate(
            RatingContext(
                cwe=(250,), kind=CandidateKind.MISCONFIGURATION, engine_severity=severity
            ),
            confidence=Confidence.HIGH,
        )
        assert result.severity is severity
        assert DEFAULT_POLICY.from_score(result.cvss4_score) is severity
        assert DEFAULT_POLICY.from_score(result.cvss31_score) is severity
        assert result.to_risk().severity_source == "engine"
    # A hotspot (Bandit's "import subprocess") keeps its rule's rating, not the worst case of
    # its weakness family (command injection would be critical).
    hotspot = engine.rate(
        RatingContext(cwe=(78,), kind=CandidateKind.HOTSPOT, engine_severity=Severity.LOW),
        confidence=Confidence.HIGH,
    )
    assert hotspot.severity is Severity.LOW
    kev = engine.rate(
        RatingContext(
            cwe=(1395,), kind=CandidateKind.DEPENDENCY, engine_severity=Severity.HIGH, kev=True
        ),
        confidence=Confidence.HIGH,
    )
    assert kev.cvss4.get("E") == "A" and kev.nomenclature == "CVSS-BT"


@pytest.mark.parametrize(
    "bands",
    [
        pytest.param((*DEFAULT_BANDS[:4], SeverityBand(severity=Severity.LOW, min_score=0.0)),
                     id="a severity twice"),
        pytest.param(DEFAULT_BANDS[:3] + DEFAULT_BANDS[4:], id="fewer than five"),
        pytest.param(
            (SeverityBand(severity=Severity.CRITICAL, min_score=7.0),
             SeverityBand(severity=Severity.HIGH, min_score=9.0), *DEFAULT_BANDS[2:]),
            id="out of order",
        ),
        pytest.param(
            (DEFAULT_BANDS[0], SeverityBand(severity=Severity.HIGH, min_score=9.0),
             *DEFAULT_BANDS[2:]),
            id="overlapping",
        ),
    ],
)  # fmt: skip
def test_malformed_severity_bands_are_rejected(bands: tuple[SeverityBand, ...]) -> None:
    with pytest.raises(ValueError, match="severity bands"):
        SeverityPolicy(bands=bands)


def test_the_top25_rank_is_the_best_of_every_weakness_named() -> None:
    # CWE-321 (a hard-coded key) is the narrower one and unranked; CWE-798 is number 22 of 2024.
    base = parse_knowledge_base(default_data_dir(), Editions(cwe_top25="2024"))
    result = RatingEngine(base).rate(RatingContext(cwe=(798, 321)), confidence=Confidence.HIGH)
    assert result.entry is not None and result.entry.id == 321
    assert result.to_risk().top25_rank == 22
    unranked = RatingEngine(base).rate(RatingContext(cwe=(321,)), confidence=Confidence.HIGH)
    assert unranked.to_risk().top25_rank is None
