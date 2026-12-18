"""The overall risk posture score and grade (E29-01)."""

import subprocess
import sys

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from codekavach.core.models.enums import FindingStatus, Severity
from codekavach.core.models.finding import Finding
from codekavach.risk.posture import (
    DEFAULT_WEIGHTS,
    METHOD_VERSION,
    PostureWeights,
    RiskPosture,
    compute_posture,
    grade_for,
)
from tests.support.factories import make_finding, make_summary


def findings(*pairs: tuple[Severity, FindingStatus]) -> list[Finding]:
    return [make_finding(severity=s, status=status) for s, status in pairs]


def test_a_clean_scan_scores_full_marks() -> None:
    posture = compute_posture(make_summary(files_scanned=10), [])
    assert (posture.score, posture.grade, posture.drivers) == (100.0, "A", ())
    assert posture.method_version == METHOD_VERSION


def test_findings_cost_their_default_weight() -> None:
    found = findings(
        (Severity.CRITICAL, FindingStatus.OPEN),
        (Severity.HIGH, FindingStatus.CONFIRMED),
        (Severity.MEDIUM, FindingStatus.OPEN),
        (Severity.LOW, FindingStatus.OPEN),
        (Severity.INFO, FindingStatus.OPEN),
    )
    posture = compute_posture(make_summary(files_scanned=50), found)
    assert posture.score == 100.0 - (40 + 15 + 5 + 1)
    assert posture.grade == "E"
    assert posture.drivers == (
        "1 critical finding",
        "1 high finding",
        "1 medium finding",
        "1 low finding",
    )


def test_a_large_scan_is_scaled_by_its_size() -> None:
    found = findings((Severity.CRITICAL, FindingStatus.OPEN))
    small = compute_posture(make_summary(files_scanned=100), found)
    large = compute_posture(make_summary(files_scanned=400), found)
    assert (small.score, large.score) == (60.0, 90.0)


def test_closed_findings_do_not_count_but_an_accepted_risk_does() -> None:
    closed = findings(
        (Severity.CRITICAL, FindingStatus.FIXED),
        (Severity.CRITICAL, FindingStatus.FALSE_POSITIVE),
        (Severity.CRITICAL, FindingStatus.SUPPRESSED),
    )
    assert compute_posture(make_summary(), closed).score == 100.0
    accepted = findings((Severity.HIGH, FindingStatus.ACCEPTED_RISK))
    assert compute_posture(make_summary(), accepted).score == 85.0


def test_the_score_never_falls_below_zero() -> None:
    found = findings(*[(Severity.CRITICAL, FindingStatus.OPEN)] * 10)
    posture = compute_posture(make_summary(files_scanned=1), found)
    assert (posture.score, posture.grade, posture.drivers) == (0.0, "E", ("10 critical findings",))


@pytest.mark.parametrize(
    ("score", "grade"),
    [(100.0, "A"), (90.0, "A"), (89.9, "B"), (75.0, "B"), (74.9, "C"), (60.0, "C"),
     (59.9, "D"), (40.0, "D"), (39.9, "E"), (0.0, "E")],
)  # fmt: skip
def test_grade_bands_at_each_boundary(score: float, grade: str) -> None:
    assert grade_for(score) == grade


def test_custom_weights_apply() -> None:
    weights = PostureWeights(critical=50, high=20, medium=10, low=2, info=1)
    found = findings((Severity.INFO, FindingStatus.OPEN), (Severity.LOW, FindingStatus.OPEN))
    assert compute_posture(make_summary(), found, weights=weights).score == 97.0


@pytest.mark.parametrize(
    "bad",
    [{"critical": -1.0}, {"high": 101.0}, {"medium": float("nan")}, {"low": 50.0}],
)
def test_weights_are_validated(bad: dict[str, float]) -> None:
    with pytest.raises(ValidationError):
        PostureWeights(**bad)


def test_a_posture_whose_grade_disagrees_with_its_score_is_rejected() -> None:
    with pytest.raises(ValidationError):
        RiskPosture(score=95.0, grade="C")
    with pytest.raises(ValidationError):
        RiskPosture(score=95.04, grade="A")


@given(
    st.lists(
        st.tuples(st.sampled_from(list(Severity)), st.sampled_from(list(FindingStatus))),
        max_size=40,
    ),
    st.integers(min_value=0, max_value=100_000),
)
def test_the_score_is_bounded_rounded_and_consistent(
    pairs: list[tuple[Severity, FindingStatus]], files: int
) -> None:
    posture = compute_posture(make_summary(files_scanned=files), findings(*pairs))
    assert 0.0 <= posture.score <= 100.0
    assert posture.score == round(posture.score, 1)
    assert posture.grade == grade_for(posture.score)


@given(st.sampled_from([Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]))
def test_one_more_open_finding_never_raises_the_score(severity: Severity) -> None:
    base = findings((Severity.MEDIUM, FindingStatus.OPEN))
    more = [*base, *findings((severity, FindingStatus.OPEN))]
    summary = make_summary(files_scanned=30)
    assert compute_posture(summary, more).score <= compute_posture(summary, base).score


def test_the_result_is_the_same_in_another_process() -> None:
    code = (
        "from codekavach.core.models.enums import FindingStatus, Severity;"
        "from codekavach.risk.posture import compute_posture;"
        "from tests.support.factories import make_finding, make_summary;"
        "f=[make_finding(severity=Severity.HIGH, status=FindingStatus.OPEN)]*3;"
        "print(compute_posture(make_summary(files_scanned=250), f).model_dump_json())"
    )
    here = compute_posture(
        make_summary(files_scanned=250),
        findings(*[(Severity.HIGH, FindingStatus.OPEN)] * 3),
        weights=DEFAULT_WEIGHTS,
    )
    out = (
        subprocess.run([sys.executable, "-c", code], check=True, capture_output=True, text=True)
        .stdout.strip()
        .splitlines()[-1]
    )
    assert RiskPosture.model_validate_json(out) == here
