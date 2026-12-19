"""The E36-01 matcher: tolerance policy, CWE family, pillar rule and one-to-one assignment."""

from types import SimpleNamespace
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from codekavach.eval.matching import (
    CweHierarchy,
    Matcher,
    MatchKind,
    MatchPolicy,
    default_hierarchy,
)
from tests.support.factories import make_ground_truth, make_match_case

MATCHER = Matcher()


def finding(
    fid: str, line: int, cwe: int = 89, path: str = "app/db.py", end: int | None = None
) -> Any:
    location = SimpleNamespace(path=path, start_line=line, end_line=end or line)
    return SimpleNamespace(id=fid, cwe=(cwe,), locations=(location,))


def test_three_lines_away_matches_by_default_and_not_with_zero_tolerance() -> None:
    found, truth = make_match_case(truth_line=10, finding_line=13)
    report = MATCHER.match([found], truth)
    assert [r.truth_id for r in report.true_positives] == ["GT-1"]
    assert report.true_positives[0].kind is MatchKind.EXACT_LINE
    assert report.true_positives[0].line_distance == 3
    strict = MATCHER.match([found], truth, MatchPolicy(line_tolerance=0))
    assert strict.true_positives == () and strict.false_negatives == ("GT-1",)


@pytest.mark.parametrize("general", [20, 74, 664, 707, 284])
def test_a_pillar_or_class_answer_never_matches_a_base_item(general: int) -> None:
    found, truth = make_match_case(finding_cwe=general, truth_cwe=89)
    report = MATCHER.match([found], truth)
    assert report.true_positives == ()
    assert len(report.false_positives) == 1


def test_a_family_match_is_counted_and_marked_as_not_exact() -> None:
    found, truth = make_match_case(finding_cwe=943, truth_cwe=89)  # 89 is a child of 943
    report = MATCHER.match([found], truth, MatchPolicy(reject_pillar_cwe=False))
    result = report.true_positives[0]
    assert result.kind is MatchKind.CWE_FAMILY and result.cwe_exact is False
    assert result.cwe_distance == 1 and result.rule == "cwe_family_distance_1"
    sibling, truth = make_match_case(finding_cwe=90, truth_cwe=89)  # siblings under 943
    assert MATCHER.match([sibling], truth).true_positives[0].cwe_distance == 2
    assert MATCHER.match([sibling], truth, MatchPolicy(cwe_mode="exact")).true_positives == ()


def test_a_cwe_under_another_pillar_never_matches() -> None:
    found, truth = make_match_case(finding_cwe=22, truth_cwe=89)
    assert MATCHER.match([found], truth, MatchPolicy(max_family_distance=10)).true_positives == ()


def test_duplicates_are_not_false_positives() -> None:
    truth = make_ground_truth(("app/db.py", 10, 89))
    report = MATCHER.match([finding("a", 10), finding("b", 11), finding("c", 40)], truth)
    assert [r.finding_id for r in report.true_positives] == ["a"]
    assert [r.finding_id for r in report.duplicates] == ["b"]
    assert [r.finding_id for r in report.false_positives] == ["c"]


def test_regions_and_file_level_items() -> None:
    from codekavach.core.models import Language  # noqa: PLC0415
    from codekavach.core.models.location import CodeRegion  # noqa: PLC0415
    from codekavach.eval.groundtruth import GroundTruthItem, GroundTruthSet  # noqa: PLC0415

    truth = GroundTruthSet(
        [
            GroundTruthItem(id="R", dataset="d", path="a.py", region=CodeRegion(start_line=40,
                            end_line=46), cwe=89, label="vulnerable", language=Language.PYTHON),
            GroundTruthItem(id="F", dataset="d", path="b.py", cwe=79, label="vulnerable",
                            language=Language.PYTHON),
        ]
    )  # fmt: skip
    report = MATCHER.match([finding("1", 42, path="a.py"), finding("2", 900, 79, "b.py")], truth)
    kinds = {r.truth_id: r.kind for r in report.true_positives}
    assert kinds == {"R": MatchKind.WITHIN_REGION, "F": MatchKind.FILE_ONLY}
    assert report.policy == MatchPolicy()


LINES = st.lists(st.integers(1, 60), min_size=0, max_size=12)


@given(truth_lines=LINES, finding_lines=LINES, seed=st.randoms())
def test_assignment_is_one_to_one_order_invariant_and_bounded(
    truth_lines: list[int], finding_lines: list[int], seed: Any
) -> None:
    truth = make_ground_truth(*(("a.py", line, 89) for line in truth_lines))
    findings = [finding(f"f{n:02d}", line) for n, line in enumerate(finding_lines)]
    report = MATCHER.match(findings, truth)
    matched = [r.truth_id for r in report.true_positives]
    assert len(matched) == len(set(matched)) <= len(truth)
    shuffled = list(findings)
    seed.shuffle(shuffled)
    assert MATCHER.match(shuffled, truth) == report


CWES = st.sampled_from(
    [20, 22, 23, 74, 77, 78, 79, 89, 90, 94, 95, 284, 502, 664, 707, 862, 943, 9999]
)


@given(a=CWES, b=CWES, limit=st.integers(0, 4))
def test_family_matching_is_reflexive_bounded_and_rejects_pillars(
    a: int, b: int, limit: int
) -> None:
    view = default_hierarchy()
    assert view.distance(a, a) == 0
    distance = view.distance(a, b)
    found, truth = make_match_case(finding_cwe=a, truth_cwe=b)
    report = MATCHER.match([found], truth, MatchPolicy(max_family_distance=limit))
    if report.true_positives:
        assert a == b or (distance is not None and distance <= limit)
    if a != b and view.abstraction(a) in ("pillar", "class") and view.abstraction(b) == "base":
        assert report.true_positives == ()


def test_the_hierarchy_file_is_read_and_unknown_cwes_match_only_themselves() -> None:
    view = default_hierarchy()
    assert view.abstraction(707) == "pillar" and view.abstraction(89) == "base"
    assert view.ancestors(564) == [564, 89, 943, 74, 707]
    assert view.distance(9999, 89) is None
    assert CweHierarchy({}).distance(1, 1) == 0
