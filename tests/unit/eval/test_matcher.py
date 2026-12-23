"""The evaluation finding matcher: line window, CWE family and the pillar rule (#278)."""

import random

from hypothesis import given
from hypothesis import strategies as st

from codekavach.eval.datasets.layouts import TruthItem
from codekavach.eval.matcher import TOO_GENERAL, Reported, family, match

SQLI = TruthItem(id="T1", cwe=89, file="app/db.py", line=20)


def found(line: int, cwe: int = 89, *, file: str = "app/db.py", rid: str = "F1") -> Reported:
    return Reported(id=rid, file=file, start=line, end=line, cwes=(cwe,))


def test_a_finding_three_lines_away_matches_and_one_more_does_not() -> None:
    assert match([SQLI], [found(23)]).matched == [(SQLI, found(23))]
    assert match([SQLI], [found(23)], window=0).matched == []
    miss = match([SQLI], [found(24)])
    assert (miss.missed, miss.false_positives) == ([SQLI], [found(24)])


def test_a_finding_in_the_same_family_matches() -> None:
    assert match([SQLI], [found(20, 943)]).matched


def test_a_pillar_cwe_never_matches_a_base_label_wherever_it_is() -> None:
    authz = TruthItem(id="T2", cwe=862, file="app/views.py", line=5)
    result = match([authz], [found(5, 284, file="app/views.py")])
    assert result.matched == []
    assert result.missed == [authz]


def test_a_pillar_cwe_still_matches_a_label_with_the_same_cwe() -> None:
    pillar = TruthItem(id="T3", cwe=284, file="app/views.py", line=5)
    assert match([pillar], [found(5, 284, file="app/views.py")]).matched


def test_extra_findings_on_one_label_are_duplicates_not_false_positives() -> None:
    result = match([SQLI], [found(20, rid="F1"), found(21, rid="F2")])
    assert (len(result.matched), result.duplicates, result.false_positives) == (1, 1, [])


def test_a_finding_on_a_safe_control_is_a_false_positive() -> None:
    control = TruthItem(id="C1", cwe=89, file="app/db.py", line=40, kind="safe")
    result = match([SQLI, control], [found(40)])
    assert result.on_controls == [(control, found(40))]
    assert result.false_positives == [found(40)]


def test_an_unlabelled_family_and_a_manifest_are_out_of_scope() -> None:
    result = match([SQLI], [found(5, 327), found(1, 1395, file="requirements.txt")])
    assert (result.out_of_scope, result.false_positives) == (2, [])


def test_a_file_level_label_matches_any_line() -> None:
    whole = TruthItem(id="T4", cwe=78, file="app/run.py", line=0)
    assert match([whole], [found(400, 78, file="app/run.py")]).matched


layout = st.lists(
    st.tuples(st.integers(1, 60), st.sampled_from([89, 943, 78, 284, 22])), max_size=12
)


@given(layout, layout, st.randoms(use_true_random=False))
def test_each_label_is_taken_once_and_order_does_not_matter(
    labels: list[tuple[int, int]], reports: list[tuple[int, int]], rnd: random.Random
) -> None:
    truth = [TruthItem(id=f"T{n}", cwe=c, file="a.py", line=at) for n, (at, c) in enumerate(labels)]
    reported = [found(at, c, file="a.py", rid=f"F{n}") for n, (at, c) in enumerate(reports)]
    first = match(truth, reported)
    shuffled = list(reported)
    rnd.shuffle(shuffled)
    again = match(truth, shuffled)
    assert first.matched == again.matched
    assert len({t.id for t, _ in first.matched}) == len(first.matched)
    assert len(first.matched) <= min(len(truth), len(reported))
    assert len(first.matched) + len(first.missed) == len(truth)
    for label, rep in first.matched:
        general = set(rep.cwes) & TOO_GENERAL
        assert not general or label.cwe in general


@given(st.integers(1, 2000))
def test_family_matching_is_reflexive(cwe: int) -> None:
    label = TruthItem(id="T", cwe=cwe, file="a.py", line=1)
    assert match([label], [found(1, cwe, file="a.py")]).matched
    assert family(cwe) == family(cwe)


def test_a_finding_on_a_label_the_limit_left_out_is_not_a_false_positive() -> None:
    other = TruthItem(id="T9", cwe=89, file="app/db.py", line=90)
    result = match([SQLI], [found(20), found(90, rid="F2")], unscored=[other])
    assert [item.id for item, _ in result.matched] == ["T1"]
    assert result.false_positives == [] and result.out_of_scope == 1
    assert len(match([SQLI], [found(90)]).false_positives) == 1


def test_two_labels_with_one_id_are_two_labels() -> None:
    twin = TruthItem(id="T1", cwe=89, file="app/db.py", line=90)
    result = match([SQLI, twin], [found(20)])
    assert result.matched == [(SQLI, found(20))]
    assert result.missed == [twin]
