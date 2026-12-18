"""Ground truth: ordering, pairs, JSONL round trip, de-duplication, splits and the label audit."""

import json
from datetime import date
from pathlib import Path

import pytest

from codekavach.core.models import Language
from codekavach.core.models.location import CodeRegion
from codekavach.eval.groundtruth import (
    GroundTruthError,
    GroundTruthItem,
    GroundTruthSet,
    audit_labels,
    normalised_body,
)


def _item(
    ident: str,
    path: str,
    *,
    label: str = "vulnerable",
    line: int | None = 3,
    pair: str | None = None,
    when: date | None = None,
    cwe: int | None = 89,
) -> GroundTruthItem:
    return GroundTruthItem.model_validate(
        {
            "id": ident,
            "dataset": "synthetic",
            "path": path,
            "region": None if line is None else CodeRegion(start_line=line, end_line=line + 2),
            "cwe": cwe,
            "label": label,
            "pair_id": pair,
            "language": Language.PYTHON,
            "collected": when,
        }
    )


def test_items_are_ordered_and_grouped() -> None:
    truth = GroundTruthSet(
        [_item("b", "p2/x.py"), _item("a", "p1/y.py"), _item("c", "p1/y.py", line=1)]
    )
    assert [item.id for item in truth.items] == ["c", "a", "b"]
    assert set(truth.by_path) == {"p1/y.py", "p2/x.py"}
    assert len(truth.by_path["p1/y.py"]) == 2
    assert truth.items[0].project == "p1"


def test_a_duplicate_id_is_refused() -> None:
    with pytest.raises(GroundTruthError, match="duplicate"):
        GroundTruthSet([_item("a", "p/x.py"), _item("a", "p/y.py")])


def test_pairs_need_both_sides_and_cwe_counts_skip_safe_items() -> None:
    truth = GroundTruthSet(
        [
            _item("v1", "p/a.py", pair="P1"),
            _item("s1", "p/a.py", label="safe", line=9, pair="P1"),
            _item("v2", "p/b.py", pair="P2", cwe=None),
        ]
    )
    pairs = truth.pairs()
    assert [(v.id, s.id) for v, s in pairs] == [("v1", "s1")]
    assert truth.counts_by_cwe() == {89: 1, None: 1}


def test_jsonl_round_trips(tmp_path: Path) -> None:
    truth = GroundTruthSet(
        [_item("a", "p/x.py", when=date(2024, 1, 2)), _item("b", "q/y.py", line=None)]
    )
    target = tmp_path / "truth.jsonl"
    truth.save_jsonl(target)
    assert GroundTruthSet.load_jsonl(target) == truth
    target.write_text(target.read_text(encoding="utf-8") + "\n{broken\n", encoding="utf-8")
    with pytest.raises(GroundTruthError, match="line 4"):
        GroundTruthSet.load_jsonl(target)


def test_normalising_drops_comments_and_whitespace() -> None:
    left = "def f(x):  # look\n    return   x\n"
    right = "def f(x):\n    /* block */ return x"
    assert normalised_body(left) == normalised_body(right) == "def f(x): return x"


def test_deduplicate_removes_an_exact_duplicate_body_and_keeps_unreadable_items() -> None:
    truth = GroundTruthSet(
        [
            _item("a", "p/one.py"),
            _item("b", "p/two.py"),
            _item("c", "p/three.py"),
            _item("d", "p/four.py", line=None),
        ]
    )
    bodies = {"a": "x = 1  # first", "b": "x =   1", "c": None}
    kept, report = truth.deduplicate(on="function_body", read=lambda item: bodies.get(item.id))
    assert report.removed == ("b",)
    assert report.kept == 3 and len(kept) == 3
    assert report.unreadable == ("c",)
    assert "d" in {item.id for item in kept.items}


def test_split_by_project_never_shares_a_project() -> None:
    truth = GroundTruthSet([_item(f"i{n}", f"proj{n % 4}/f{n}.py") for n in range(12)])
    train, test = truth.split_by_project(ratios=(0.75, 0.25))
    assert {i.project for i in train.items}.isdisjoint({i.project for i in test.items})
    assert len(train) + len(test) == len(truth)
    assert len(test) > 0
    with pytest.raises(GroundTruthError):
        truth.split_by_project(ratios=(1.0, 0.0))


def test_split_by_time_places_a_later_item_after_the_cutoff_only() -> None:
    truth = GroundTruthSet(
        [
            _item("old", "p/a.py", when=date(2023, 5, 1)),
            _item("new", "p/b.py", when=date(2025, 6, 1)),
            _item("undated", "p/c.py"),
        ]
    )
    before, after = truth.split_by_time(date(2024, 12, 31), collected_until=date(2024, 1, 1))
    assert {i.id for i in before.items} == {"old", "undated"}
    assert {i.id for i in after.items} == {"new"}
    with pytest.raises(GroundTruthError, match="no date"):
        truth.split_by_time(date(2024, 12, 31))


def test_an_unreviewed_audit_reports_no_accuracy_and_a_reviewed_one_does(tmp_path: Path) -> None:
    truth = GroundTruthSet([_item(f"i{n}", f"p/f{n}.py") for n in range(20)])
    first = audit_labels(truth, directory=tmp_path, sample=5, seed=7)
    assert first.sampled == 5 and first.accuracy is None
    rows = [json.loads(line) for line in first.path.read_text(encoding="utf-8").splitlines()]
    again = tmp_path / "again"
    again.mkdir()
    assert [r["id"] for r in rows] == [
        json.loads(line)["id"]
        for line in audit_labels(truth, directory=again, sample=5, seed=7)
        .path.read_text(encoding="utf-8")
        .splitlines()
    ]
    rows[0].update(verdict="correct", reviewer="ra")
    rows[1].update(verdict="wrong", reviewer="ra")
    rows[2].update(verdict="correct", reviewer="")
    first.path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    reviewed = audit_labels(truth, directory=tmp_path, sample=5, seed=99)
    assert (reviewed.reviewed, reviewed.correct, reviewed.accuracy) == (2, 1, 0.5)
    with pytest.raises(GroundTruthError):
        audit_labels(truth, directory=tmp_path, sample=0)


def test_no_llm_module_imports_the_ground_truth() -> None:
    llm = Path(__file__).resolve().parents[3] / "src" / "codekavach" / "llm"
    offenders = [
        path.name
        for path in llm.rglob("*.py")
        if "codekavach.eval" in path.read_text(encoding="utf-8")
    ]
    assert offenders == []
