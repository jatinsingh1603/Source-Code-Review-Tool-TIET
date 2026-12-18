"""The slice-shape prototype runs on the sample application and the note reports it (E26-01)."""

from pathlib import Path

from tools.research.shape_signature import DEFAULT_ROOT, jaccard, shapes, summary

NOTE = Path(__file__).resolve().parents[3] / "docs/research/notes/slice-shape-k-anonymity.md"


def test_leaf_text_never_enters_a_signature(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text(
        "def transfer_funds(amount):\n    if amount > 10:\n        return ledger.debit(amount)\n"
        "    return None\n\n"
        "def x(y):\n    if y > 99:\n        return q.r(y)\n    return None\n",
        encoding="utf-8",
    )
    first, second = shapes(tmp_path)
    assert first.grams == second.grams
    assert jaccard(first.grams, second.grams) == 1.0
    assert not any("transfer" in gram or "ledger" in gram for g in first.grams for gram in g)


def test_the_note_reports_what_the_prototype_measures() -> None:
    result = summary(DEFAULT_ROOT, 0.8)
    row = (
        f"| 0.8 | {result['functions']} | {result['unique_k1']} | {result['k_at_most_2']} | "
        f"{result['max_k']} | {result['unique_k1_40_nodes_or_more']} |"
    )
    assert row in NOTE.read_text(encoding="utf-8")
    assert "status: research-only" in NOTE.read_text(encoding="utf-8")
