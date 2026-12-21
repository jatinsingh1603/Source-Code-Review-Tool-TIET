"""E26-02: the technique report lists every technique and never claims a measurement."""

import importlib.util
import sys
from pathlib import Path

from codekavach.eval.techniques import NOT_MEASURED, TECHNIQUES, render_report, run_technique_report
from codekavach.privacy.detect.mining import MinedTerm
from codekavach.privacy.suggest import keep_normalised

ROOT = Path(__file__).resolve().parents[3]


def test_every_technique_has_a_row_and_none_is_reported_as_measured() -> None:
    text = render_report()
    for item in TECHNIQUES:
        assert f"| {item.title} |" in text
    assert "| measured |" not in text and NOT_MEASURED in text
    assert text.count("not implemented |") == sum(1 for item in TECHNIQUES if not item.covered)


def test_a_measured_row_shows_its_figures(tmp_path: Path) -> None:
    figures = {"precision": 0.9, "recall": 0.5, "f1": 0.643, "flip_rate": 0.1, "disclosure": -0.2}
    text = render_report({"number-buckets": figures})
    assert "| Number bucketing | measured | 0.900 | 0.500 | 0.643 | 0.100 | -0.200 |" in text
    summary = run_technique_report(out=str(tmp_path / "report.md"))
    assert summary["measured"] == 0 and (tmp_path / "report.md").is_file()


def test_the_committed_report_is_current() -> None:
    spec = importlib.util.spec_from_file_location(
        "technique_report", ROOT / "tools" / "research" / "technique_report.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["technique_report"] = module
    spec.loader.exec_module(module)
    assert module.main(["--check"]) == 0


def test_the_miner_minimum_score_is_on_a_zero_to_one_scale() -> None:
    terms = tuple(
        MinedTerm(term=word, score=score, occurrences=3, sample_kinds=("identifier",))
        for word, score in (("accrual", 4.0), ("mandate", 2.0), ("ledger", 1.0))
    )
    assert [t.term for t in keep_normalised(terms, 0.35)] == ["accrual", "mandate"]
    assert keep_normalised((), 0.35) == ()
