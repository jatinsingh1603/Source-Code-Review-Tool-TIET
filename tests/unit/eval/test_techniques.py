"""E26-02, #280: the technique report measures both arms and never invents a figure."""

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from codekavach.config.models.privacy import PerturbSettings
from codekavach.eval import techniques
from codekavach.eval.leakage import ABLATIONS
from codekavach.eval.techniques import (
    NOT_MEASURED,
    RESULTS_PATH,
    TECHNIQUES,
    measure,
    render_report,
    run_technique_report,
)
from codekavach.privacy.detect.mining import MinedTerm
from codekavach.privacy.mined import keep_normalised

ROOT = Path(__file__).resolve().parents[3]


def test_the_list_has_every_perturbation_the_configuration_has() -> None:
    listed = {name for item in TECHNIQUES for name in item.on["privacy"].get("perturb", {})}
    assert listed == set(PerturbSettings.model_fields)
    ablated = {
        name for extra in ABLATIONS.values() for name in extra.get("privacy", {}).get("perturb", {})
    }
    assert ablated == listed


def test_a_report_without_results_shows_no_figure() -> None:
    text = render_report()
    for item in TECHNIQUES:
        assert f"| {item.title} | " + " | ".join([NOT_MEASURED] * 7) + " |" in text
    assert "not implemented" not in text


@pytest.fixture
def toy(tmp_path: Path) -> Path:
    root = tmp_path / "toy"
    root.mkdir()
    (root / "app.py").write_text(
        "import os\n\n\ndef harvest(silo_name, quota):\n"
        "    if quota > 48250:\n        os.system('ls ' + silo_name)\n"
    )
    (root / "ground-truth.json").write_text(
        json.dumps(
            {
                "name": "toy",
                "synthetic": True,
                "vulnerabilities": [{"id": "T1", "cwe": 78, "file": "app.py", "line": 6}],
            }
        )
    )
    return root


def test_both_arms_are_run_and_every_cell_is_a_figure(toy: Path) -> None:
    wanted = tuple(t for t in TECHNIQUES if t.id in {"number-buckets", "elide-dead-context"})
    results = measure(str(toy), techniques=wanted)
    assert results["provider"] == "mock" and results["pipeline_only"] and results["level"] == "L3"
    # The off arm of one and the on arm of the other are the same settings: scanned once.
    assert results["scans"] == 3
    buckets = results["techniques"]["number-buckets"]
    assert buckets["payloads_changed"] is True
    assert set(buckets) >= {"precision", "recall", "f1", "f1_off", "flip_rate", "disclosure"}
    assert all(isinstance(buckets[key], float) for key in ("precision", "recall", "f1"))
    assert buckets["flip_rate"] is not None and buckets["disclosure"] is not None
    row = next(line for line in render_report(results).splitlines() if "| Number buck" in line)
    assert NOT_MEASURED not in row
    assert "checks the pipeline" in render_report(results), "a mock run says what it is"


def test_nothing_is_written_without_out(
    toy: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    empty = tmp_path / "cwd"
    empty.mkdir()
    monkeypatch.chdir(empty)
    monkeypatch.setattr(techniques.measure, "__kwdefaults__", {
        **(techniques.measure.__kwdefaults__ or {}), "techniques": TECHNIQUES[:1],
    })  # fmt: skip
    report = run_technique_report(dataset=str(toy))
    assert report["measured"] == 1 and report["files"] == [] and report["note"]
    assert list(empty.iterdir()) == []
    written = run_technique_report(dataset=str(toy), out="here")
    assert written["files"] == ["results.json", "summary.md"]
    assert sorted(p.name for p in (empty / "here").iterdir()) == ["results.json", "summary.md"]


def test_the_committed_report_is_current() -> None:
    spec = importlib.util.spec_from_file_location(
        "technique_report", ROOT / "tools" / "research" / "technique_report.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["technique_report"] = module
    spec.loader.exec_module(module)
    assert module.main(["--check"]) == 0
    committed: dict[str, Any] = json.loads((ROOT / RESULTS_PATH).read_text(encoding="utf-8"))
    assert set(committed["techniques"]) == {item.id for item in TECHNIQUES}


def test_the_miner_minimum_score_is_on_a_zero_to_one_scale() -> None:
    terms = tuple(
        MinedTerm(
            term=word, score=score, occurrences=3, sample_kinds=("identifier",), forms=(word,)
        )
        for word, score in (("accrual", 4.0), ("mandate", 2.0), ("ledger", 1.0))
    )
    assert [t.term for t in keep_normalised(terms, 0.35)] == ["accrual", "mandate"]
    assert keep_normalised((), 0.35) == ()
