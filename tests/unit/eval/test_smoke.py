"""CI smoke evaluation on KavachBank with the mock provider (#280, #281)."""

import json
from pathlib import Path

from codekavach.eval.controls import RunControls
from codekavach.eval.detection import run_detection
from codekavach.eval.leakage import CANARIES, run_leakage


def test_detection_smoke(tmp_path: Path) -> None:
    results = run_detection("kavachbank", ["L2"], ["mock"], str(tmp_path), None)
    arms = {a["arm"]: a for a in results["arms"]}
    engines = arms["engines-only"]["overall"]
    assert engines["recall"] >= 0.8, "the engines must find most planted vulnerabilities"
    assert engines["f1_ci"][0] <= engines["f1"] <= engines["f1_ci"][1]
    assert arms["llm-raw"]["skipped_reason"]
    for name in ("results.json", "summary.md", "table.tex", "f1.svg"):
        assert (tmp_path / name).is_file()
    assert json.loads((tmp_path / "results.json").read_text())["kind"] == "detection"


LEVELS = ("L1", "L2", "L4")


def test_leakage_smoke_zero_leak(tmp_path: Path) -> None:
    results = run_leakage(
        dataset="kavachbank",
        levels=LEVELS,
        out=str(tmp_path),
        ablations=False,
        dictionary="supplied",
        seed=11,
    )
    assert results["zero_leak"], "no planted value may reach a payload, L1 included"
    for level in LEVELS:
        gate = results["levels"][level]["canary"]
        assert all(gate["by_category"][name]["checked"] for name in ("secret", "pii", "term"))
    for level in ("L1", "L2"):
        gate = results["levels"][level]["canary"]
        assert gate["probe_payloads"] > 0, "the canary module must be in a payload to prove a thing"
    l1, l2, l4 = (results["levels"][level] for level in LEVELS)
    assert l2["identifier"]["subword_rate"] < 0.4
    assert l1["privacy_score"] < l2["privacy_score"]
    assert l4["payloads_sent"] > 0 and l4["privacy_score"] is None and l4["score_reason"]
    text = "".join(p.read_text() for p in tmp_path.iterdir())
    for canary in CANARIES:
        assert canary.value not in text
    assert "hunter2hunter2" not in text


def test_the_blind_arm_keeps_every_planted_value_from_l2_up() -> None:
    """The privacy layer is told nothing, and half of the values did not exist before this run."""
    results = run_leakage(dataset="kavachbank", levels=["L2", "L3"], ablations=False)
    assert results["arm"]["dictionary"] == "none" and results["zero_leak"]
    for entry in results["levels"].values():
        rates = entry["canary"]["rates"]
        for name in ("secret", "pii", "term"):
            assert rates[name]["count"] == 0
            assert rates[name]["of"] >= 9, "values must be in the code that was used"
            assert rates[name]["ci95"][1] > 0, "no leak among a few values is not a rate of zero"


def test_the_blind_arm_says_that_l1_sends_the_names_and_texts_it_was_not_told_about() -> None:
    results = run_leakage(dataset="kavachbank", levels=["L1"], ablations=False, seed=11)
    gate = results["levels"]["L1"]["canary"]
    assert results["zero_leak"] is False
    assert gate["rates"]["term"]["count"] > 0
    assert gate["rates"]["secret"]["count"] == gate["rates"]["pii"]["count"] == 0


def test_l1_shows_the_names_of_the_project_and_mined_words_hide_some_of_them(
    tmp_path: Path,
) -> None:
    """The attack reads nearly every name at L1 as written, and fewer with the default settings."""
    rates = []
    for apply in ("off", "redact"):
        overrides = {"privacy": {"domain_miner": {"apply": apply}}}
        results = run_leakage(
            dataset="kavachbank",
            levels=["L1"],
            out=str(tmp_path / apply),
            ablations=False,
            dictionary="supplied",
            seed=11,
            controls=RunControls(overrides=overrides, use_user_config=False),
        )
        rates.append(results["levels"]["L1"]["identifier"]["subword_rate"])
    as_written, mined = rates
    assert as_written > 0.9
    assert mined < as_written
