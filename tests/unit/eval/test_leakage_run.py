"""``run_leakage``: the gate stops the run, a stored scan is attacked as recorded (#281)."""

import json
import logging
from pathlib import Path
from typing import Any

import pytest

from codekavach.config import load_settings
from codekavach.core.pipeline.runner import run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.store.layout import StateLayout
from codekavach.eval import attackers, leakage, scanrun
from codekavach.eval.controls import RunControls
from codekavach.eval.corpus import PayloadCorpus, PayloadView
from codekavach.eval.errors import EvaluationError
from codekavach.eval.leakage import run_leakage, run_leakage_eval
from codekavach.privacy.egress.ledger import open_reader

PASSPHRASE = {
    "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE": "passphrase",
    "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE": "env:LEAK_PASSPHRASE",
    "LEAK_PASSPHRASE": "a synthetic passphrase for tests",  # pragma: allowlist secret
}
SOURCE = """import sqlite3


def find_TABLE_NUMBER(COLUMN):
    connection = sqlite3.connect('app.db')
    query = "SELECT * FROM TABLE WHERE c = '" + COLUMN + "'"
    return connection.execute(query).fetchall()
"""
NAMES = {
    "bakery": ("croissant_ledger", "sourdough_batch"),
    "garage": ("gearbox_docket", "clutch_warranty"),
}


@pytest.fixture(autouse=True)
def environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in {**PASSPHRASE, "CODEKAVACH_HOME": str(tmp_path / "home")}.items():
        monkeypatch.setenv(name, value)


def stored(root: Path, kind: str, functions: int = 2, **overrides: Any) -> str:
    """Scan a small project and return the scan's id; its state stays below ``root``."""
    table, column = NAMES[kind]
    root.mkdir()
    (root / ".git").mkdir()
    for number in range(functions):
        text = SOURCE.replace("TABLE", table).replace("COLUMN", column)
        (root / f"{kind}_{number}.py").write_text(text.replace("NUMBER", str(number)))
    settings = {"llm": {"default_provider": "mock"}, "reporting": {"output_dir": "out"}}
    outcome = run_scan(
        load_settings(target=root, cli_overrides={**settings, **overrides}),
        str(root),
        salt=ScanSalt.from_hex("5e" * 32),
    )
    return str(outcome.scan.id)


# --- a stored scan ------------------------------------------------------------------------------


def test_the_corpus_is_the_ledger_of_the_scan_in_order(tmp_path: Path) -> None:
    root = tmp_path / "bakery"
    scan = stored(root, "bakery")
    settings = load_settings(target=root).settings
    layout = StateLayout(root / ".codekavach")
    corpus = list(PayloadCorpus.from_ledger(layout, scan_id=scan, settings=settings))
    recorded = list(open_reader(layout, settings=settings).records(scan))
    sent = [r for r in recorded if r.outcome.value in {"sent", "blocked", "not_sent_dry_run"}]
    assert corpus and [p.seq for p in corpus] == [r.seq for r in sent]
    assert [p.payload_hash for p in corpus] == [r.payload_hash for r in sent]
    assert {(p.level, p.provider) for p in corpus} == {("L3", "mock")}
    assert all(p.segments for p in corpus), "each payload names the lines it was cut from"
    assert "sqlite3" not in repr(corpus)


def test_a_stored_scan_is_attacked_and_named(tmp_path: Path, caplog: Any, capsys: Any) -> None:
    root = tmp_path / "bakery"
    scan = stored(root, "bakery")
    caplog.set_level(logging.DEBUG)
    results = run_leakage("latest", target=root, out=str(tmp_path / "out"))
    assert results["scan"]["id"] == scan and results["dataset"] is None
    assert results["zero_leak"] is True
    [(level, entry)] = results["levels"].items()
    assert level == "L3" and results["scan"]["payloads"] == entry["payloads_prepared"] > 0
    assert entry["canary"]["by_category"]["identifier"]["checked"] > 0
    assert entry["identifier"]["status"] == entry["stitching"]["status"] == "measured"
    assert entry["identifier"]["exact_recovered"] == 0 and entry["stitching"]["coverage"] > 0
    # A client's code carries no labels.
    assert entry["inference"]["status"] == "not_applicable"
    assert entry["privacy_score"] is None and "labelled" in entry["score_reason"]
    assert entry["detection_f1"] is None and results["ablations"] == []
    output = json.dumps(results) + caplog.text + "".join(capsys.readouterr())
    output += "".join(p.read_text() for p in (tmp_path / "out").iterdir())
    for name in NAMES["bakery"]:
        assert name not in output


def test_two_projects_give_their_own_figures(tmp_path: Path) -> None:
    ids = {
        kind: stored(tmp_path / kind, kind, functions)
        for kind, functions in (("bakery", 1), ("garage", 3))
    }
    found = {kind: run_leakage(ids[kind], target=tmp_path / kind) for kind in ids}
    counts = {kind: result["scan"]["payloads"] for kind, result in found.items()}
    assert counts["bakery"] < counts["garage"]
    with pytest.raises(EvaluationError, match="no stored scan"):
        run_leakage(ids["garage"], target=tmp_path / "bakery")


def test_l1_names_are_found_in_a_stored_l1_scan(tmp_path: Path) -> None:
    root = tmp_path / "garage"
    scan = stored(root, "garage", privacy={"level": "L1"})
    entry = run_leakage(scan, target=root)["levels"]["L1"]
    assert entry["canary"]["passed"] and entry["identifier"]["exact_rate"] == 1.0


def test_a_term_listed_after_the_scan_is_found_in_what_was_sent(tmp_path: Path) -> None:
    root = tmp_path / "garage"
    scan = stored(root, "garage", privacy={"level": "L1"})
    terms = tmp_path / "terms.txt"
    terms.write_text("gearbox_docket\n")
    controls = RunControls(
        overrides={"privacy": {"domain_terms_file": str(terms)}}, use_user_config=False
    )
    results = run_leakage(scan, target=root, controls=controls)
    gate = results["levels"]["L1"]["canary"]
    assert results["zero_leak"] is False and gate["by_category"]["term"]["occurrences"] > 0
    assert gate["seq"] and "gearbox" not in json.dumps(results)


# --- selection ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("arguments", "code"),
    [
        ({}, "nothing_to_evaluate"),
        ({"scan": "latest", "dataset": "kavachbank"}, "scan_dataset_conflict"),
        ({"scan": "latest", "levels": ["L1"]}, "level_with_scan"),
        ({"scan": "latest"}, "scan_not_found"),
        ({"dataset": "kavachbank", "attackers": ["nosuch"]}, "unknown_attacker"),
        ({"dataset": "kavachbank", "attackers": ["canary", "llm"]}, "unknown_attacker"),
        ({"dataset": "no-such-dataset"}, "dataset_not_found"),
    ],
)
def test_what_cannot_be_evaluated_is_refused(
    arguments: dict[str, Any], code: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(leakage, "scan_dataset", lambda *_a, **_k: pytest.fail("a scan ran"))
    with pytest.raises(EvaluationError) as raised:
        run_leakage_eval(target=tmp_path, **arguments)
    assert raised.value.code == code
    if code == "unknown_attacker":
        for name in ("canary", "identifier", "inference", "stitching"):
            assert name in str(raised.value.hint)


# --- the gate -------------------------------------------------------------------------------------


@pytest.fixture
def toy(tmp_path: Path) -> Path:
    """A dataset with one flaw; its business term is one the scan is not told about."""
    root = tmp_path / "toy"
    root.mkdir()
    (root / "app.py").write_text(
        "import os\n\n\ndef harvest_quota(silo_name):\n    os.system('ls ' + silo_name)\n"
    )
    (root / "ground-truth.json").write_text(
        json.dumps(
            {
                "name": "toy",
                "synthetic": True,
                "sector": "retail",
                "vulnerabilities": [{"id": "T1", "cwe": 78, "file": "app.py", "line": 5}],
                "terms": ["silo tariff"],
            }
        )
    )
    return root


def leak(monkeypatch: pytest.MonkeyPatch, *, level: str) -> list[str]:
    """Make the scan at ``level`` leak the term, and record each scan and each attacker run."""
    events: list[str] = []
    real = scanrun.scan_dataset

    def scan(*args: Any, **kwargs: Any) -> Any:
        art = real(*args, **kwargs)
        events.append(f"scan {kwargs['level']}")
        if kwargs["level"] == level:
            art.payloads.append(PayloadView("c", "# silo tariff", "sent", seq=41, level=level))
        return art

    def spy(_attack: Any) -> dict[str, Any]:
        events.append("attacker")
        raise AssertionError("an attacker ran after the gate failed")

    monkeypatch.setattr(leakage, "scan_dataset", scan)
    monkeypatch.setattr(leakage, "ATTACKERS", dict.fromkeys(attackers.ATTACKERS, spy))
    return events


def test_a_failed_gate_stops_the_run_and_is_reported(
    toy: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events = leak(monkeypatch, level="L4")
    results = run_leakage(dataset=str(toy), levels=["L3", "L4"], out=str(tmp_path / "out"))
    assert events == ["scan L3", "scan L4"], "no attacker and no ablation"
    assert results["zero_leak"] is False and results["ablations"] == []
    assert results["levels"]["L4"]["canary"]["seq"] == [41]
    for entry in results["levels"].values():
        assert entry["privacy_score"] is None and entry["leakage_score"] is None
        assert entry["identifier"]["status"] == "not_run"
    summary = (tmp_path / "out" / "summary.md").read_text()
    assert "**FAILED**" in summary and "| 41 |" in summary and "not measured" in summary
    assert not (tmp_path / "out" / "frontier.svg").exists()
    assert "silo tariff" not in summary + (tmp_path / "out" / "results.json").read_text()


def test_a_subset_of_attackers_gives_no_score(toy: Path) -> None:
    results = run_leakage(dataset=str(toy), levels=["L3"], attackers=["canary"], ablations=False)
    entry = results["levels"]["L3"]
    assert entry["privacy_score"] is None and "not requested" in entry["score_reason"]
    for name, rates in attackers.RATES.items():
        assert entry[name]["status"] == "not_requested" and entry[name]["reason"]
        assert all(entry[name][rate] is None for rate in rates)


def test_results_say_where_they_come_from(toy: Path) -> None:
    results = run_leakage(dataset=str(toy), levels=["L3"], ablations=False)
    block = results["provenance"]
    assert block["command"].endswith("--provider mock --level L3")
    assert len(block["dataset_sha256"]) == 64 and block["generated_at"] and block["tool_version"]
    entry = results["levels"]["L3"]
    assert entry["score_reason"] is None and 0 <= entry["privacy_score"] <= 100
    assert results["dataset"]["sector"] == "retail"
