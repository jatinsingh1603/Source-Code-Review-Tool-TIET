"""``run_leakage``: the gate stops the run, a stored scan is attacked as recorded (#281)."""

import json
import logging
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from codekavach.config import load_settings
from codekavach.core.pipeline.context import ConsentDecision
from codekavach.core.pipeline.runner import run_scan
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.store.layout import StateLayout
from codekavach.eval import attackers, leakage, scanrun
from codekavach.eval.controls import RunControls
from codekavach.eval.corpus import PayloadCorpus, PayloadView
from codekavach.eval.datasets.layouts import load_dataset
from codekavach.eval.errors import EvaluationError
from codekavach.eval.leakage import run_leakage, run_leakage_eval
from codekavach.eval.techniques import TECHNIQUES, measure
from codekavach.privacy.egress.ledger import LedgerReader, open_reader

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


def scan_again(target: Path) -> str:
    settings = {"llm": {"default_provider": "mock"}, "reporting": {"output_dir": "out"}}
    loaded = load_settings(target=target, cli_overrides=settings)
    return str(run_scan(loaded, str(target), salt=ScanSalt.from_hex("5e" * 32)).scan.id)


# --- a stored scan ------------------------------------------------------------------------------


def test_a_project_without_listed_terms_is_not_said_to_have_been_checked_for_them(
    tmp_path: Path,
) -> None:
    root = tmp_path / "bakery"
    stored(root, "bakery")
    note = leakage.gate_note(run_leakage(scan="latest", target=root))
    assert note is not None and "lists no business term" in note
    listed = RunControls(overrides={"privacy": {"domain_terms": ["halwa mandate"]}})
    found = run_leakage(scan="latest", target=root, controls=listed)
    assert found["zero_leak"] is True and leakage.gate_note(found) is None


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


def test_the_latest_scan_is_one_of_the_directory_asked_for(tmp_path: Path) -> None:
    """A newer scan of a directory beside it is not silently measured in its place."""
    root = tmp_path / "bakery"
    whole = stored(root, "bakery")
    for name in ("one", "two"):
        (root / name).mkdir()
        (root / f"{name}/app.py").write_text((root / "bakery_0.py").read_text())
    beside = scan_again(root / "two")
    assert run_leakage("latest", target=root / "two")["scan"]["id"] == beside
    assert run_leakage("latest", target=root / "one")["scan"]["id"] == whole
    assert run_leakage("latest", target=root)["scan"]["id"] == whole


L1_AS_WRITTEN = {"level": "L1", "domain_miner": {"apply": "off"}}


def test_l1_names_are_found_in_a_stored_l1_scan(tmp_path: Path) -> None:
    root = tmp_path / "garage"
    scan = stored(root, "garage", privacy=L1_AS_WRITTEN)
    entry = run_leakage(scan, target=root)["levels"]["L1"]
    assert entry["canary"]["passed"] and entry["identifier"]["exact_rate"] == 1.0


def test_a_term_listed_after_the_scan_is_found_in_what_was_sent(tmp_path: Path) -> None:
    root = tmp_path / "garage"
    scan = stored(root, "garage", privacy=L1_AS_WRITTEN)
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


def leak(monkeypatch: pytest.MonkeyPatch, *, level: str, variant: str | None = None) -> list[str]:
    """Make the scan at ``level`` leak the term, and record each scan and each attacker run.

    With ``variant`` only the ablation of that name leaks, and attackers may run.
    """
    events: list[str] = []
    real = scanrun.scan_dataset

    def scan(*args: Any, **kwargs: Any) -> Any:
        extra = kwargs.get("extra")
        name = next((n for n, e in leakage.ABLATIONS.items() if e is extra), None)
        art = real(*args, **{**kwargs, "provider": "mock"})  # nothing in a test is sent
        events.append(f"scan {kwargs['level']}" if name is None else f"ablation {name}")
        if kwargs["level"] == level and name == variant:
            art.payloads.append(PayloadView("c", "# silo tariff", "sent", seq=41, level=level))
        return art

    def spy(_attack: Any) -> dict[str, Any]:
        events.append("attacker")
        raise AssertionError("an attacker ran after the gate failed")

    monkeypatch.setattr(leakage, "scan_dataset", scan)
    if variant is None:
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
    assert "--provider mock --level L3 --dictionary none --seed " in block["command"]
    assert len(block["dataset_sha256"]) == 64 and block["generated_at"] and block["tool_version"]
    entry = results["levels"]["L3"]
    assert entry["score_reason"] is None and 0 <= entry["privacy_score"] <= 100
    assert results["dataset"]["sector"] == "retail"


def test_a_failed_gate_in_an_ablation_stops_the_ones_after_it(
    toy: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events = leak(monkeypatch, level="L3", variant="role-hints")
    results = run_leakage(dataset=str(toy), levels=["L3"], out=str(tmp_path / "out"))
    order = list(leakage.ABLATIONS)
    ran = order[: order.index("role-hints") + 1]
    assert events == ["scan L3", *(f"ablation {name}" for name in ran)]
    assert results["zero_leak"] is False and results["levels"]["L3"]["canary"]["passed"]
    assert results["ablations"][-1]["seq"] == [41]
    summary = (tmp_path / "out" / "summary.md").read_text()
    assert "failed in the ablation role-hints (ledger entries 41)" in summary


def remote_controls() -> RunControls:
    lab = {
        "kind": "openai-compatible",
        "base_url": "https://llm.example.com/v1",
        "model": "lab-1",
        "api_key": "env:LAB_KEY",
    }
    return RunControls(
        overrides={
            "llm": {"providers": {"lab": lab}},
            "privacy": {"egress": {"provider_host_allowlist": ["llm.example.com"]}},
        },
        use_user_config=False,
        approve=lambda _request: ConsentDecision(granted=True, source="flag"),
    )


def test_after_a_leak_nothing_more_goes_to_a_remote_provider(
    toy: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LAB_KEY", "synthetic-value")
    events = leak(monkeypatch, level="L2")
    results = run_leakage(
        dataset=str(toy),
        levels=["L2", "L3", "L4"],
        provider="lab",
        out=str(tmp_path / "out"),
        controls=remote_controls(),
    )
    assert events == ["scan L2"]
    assert results["zero_leak"] is False and results["levels_not_run"] == ["L3", "L4"]
    assert "nothing was sent for L3, L4" in (tmp_path / "out" / "summary.md").read_text()


def test_nothing_checked_is_not_a_pass(toy: Path) -> None:
    (toy / "app.py").write_text("x = 1\n")
    truth = json.loads((toy / "ground-truth.json").read_text())
    (toy / "ground-truth.json").write_text(json.dumps({**truth, "vulnerabilities": []}))
    results = run_leakage(dataset=str(toy), levels=["L0"], ablations=False)
    assert results["zero_leak"] is None
    assert "nothing to check" in str(leakage.gate_note(results))
    entry = results["levels"]["L0"]["stitching"]
    assert entry["status"] == "not_applicable" and entry["coverage"] is None


def test_a_level_that_checked_nothing_is_named_and_the_gate_does_not_pass(
    toy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = scanrun.scan_dataset

    def one_level_without_payloads(*args: Any, **options: Any) -> Any:
        art = real(*args, **options)
        if art.level == "L3":
            art.payloads = []
        return art

    monkeypatch.setattr(leakage, "scan_dataset", one_level_without_payloads)
    results = run_leakage(dataset=str(toy), levels=["L2", "L3"], ablations=False)
    assert results["levels"]["L2"]["payloads_prepared"]
    assert results["zero_leak"] is None, "L3 was not checked, so the run did not pass"
    assert "No payload was recorded at L3" in str(leakage.gate_note(results))


def test_a_payload_whose_text_is_gone_was_not_checked(
    toy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    read = LedgerReader.payload_text
    asked: list[str] = []

    def lose_the_first(self: Any, payload_hash: str) -> Any:
        asked.append(payload_hash)
        return None if payload_hash == asked[0] else read(self, payload_hash)

    options: dict[str, Any] = {"levels": ["L2"], "ablations": False, "seed": 1}
    assert run_leakage(dataset=str(toy), **options)["zero_leak"] is True
    monkeypatch.setattr(LedgerReader, "payload_text", lose_the_first)
    results = run_leakage(dataset=str(toy), **options)
    assert results["levels"]["L2"]["payloads_prepared"] and results["zero_leak"] is None
    assert "no longer holds the text" in str(leakage.gate_note(results))


# --- which variants may run -----------------------------------------------------------------------


@pytest.mark.parametrize("enforcement", ["reject", "clamp"])
def test_a_locked_setting_is_not_measured_and_does_not_end_the_run(
    enforcement: str, toy: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``reject`` used to end the run after the levels; ``clamp`` measured the locked value."""
    policy = tmp_path / "policy.toml"
    policy.write_text(
        f'policy_version = 1\norganisation = "Example"\nenforcement = "{enforcement}"\n'
        f"expires = {(datetime.now(UTC) + timedelta(days=9)).date()}\n"
        '[lock]\n"privacy.literals.numeric_mode" = "bucket"\n'
    )
    monkeypatch.setenv("CODEKAVACH_ORG_POLICY", str(policy))
    chosen = {name: leakage.ABLATIONS[name] for name in ("numbers-kept", "enums-kept")}
    monkeypatch.setattr(leakage, "ABLATIONS", chosen)
    results = run_leakage(dataset=str(toy), levels=["L3"])
    numbers, enums = results["ablations"]
    assert "does not permit" in numbers["skipped_reason"] and numbers["leakage_score"] is None
    assert enums["skipped_reason"] is None and enums["canary_passed"] is True
    assert results["zero_leak"] is True
    assert "* numbers-kept: " in leakage.leakage_markdown(results)
    wanted = tuple(item for item in TECHNIQUES if item.id == "number-buckets")
    row = measure(str(toy), techniques=wanted)["techniques"]["number-buckets"]
    assert set(row) == {"skipped_reason"}


def test_real_code_is_not_sent_with_settings_that_show_more(
    toy: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LAB_KEY", "synthetic-value")

    def refusals(*, synthetic: bool, provider: str) -> set[str]:
        dataset = replace(load_dataset(toy), synthetic=synthetic)
        return {
            name
            for name, extra in leakage.ABLATIONS.items()
            if scanrun.variant_refusal(
                dataset, remote_controls(), level="L3", provider=provider, extra=extra
            )
        }

    assert refusals(synthetic=False, provider="lab") == {
        "sink-window-slices",
        "role-hints",
        "exact-labels",
        "numbers-kept",
        "enums-kept",
        "security-keeplist",
    }
    assert refusals(synthetic=True, provider="lab") == set()
    assert refusals(synthetic=False, provider="mock") == set()


def test_each_setting_a_variant_changes_is_known_to_show_more_or_less() -> None:
    """A new variant must say which of its values shows more, or real code would be sent with it."""
    variants = [*leakage.ABLATIONS.values(), *(arm for t in TECHNIQUES for arm in (t.on, t.off))]
    changed = {key for extra in variants for key, _ in scanrun._leaves(extra)}
    assert changed <= scanrun.SHOWS_MORE.keys()
