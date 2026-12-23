"""The published evaluation results say where they come from and still describe the code (#282).

When the slow test fails because behaviour rightly changed, repeat the commands of
``docs/research/results/README.md`` on a clean commit and publish what they give.
"""

import json
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from codekavach.eval.leakage import run_leakage

REPOSITORY = Path(__file__).resolve().parents[3]
PUBLISHED = REPOSITORY / "docs" / "research" / "results" / "kavachbank-mock"
RUNS = ["results.json", "leakage/results.json", "techniques/results.json"]
TOLERANCE = 0.05
RATES = [
    ("identifier", "exact_rate"),
    ("identifier", "subword_rate"),
    ("inference", "evidence_share"),
    ("stitching", "coverage"),
    ("stitching", "linkability"),
]


def published(name: str) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads((PUBLISHED / name).read_text(encoding="utf-8"))
    return loaded


@pytest.mark.parametrize("name", RUNS)
def test_a_published_run_names_its_command_commit_and_date(name: str) -> None:
    record = published(name)["provenance"]
    assert record["command"].startswith("codekavach eval ")
    assert len(record["commit"]) == 40 and int(record["commit"], 16)
    assert record["uncommitted_changes"] is False
    assert datetime.fromisoformat(record["generated_at"]).tzinfo is not None
    assert record["dataset_sha256"] and record["seeds"]


def test_the_published_tables_show_the_published_numbers() -> None:
    whitepaper = (REPOSITORY / "docs" / "guide" / "whitepaper.md").read_text(encoding="utf-8")
    for level, entry in published("leakage/results.json")["levels"].items():
        (row,) = [
            line
            for line in whitepaper.splitlines()
            if line.startswith(f"| {level} | pass") and line.count("|") == 6
        ]
        rate = entry["identifier"]["subword_rate"]
        assert [cell.strip() for cell in row.split("|")[3:6]] == [
            "not measured" if rate is None else f"{rate:.2f}",
            f"{entry['stitching']['coverage']:.2f}",
            f"{entry['stitching']['linkability']:.2f}",
        ]


@pytest.mark.slow
@pytest.mark.timeout(600)
def test_a_fresh_run_agrees_with_the_published_leakage_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CODEKAVACH_HOME", str(tmp_path / "home"))
    before = published("leakage/results.json")
    fresh = run_leakage(dataset="kavachbank", levels=list(before["levels"]), ablations=False)
    assert fresh["zero_leak"] is before["zero_leak"] is True
    drift = []
    for level, old in before["levels"].items():
        new = fresh["levels"][level]
        assert new["canary"]["passed"] is old["canary"]["passed"], level
        for attack, rate in RATES:
            was, now = old[attack][rate], new[attack][rate]
            if (was is None) != (now is None) or (was is not None and abs(was - now) > TOLERANCE):
                drift.append(f"{level} {attack}.{rate}: published {was}, now {now}")
        if abs(old["detection_f1"] - new["detection_f1"]) > TOLERANCE:
            drift.append(f"{level} F1: published {old['detection_f1']}, now {new['detection_f1']}")
    assert not drift, "\n".join(drift)
