"""The published evaluation results say where they come from and still describe the code (#282).

When the slow test fails because behaviour rightly changed, repeat the commands of
``docs/research/results/README.md`` on a clean commit and publish what they give.
"""

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from codekavach.eval.intervals import rate_text
from codekavach.eval.leakage import ARM_LABELS, leakage_markdown, run_leakage
from codekavach.eval.redaction import redaction_markdown

REPOSITORY = Path(__file__).resolve().parents[3]
RESULTS = REPOSITORY / "docs" / "research" / "results"
PUBLISHED = RESULTS / "kavachbank-mock"
LEAKAGE = ["leakage", "leakage-L2-L4", "leakage-supplied"]
RUNS = ["results.json", "techniques/results.json", *(f"{name}/results.json" for name in LEAKAGE)]
WHITEPAPER = REPOSITORY / "docs" / "guide" / "whitepaper.md"
TOLERANCE = 0.05
RATES = [
    ("identifier", "exact_rate"),
    ("identifier", "subword_rate"),
    ("inference", "evidence_share"),
    ("stitching", "coverage"),
    ("stitching", "linkability"),
    ("reidentification", "top1_rate"),
]
LEAKAGE_COLUMNS = re.compile(
    r"canary|identifier recovery|business terms|names recovered|zero.leak|leaked|exact or partial",
    re.IGNORECASE,
)
ARM = re.compile(
    r"\bArm: \*\*(?:" + "|".join(label.split(":")[0] for label in ARM_LABELS.values()) + r")\b"
)


def published(name: str) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads((PUBLISHED / name).read_text(encoding="utf-8"))
    return loaded


def redaction() -> dict[str, Any]:
    path = RESULTS / "llm-redactor-wl4" / "results.json"
    loaded: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return loaded


def tables_without_arm(text: str) -> list[str]:
    """The header of each leakage table that does not say what the tool was told of the terms.

    The arm stands in the section of the table, or before the second heading for the whole page.
    """
    found = []
    lines = text.splitlines()
    headings = [n for n, line in enumerate(lines) if re.match(r"#{1,6} ", line)]
    preamble = "\n".join(lines[: headings[1] if len(headings) > 1 else len(lines)])
    for number, line in enumerate(lines[:-1]):
        if not (line.startswith("|") and re.match(r"\|[ :|-]+\|$", lines[number + 1])):
            continue
        if not LEAKAGE_COLUMNS.search(line):
            continue
        start = max((n for n in headings if n < number), default=0)
        if not ARM.search("\n".join(lines[start:number])) and not ARM.search(preamble):
            found.append(line)
    return found


def test_a_leakage_table_without_its_arm_is_rejected() -> None:
    table = "| Level | Canary gate |\n| --- | --- |\n| L1 | pass |\n"
    assert tables_without_arm(f"# Results\n\n## One\n\n{table}") == ["| Level | Canary gate |"]
    assert tables_without_arm(f"# Results\n\n## One\n\nArm: **blind**.\n\n{table}") == []
    assert tables_without_arm(f"# Results\n\nArm: **blind**.\n\n## One\n\n{table}") == []
    other = f"# R\n\n## One\n\nArm: **blind**.\n\n## Two\n\n{table}"
    assert tables_without_arm(other) == ["| Level | Canary gate |"]


@pytest.mark.parametrize(
    "path",
    [
        "README.md",
        "docs/guide/whitepaper.md",
        "docs/guide/evaluation.md",
        "docs/research/results/README.md",
        *(f"docs/research/results/kavachbank-mock/{name}/summary.md" for name in LEAKAGE),
        "docs/research/results/llm-redactor-wl4/summary.md",
    ],
)
def test_every_leakage_table_we_publish_names_its_arm(path: str) -> None:
    assert tables_without_arm((REPOSITORY / path).read_text(encoding="utf-8")) == []


@pytest.mark.parametrize("name", LEAKAGE)
def test_a_leakage_result_requires_its_arm(name: str) -> None:
    results = published(f"{name}/results.json")
    dictionary = "supplied" if name.endswith("supplied") else "none"
    assert results["arm"] == {"dictionary": dictionary, "label": ARM_LABELS[dictionary]}
    assert f"--dictionary {dictionary}" in results["provenance"]["command"]
    for entry in results["levels"].values():
        for rate in entry["canary"]["rates"].values():
            assert {"count", "of", "rate", "ci95"} <= set(rate)
    del results["arm"]
    with pytest.raises(KeyError, match="arm"):
        leakage_markdown(results)


def test_a_published_summary_is_the_one_of_its_results() -> None:
    for name in LEAKAGE:
        summary = (PUBLISHED / name / "summary.md").read_text(encoding="utf-8")
        assert summary == leakage_markdown(published(f"{name}/results.json"))
    summary = (RESULTS / "llm-redactor-wl4" / "summary.md").read_text(encoding="utf-8")
    assert summary == redaction_markdown(redaction())


@pytest.mark.parametrize("name", RUNS)
def test_a_published_run_names_its_command_commit_and_date(name: str) -> None:
    record = published(name)["provenance"]
    assert record["command"].startswith("codekavach eval ")
    assert len(record["commit"]) == 40 and int(record["commit"], 16)
    assert record["uncommitted_changes"] is False
    assert datetime.fromisoformat(record["generated_at"]).tzinfo is not None
    assert record["dataset_sha256"] and record["seeds"]


def rows(text: str, heading: str) -> dict[str, list[str]]:
    """The cells of the table after the line that starts with ``heading``, by first cell."""
    table = text.split(f"\n{heading}", 1)[1].split("\n|", 1)[1].split("\n\n", 1)[0]
    cells = [[c.strip() for c in line.strip("|").split("|")] for line in table.splitlines()]
    return {row[0]: row[1:] for row in cells[2:]}


def test_the_white_paper_shows_the_published_numbers() -> None:
    text = WHITEPAPER.read_text(encoding="utf-8")
    gate = rows(text, "**What got out")
    for level, entry in published("leakage/results.json")["levels"].items():
        rates = entry["canary"]["rates"]
        assert gate[level] == [
            "pass" if entry["canary"]["passed"] else "**fail**",
            *(rate_text(rates[name]) for name in ("secret", "pii", "term")),
        ]
    attacks = rows(text, "**What an attacker reads")
    levels = published("leakage-L2-L4/results.json")["levels"]
    assert list(attacks) == list(levels)
    for level, entry in levels.items():
        rate, first = entry["identifier"]["subword_rate"], entry["reidentification"]["top1_rate"]
        assert attacks[level] == [
            "not measured" if rate is None else f"{rate:.2f}",
            f"{entry['stitching']['coverage']:.2f}",
            f"{entry['stitching']['linkability']:.2f}",
            "not measured" if first is None else f"{first:.2f}",
        ]
    outside = rows(text, "**Somebody else")
    for level, entry in redaction()["levels"].items():
        assert outside[level] == [
            rate_text(entry[name]) for name in ("exact", "partial", "combined", "blocked")
        ]


@pytest.mark.slow
@pytest.mark.timeout(900)
@pytest.mark.parametrize("name", LEAKAGE)
def test_a_fresh_run_agrees_with_the_published_leakage_results(
    name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CODEKAVACH_HOME", str(tmp_path / "home"))
    before = published(f"{name}/results.json")
    fresh = run_leakage(
        dataset="kavachbank",
        levels=list(before["levels"]),
        ablations=False,
        dictionary=before["arm"]["dictionary"],
        seed=before["provenance"]["seeds"]["held_out"],
    )
    # The levels only: the published run also has the ablations, which are not repeated here.
    assert fresh["zero_leak"] is all(e["canary"]["passed"] for e in before["levels"].values())
    drift = []
    for level, old in before["levels"].items():
        new = fresh["levels"][level]
        assert new["canary"]["passed"] is old["canary"]["passed"], level
        for category, rate in old["canary"]["rates"].items():
            now = new["canary"]["rates"][category]
            if (rate["count"], rate["of"]) != (now["count"], now["of"]):
                drift.append(f"{level} {category}: published {rate}, now {now}")
        for attack, measure in RATES:
            was, is_ = old[attack][measure], new[attack][measure]
            if (was is None) != (is_ is None) or (was is not None and abs(was - is_) > TOLERANCE):
                drift.append(f"{level} {attack}.{measure}: published {was}, now {is_}")
        if abs(old["detection_f1"] - new["detection_f1"]) > TOLERANCE:
            drift.append(f"{level} F1: published {old['detection_f1']}, now {new['detection_f1']}")
    assert not drift, "\n".join(drift)
