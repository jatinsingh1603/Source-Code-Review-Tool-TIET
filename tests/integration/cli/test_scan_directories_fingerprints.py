"""One defect has one fingerprint, whichever directory of the project is scanned (#240).

A real project holds the same weak file in two directories. The scans, the baseline and the
comparison run through the command line with the built-in analysers; the LLM is off, so nothing
opens a connection. The entries of older versions are written by hand, because those versions
computed the fingerprint from the scanned directory.

An accepted finding is not deleted: it stays listed as suppressed, with the decision about it, and
does not count for the gate (ADR-0029). ``scan`` checks the exit code against that every time.
"""

import json
from pathlib import Path
from typing import Any

import pytest

from codekavach.config import load_settings
from codekavach.core.models.change import AggregateDecisions
from codekavach.core.models.ids import ScanId
from codekavach.core.pipeline import keys
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.layout import StateLayout
from codekavach.integrations.store import load_scan
from tests.support.cli import run_cli

WEAK = "import os\n\n\ndef run(name):\n    os.system('ls ' + name)\n"
PAY = "services/pay"


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    for directory in (PAY, "services/other"):
        (root / directory).mkdir(parents=True)
        (root / directory / "app.py").write_text(WEAK, encoding="utf-8")
    (root / "codekavach.toml").write_text('[project]\nname = "p"\n', encoding="utf-8")
    return root


def run(project: Path, *args: str) -> tuple[int, Any]:
    result = run_cli([*args, "--json"], cwd=project, home=project.parent / "home")
    assert result.exit_code in (0, 1), result.stderr
    return result.exit_code, result.json["data"]


def cli(project: Path, *args: str) -> Any:
    return run(project, *args)[1]


def scan(project: Path, target: str = ".") -> list[dict[str, Any]]:
    """Scan ``target`` and return its findings as stored, their paths from the project root.

    The gate stands at the lowest severity, so a single finding that counts fails it.
    """
    code, done = run(project, "scan", target, "--no-llm", "--offline", "--fail-on", "low")
    settings = load_settings(target=project, env={}).settings
    findings = load_scan(project, settings, done["scan_id"]).findings
    assert findings, "no finding is deleted, also not an accepted one"
    counting = opened(findings)
    assert code == (1 if counting else 0)
    assert done["threshold"]["exceeded"] is bool(counting)
    assert done["threshold"]["counted"] == len(counting)
    return findings


def opened(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The findings that count for the gate; every other one names the decision about it."""
    for finding in findings:
        assert finding["status"] in ("open", "suppressed")
        assert (finding["decision"] is None) == (finding["status"] == "open")
    return [finding for finding in findings if finding["status"] == "open"]


def decided(findings: list[dict[str, Any]]) -> set[str]:
    """What was decided about the findings that do not count."""
    return {f["decision"]["state"] for f in findings if f["status"] == "suppressed"}


def of(findings: list[dict[str, Any]], directory: str) -> dict[str, dict[str, Any]]:
    return {
        f["fingerprint"]: f
        for f in findings
        if f["locations"][0]["path"].startswith(f"{directory}/")
    }


def older(findings: dict[str, dict[str, Any]], path: str) -> list[dict[str, str]]:
    """The entries an older version wrote after scanning the files' own directory."""
    return [
        {"fingerprint": f["earlier_fingerprints"][-1], "rule_id": "r", "path": path, "line": "5"}
        for f in findings.values()
    ]


def write_baseline(project: Path, entries: list[dict[str, str]]) -> None:
    file = project / ".codekavach" / "baseline.json"
    file.write_text(json.dumps({"version": 1, "entries": entries}), encoding="utf-8")


def delta(project: Path) -> dict[str, int]:
    """How the newest scan compares with the baseline (artefact ``aggregate.decisions``)."""
    scans = (project / ".codekavach" / "scans").glob("scan_*")
    newest = ScanId(max(directory.name for directory in scans))
    layout = StateLayout(project / ".codekavach")
    store = OnDiskArtefactStore.open_existing(layout, newest)
    decisions = store.get(keys.DECISIONS, AggregateDecisions)
    return {
        "new": decisions.new,
        "fixed": len(decisions.fixed),
        "unchanged": decisions.unchanged,
    }


def test_a_scan_of_the_project_and_of_its_directories_agree(project: Path) -> None:
    whole = of(scan(project), PAY)
    assert whole
    assert set(of(scan(project, PAY), PAY)) == set(whole)
    assert set(of(scan(project, "services"), PAY)) == set(whole)


def test_a_baseline_of_the_project_covers_a_scan_of_a_directory(project: Path) -> None:
    whole = scan(project)
    cli(project, "baseline", "create")
    left = scan(project, PAY)
    assert opened(left) == []
    assert set(of(left, PAY)) == set(of(whole, PAY))
    assert decided(left) == {"known"}
    # The other directory was not read, so nothing in it counts as fixed.
    assert delta(project) == {"new": 0, "fixed": 0, "unchanged": len(of(whole, PAY))}


def test_a_baseline_counts_from_the_next_scan_though_nothing_else_changed(project: Path) -> None:
    whole = scan(project)
    assert len(opened(whole)) == len(whole)
    cli(project, "baseline", "create")
    left = scan(project)
    assert opened(left) == []
    assert decided(left) == {"known"}
    cli(project, "baseline", "clear")
    assert len(opened(scan(project))) == len(whole)


@pytest.mark.parametrize("target", [PAY, "."])
def test_a_baseline_of_an_older_version_keeps_matching(project: Path, target: str) -> None:
    whole = scan(project)
    write_baseline(project, older(of(whole, PAY), f"{PAY}/app.py"))
    left = scan(project, target)
    assert of(opened(left), PAY) == {}
    assert decided(left) == {"known"}
    # The same code in another directory shares the older fingerprint and is still reported.
    if target == ".":
        assert set(of(opened(left), "services/other")) == set(of(whole, "services/other"))
    else:
        assert opened(scan(project, "services/other"))


def test_an_older_baseline_with_paths_from_the_scanned_directory_matches_there(
    project: Path,
) -> None:
    whole = scan(project)
    write_baseline(project, older(of(whole, PAY), "app.py"))
    left = scan(project, PAY)
    assert opened(left) == []
    assert decided(left) == {"known"}
    assert len(opened(scan(project))) == len(whole)


def test_a_suppression_names_its_path_from_the_project_root(project: Path) -> None:
    assert opened(scan(project, PAY))
    (project / ".codekavach" / "suppressions.yaml").write_text(
        f"suppressions:\n  - rule: '*'\n    path: {PAY}/**\n    justification: accepted\n",
        encoding="utf-8",
    )
    left = scan(project, PAY)
    assert opened(left) == []
    assert decided(left) == {"suppressed"}
    assert {f["decision"]["justification"] for f in left} == {"accepted"}
    left = scan(project)
    assert of(opened(left), PAY) == {}
    assert of(opened(left), "services/other")


def test_diff_never_calls_a_finding_fixed_that_was_not_scanned_again(project: Path) -> None:
    whole = scan(project)
    first = cli(project, "scan", ".", "--no-llm", "--offline", "--fail-on", "none")["scan_id"]
    second = cli(project, "scan", PAY, "--no-llm", "--offline", "--fail-on", "none")["scan_id"]
    changes = cli(project, "diff", first, second)
    assert changes["counts"] == {"new": 0, "fixed": 0, "unchanged": len(of(whole, PAY))}
    assert changes["not_scanned"] == len(of(whole, "services/other"))
