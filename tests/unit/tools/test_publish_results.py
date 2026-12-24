"""The command that repeats the published evaluations covers every published file (#282)."""

import json
from pathlib import Path

import pytest
from tools.research.publish_results import DASHBOARD, RESULTS, RUNS, publish

ROOT = Path(__file__).resolve().parents[3]
# Needs a hosted model, so it is a record that no offline command repeats.
KEPT = {"README.md", "taint-precision-recall-kavachbank.json"}

# The first needs a hosted model; the second scans other people's projects and has its own command,
# tools/research/review_reach.py.
OTHERS = {"kavachbank-agentrouter-L3", "public-projects"}


def _write(made: Path) -> None:
    for name, run in RUNS.items():
        (made / name).mkdir(parents=True)
        for file in run.files:
            (made / name / file).write_text(f"{name} {file}", encoding="utf-8")


def test_every_published_file_and_every_copy_of_the_dashboard_is_replaced(tmp_path: Path) -> None:
    made, root = tmp_path / "made", tmp_path / "root"
    _write(made)
    (root / DASHBOARD).mkdir(parents=True)
    publish(list(RUNS), made, root)

    def files(base: Path) -> set[str]:
        return {
            path.relative_to(base).as_posix()
            for path in (base / RESULTS).rglob("*")
            if path.is_file() and path.name not in KEPT and OTHERS.isdisjoint(path.parts)
        }

    assert files(root) == files(ROOT)
    assert {p.name for p in (root / DASHBOARD).iterdir()} == {
        p.name for p in (ROOT / DASHBOARD).iterdir()
    }


def test_a_run_that_wrote_too_little_replaces_nothing(tmp_path: Path) -> None:
    made, root = tmp_path / "made", tmp_path / "root"
    _write(made)
    (made / "redaction" / "summary.md").unlink()
    with pytest.raises(SystemExit, match=r"redaction/summary\.md"):
        publish(list(RUNS), made, root)
    assert not root.exists()


@pytest.mark.parametrize("name", RUNS)
def test_the_arguments_are_those_of_the_published_command(name: str) -> None:
    path = ROOT / RESULTS / RUNS[name].target / "results.json"
    command = json.loads(path.read_text(encoding="utf-8"))["provenance"]["command"].split()
    for argument in RUNS[name].arguments:
        assert argument in command, argument
