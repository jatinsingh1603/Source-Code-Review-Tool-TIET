"""Repeat the published offline evaluations and put their files where they are published (#282).

Usage::

    uv run python tools/research/publish_results.py [--only NAME ...]

It runs the commands of ``docs/research/results/README.md`` with the offline ``mock`` provider and
copies what they wrote to ``docs/research/results`` and to the dashboard's copies. Nothing is
replaced unless every run finished. The tree must be clean, because each result names the commit it
was made from. The figures quoted in the text of the pages are not touched: the tests in
``tests/unit/eval/test_published_results.py`` name those of the white paper that differ.
"""

import argparse
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Final, NamedTuple

ROOT: Final = Path(__file__).resolve().parents[2]
RESULTS: Final = Path("docs/research/results")
DASHBOARD: Final = Path("ui/src/data/sample-eval")
GATE_FAILED: Final = 3  # ``eval leakage`` writes its files and says that the canary gate failed


class Run(NamedTuple):
    """One evaluation: its arguments, the files it publishes and the dashboard's copy."""

    arguments: tuple[str, ...]
    target: str
    files: tuple[str, ...]
    dashboard: str | None = None


_LEAKAGE: Final = ("leakage", "--dataset", "kavachbank", "--seed", "20261224")
_ATTACKER: Final = ("--attacker-provider", "offline")


def _levels(*names: str) -> tuple[str, ...]:
    return tuple(part for name in names for part in ("--level", name))


RUNS: Final[dict[str, Run]] = {
    "detection": Run(
        ("detection", "--dataset", "kavachbank", *_levels("L1", "L2", "L3", "L4")),
        "kavachbank-mock",
        ("results.json", "summary.md", "f1.svg", "table.tex"),
        "kavachbank-mock-detection.json",
    ),
    "techniques": Run(("techniques",), "kavachbank-mock/techniques", ("results.json",)),
    "leakage": Run(
        (*_LEAKAGE, *_levels("L1", "L2", "L3", "L4"), "--no-ablations"),
        "kavachbank-mock/leakage",
        ("results.json", "summary.md"),
        "kavachbank-mock-leakage.json",
    ),
    "leakage-L2-L4": Run(
        (*_LEAKAGE, *_ATTACKER, *_levels("L2", "L3", "L4")),
        "kavachbank-mock/leakage-L2-L4",
        ("results.json", "summary.md", "frontier.svg"),
    ),
    "leakage-supplied": Run(
        (*_LEAKAGE, *_ATTACKER, "--dictionary", "supplied", *_levels("L1", "L2", "L3", "L4"),
         "--no-ablations"),
        "kavachbank-mock/leakage-supplied",
        ("results.json", "summary.md", "frontier.svg"),
        "kavachbank-mock-leakage-supplied.json",
    ),
    "redaction": Run(("redaction",), "llm-redactor-wl4", ("results.json", "summary.md")),
}  # fmt: skip


def publish(names: Sequence[str], made: Path, root: Path = ROOT) -> None:
    """Copy the files of the runs ``names`` from ``made`` to where they are published."""
    missing = [
        str(Path(name, file))
        for name in names
        for file in RUNS[name].files
        if not (made / name / file).is_file()
    ]
    if missing:
        raise SystemExit(f"not written: {', '.join(missing)}; the published results are unchanged")
    for name in names:
        run = RUNS[name]
        target = root / RESULTS / run.target
        target.mkdir(parents=True, exist_ok=True)
        for file in run.files:
            shutil.copyfile(made / name / file, target / file)
        if run.dashboard:
            shutil.copyfile(made / name / "results.json", root / DASHBOARD / run.dashboard)


def _changed() -> str:
    command = ["git", "status", "--porcelain"]
    done = subprocess.run(command, cwd=ROOT, check=True, capture_output=True, text=True)
    return done.stdout


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry point."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--only", choices=RUNS, nargs="+", default=list(RUNS))
    names = parser.parse_args(argv).only
    if _changed():
        raise SystemExit("commit your changes first: a result names the commit it was made from")
    with tempfile.TemporaryDirectory(prefix="codekavach-results-") as made:
        for name in names:
            command = [sys.executable, "-m", "codekavach", "eval", *RUNS[name].arguments]
            command += ["--out", str(Path(made, name))]
            code = subprocess.run(command, cwd=ROOT, check=False).returncode
            if code not in ({0, GATE_FAILED} if name.startswith("leakage") else {0}):
                raise SystemExit(f"{name}: exit {code}; the published results are unchanged")
        publish(names, Path(made))
    if "techniques" in names:
        note = [sys.executable, "tools/research/technique_report.py"]
        subprocess.run(note, cwd=ROOT, check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
