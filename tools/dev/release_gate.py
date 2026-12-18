"""Refuse to tag a release unless the privacy suite ran green on the commit being tagged (E28-01).

Usage::

    python tools/dev/release_gate.py record --junit build/privacy-suite.xml --run-url URL
    python tools/dev/release_gate.py tag v1.2.3 [--record build/privacy-suite.json] [--dry-run]

``make privacy-record RUN_URL=...`` runs the privacy tier with a JUnit report and calls
``record``, which writes the commit, the counts and the run address beside the report. ``tag``
reads that record and creates the annotated tag, with the run address in its message, only when
the record names the commit at ``HEAD``, the suite ran at least one test with no failure or
error, the work tree is clean and the tag is a version. Any other state is refused with the
reason, and nothing is tagged.
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Final

DEFAULT_RECORD: Final = Path("build/privacy-suite.json")
VERSION: Final = re.compile(r"^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?$")


class RefusedError(Exception):
    """The release may not be tagged; the message says why."""


@dataclass(frozen=True)
class Record:
    commit: str
    tests: int
    failures: int
    errors: int
    skipped: int
    run_url: str


def _git(*args: str, cwd: Path) -> str:
    done = subprocess.run(
        [shutil.which("git") or "git", *args], cwd=cwd, capture_output=True, text=True, check=True
    )
    return done.stdout.strip()


def counts(junit: Path) -> tuple[int, int, int, int]:
    """``(tests, failures, errors, skipped)`` summed over the suites of a JUnit report."""
    root = ET.parse(junit).getroot()  # noqa: S314
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    totals = [0, 0, 0, 0]
    for suite in suites:
        for i, key in enumerate(("tests", "failures", "errors", "skipped")):
            totals[i] += int(suite.get(key, "0"))
    return totals[0], totals[1], totals[2], totals[3]


def record(junit: Path, run_url: str, *, repo: Path, into: Path) -> Record:
    if not run_url.strip():
        raise RefusedError("the run address is empty: record where the privacy suite ran")
    tests, failures, errors, skipped = counts(junit)
    made = Record(_git("rev-parse", "HEAD", cwd=repo), tests, failures, errors, skipped, run_url)
    into.parent.mkdir(parents=True, exist_ok=True)
    into.write_text(json.dumps(asdict(made), indent=2) + "\n", encoding="utf-8")
    return made


def check(tag: str, made: Record, *, repo: Path) -> None:
    """Raise ``RefusedError`` unless ``tag`` may be made at ``HEAD`` on the strength of ``made``."""
    if not VERSION.match(tag):
        raise RefusedError(f"{tag!r} is not a version tag such as v1.2.3")
    if made.tests == 0:
        raise RefusedError("the privacy suite ran no test")
    if made.failures or made.errors:
        raise RefusedError(
            f"the privacy suite is not green: {made.failures} failed, {made.errors} errors"
        )
    head = _git("rev-parse", "HEAD", cwd=repo)
    if made.commit != head:
        raise RefusedError("the privacy suite record is for another commit: rerun it at HEAD")
    if _git("status", "--porcelain", cwd=repo):
        raise RefusedError("the work tree has uncommitted changes")
    if _git("tag", "--list", tag, cwd=repo):
        raise RefusedError(f"{tag} exists already")


def tag(name: str, record_path: Path, *, repo: Path, dry_run: bool = False) -> str:
    if not record_path.is_file():
        raise RefusedError(f"no privacy suite record at {record_path}: run make privacy-record")
    made = Record(**json.loads(record_path.read_text(encoding="utf-8")))
    check(name, made, repo=repo)
    message = f"{name}\n\nPrivacy suite green: {made.tests} tests at {made.commit}, {made.run_url}"
    if not dry_run:
        _git("tag", "-a", name, "-m", message, cwd=repo)
    return message


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    rec = commands.add_parser("record")
    rec.add_argument("--junit", type=Path, required=True)
    rec.add_argument("--run-url", required=True)
    rec.add_argument("--out", type=Path, default=DEFAULT_RECORD)
    tagging = commands.add_parser("tag")
    tagging.add_argument("name")
    tagging.add_argument("--record", type=Path, default=DEFAULT_RECORD)
    tagging.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    repo = Path.cwd()
    try:
        if args.command == "record":
            made = record(args.junit, args.run_url, repo=repo, into=args.out)
            sys.stdout.write(f"recorded {made.tests} tests at {made.commit[:12]}\n")
        else:
            tag(args.name, args.record, repo=repo, dry_run=args.dry_run)
            sys.stdout.write(f"{'would tag' if args.dry_run else 'tagged'} {args.name}\n")
    except RefusedError as refused:
        sys.stderr.write(f"release refused: {refused}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
