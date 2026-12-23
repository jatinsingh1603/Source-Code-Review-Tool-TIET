"""Refuse to tag a release unless the privacy suite ran green on the commit being tagged (E28-01).

Usage::

    python tools/dev/release_gate.py record --junit build/privacy-suite.xml --run-url URL \
        --score build/privacy-score.json
    python tools/dev/release_gate.py tag v1.2.3 [--record build/privacy-suite.json] [--dry-run]
    python tools/dev/release_gate.py version v1.2.3

``--score`` is the output of ``codekavach privacy score --json`` for the release scan (E28-03).
``tag`` also refuses when no score was recorded, when its ``residual_terms`` component was not
checked, or when it counted any residual term: a residual term is a defect, not a score.

``make privacy-record RUN_URL=...`` runs the privacy tier with a JUnit report and calls
``record``, which writes the commit, the counts and the run address beside the report. ``tag``
reads that record and creates the annotated tag, with the run address in its message, only when
the record names the commit at ``HEAD``, the suite ran at least one test with no failure or
error, the work tree is clean and the tag is a version. Any other state is refused with the
reason, and nothing is tagged.

``version`` checks that the package and the VS Code extension carry the version of the tag. The
wheel and the ``.vsix`` take theirs from ``pyproject.toml`` and ``package.json``, not from the tag,
so a release of ``v1.2.3`` could otherwise publish the wheel of a development version. ``tag``
checks it too, and the release and image workflows run it for a pushed tag.
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
import tomllib
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Final

DEFAULT_RECORD: Final = Path("build/privacy-suite.json")
DEFAULT_SCORE: Final = Path("build/privacy-score.json")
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
    score: int | None = None
    residual_terms: int | None = None


_COUNT: Final = re.compile(r"^(\d+) occurrence")


def _components(node: object) -> list[dict[str, object]]:
    if isinstance(node, dict):
        if "name" in node and "kind" in node and "raw" in node:
            return [node]
        return [found for value in node.values() for found in _components(value)]
    if isinstance(node, list):
        return [found for item in node for found in _components(item)]
    return []


def read_score(path: Path) -> tuple[int | None, int | None]:
    """``(score, residual term count)`` from ``codekavach privacy score --json`` output.

    The count is ``None`` when the component is missing or was not checked.
    """
    data = json.loads(path.read_text(encoding="utf-8"))
    residual: int | None = None
    for component in _components(data):
        if component["name"] == "residual_terms":
            raw = str(component["raw"])
            matched = _COUNT.match(raw)
            residual = (
                int(matched.group(1)) if matched else (0 if raw.startswith("no payload") else None)
            )
    found = _scores(data)
    return (found[0] if found else None), residual


def _scores(node: object) -> list[int]:
    if isinstance(node, dict):
        value = node.get("score")
        hit = [value] if isinstance(value, int) and not isinstance(value, bool) else []
        return hit + [s for v in node.values() for s in _scores(v)]
    if isinstance(node, list):
        return [s for item in node for s in _scores(item)]
    return []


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


def record(
    junit: Path, run_url: str, *, repo: Path, into: Path, score: Path | None = None
) -> Record:
    if not run_url.strip():
        raise RefusedError("the run address is empty: record where the privacy suite ran")
    tests, failures, errors, skipped = counts(junit)
    total, residual = read_score(score) if score is not None and score.is_file() else (None, None)
    made = Record(
        _git("rev-parse", "HEAD", cwd=repo),
        tests,
        failures,
        errors,
        skipped,
        run_url,
        score=total,
        residual_terms=residual,
    )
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
    if made.residual_terms is None:
        raise RefusedError(
            "no checked privacy score is recorded: save `codekavach privacy score --json` for "
            "the release scan and record it with --score"
        )
    if made.residual_terms:
        raise RefusedError(
            f"the privacy score found {made.residual_terms} residual term(s): that is a defect"
        )
    head = _git("rev-parse", "HEAD", cwd=repo)
    if made.commit != head:
        raise RefusedError("the privacy suite record is for another commit: rerun it at HEAD")
    if _git("status", "--porcelain", cwd=repo):
        raise RefusedError("the work tree has uncommitted changes")
    if _git("tag", "--list", tag, cwd=repo):
        raise RefusedError(f"{tag} exists already")


def check_version(tag: str, *, repo: Path) -> None:
    """Raise ``RefusedError`` unless what is built from ``repo`` carries the version of ``tag``."""
    if not VERSION.match(tag):
        raise RefusedError(f"{tag!r} is not a version tag such as v1.2.3")
    project = tomllib.loads((repo / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    # PEP 440 writes the 1.2.3-rc.1 of a tag as 1.2.3rc1.
    release, _, pre = tag.removeprefix("v").partition("-")
    wanted = release + pre.replace(".", "")
    if project["version"] != wanted:
        raise RefusedError(
            f"pyproject.toml has version {project['version']}, not {wanted}: set it and commit"
        )
    extension = repo / "extensions" / "vscode" / "package.json"
    if extension.is_file():
        # The marketplace format knows no pre-release suffix.
        found = json.loads(extension.read_text(encoding="utf-8"))["version"]
        if found != release:
            raise RefusedError(
                f"extensions/vscode/package.json has version {found}, not {release}: "
                f"run `npm version --no-git-tag-version {release}` there and commit"
            )


def tag(name: str, record_path: Path, *, repo: Path, dry_run: bool = False) -> str:
    if not record_path.is_file():
        raise RefusedError(f"no privacy suite record at {record_path}: run make privacy-record")
    made = Record(**json.loads(record_path.read_text(encoding="utf-8")))
    check(name, made, repo=repo)
    check_version(name, repo=repo)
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
    rec.add_argument("--score", type=Path, default=DEFAULT_SCORE)
    tagging = commands.add_parser("tag")
    tagging.add_argument("name")
    tagging.add_argument("--record", type=Path, default=DEFAULT_RECORD)
    tagging.add_argument("--dry-run", action="store_true")
    version = commands.add_parser("version")
    version.add_argument("name")
    args = parser.parse_args(argv)
    repo = Path.cwd()
    try:
        if args.command == "record":
            made = record(args.junit, args.run_url, repo=repo, into=args.out, score=args.score)
            sys.stdout.write(f"recorded {made.tests} tests at {made.commit[:12]}\n")
        elif args.command == "version":
            check_version(args.name, repo=repo)
            sys.stdout.write(f"the version is that of {args.name}\n")
        else:
            tag(args.name, args.record, repo=repo, dry_run=args.dry_run)
            sys.stdout.write(f"{'would tag' if args.dry_run else 'tagged'} {args.name}\n")
    except RefusedError as refused:
        sys.stderr.write(f"release refused: {refused}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
