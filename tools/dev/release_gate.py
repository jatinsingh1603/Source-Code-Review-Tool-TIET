"""Refuse a release that is not ready: version, changelog, sign-off, CI and privacy suite (E28-01).

Usage::

    python tools/dev/release_gate.py record --junit build/privacy-suite.xml --run-url URL \
        --score build/privacy-score.json
    python tools/dev/release_gate.py tag v1.2.3 [--record build/privacy-suite.json] [--dry-run]
    python tools/dev/release_gate.py check v1.2.3
    python tools/dev/release_gate.py ci checks.json --commit SHA
    python tools/dev/release_gate.py notes v1.2.3

``--score`` is the output of ``codekavach privacy score --json`` for the release scan (E28-03).
``tag`` also refuses when no score was recorded, when its ``residual_terms`` component was not
checked, or when it counted any residual term: a residual term is a defect, not a score.

``make privacy-record RUN_URL=...`` runs the privacy tier with a JUnit report and calls
``record``, which writes the commit, the counts and the run address beside the report. ``tag``
reads that record and creates the annotated tag, with the run address in its message, only when
the record names the commit at ``HEAD``, the suite ran at least one test with no failure or
error, the work tree is clean and the tag is a version. Any other state is refused with the
reason, and nothing is tagged.

``check`` looks at what is committed, and names everything that is not ready:

* the package and the VS Code extension carry the version of the tag. The wheel and the ``.vsix``
  take theirs from ``pyproject.toml`` and ``package.json``, not from the tag, so a release of
  ``v1.2.3`` could otherwise publish the wheel of a development version;
* ``CHANGELOG.md`` has a section for the version, and no fragment is left in ``changelog.d/``;
* from ``v1.0.0`` on, ``docs/security/release-signoff.md`` is complete, is for this version, and
  names a reviewed commit from which nothing but that file has changed.

``tag`` checks the same, and the release and image workflows run ``check`` for a pushed tag, because
a tag can be pushed without this helper. ``ci`` reads the check runs of a commit as GitHub's API
returns them and refuses unless the newest ``ci-ok`` of GitHub Actions succeeded. ``notes`` prints
the section of ``CHANGELOG.md``, which becomes the text of the release; GitHub takes 125,000
characters, so a longer section ends with a link to the rest.
"""

import argparse
import datetime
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
SIGNOFF: Final = Path("docs/security/release-signoff.md")
# The rows a sign-off must have. A row that somebody deletes counts as open.
SIGNOFF_CHECKS: Final = (
    "Self-scan",
    "Threat model",
    "Dependencies, licences and pins",
    "Secret scan",
    "Privacy suite",
    "Air-gapped bundle",
    "Artefacts",
    "Known limits",
)
CI_CHECK: Final = "ci-ok"
NOTES_LIMIT: Final = 120_000
CHANGELOG_URL: Final = (
    "https://github.com/jatinsingh1603/Source-Code-Review-Tool-TIET/blob/{tag}/CHANGELOG.md"
)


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


def package_version(tag: str) -> str:
    """The version of the Python package for ``tag``: PEP 440 writes 1.2.3-rc.1 as 1.2.3rc1."""
    if not VERSION.match(tag):
        raise RefusedError(f"{tag!r} is not a version tag such as v1.2.3")
    release, _, pre = tag.removeprefix("v").partition("-")
    return release + pre.replace(".", "")


def check_version(tag: str, *, repo: Path) -> None:
    """Raise ``RefusedError`` unless what is built from ``repo`` carries the version of ``tag``."""
    wanted = package_version(tag)
    release = tag.removeprefix("v").partition("-")[0]
    project = tomllib.loads((repo / "pyproject.toml").read_text(encoding="utf-8"))["project"]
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


def notes(tag: str, *, repo: Path) -> str:
    """The section of ``CHANGELOG.md`` for ``tag``, without its heading."""
    version = package_version(tag)
    text = (repo / "CHANGELOG.md").read_text(encoding="utf-8")
    heading = re.search(rf"^## \[{re.escape(version)}\] - \d{{4}}-\d\d-\d\d$", text, re.MULTILINE)
    if heading is None:
        raise RefusedError(
            f"CHANGELOG.md has no section for {version}: run make release-prepare VERSION={version}"
        )
    body = re.split(r"^## \[", text[heading.end() :], maxsplit=1, flags=re.MULTILINE)[0].strip()
    if not body:
        raise RefusedError(f"the section of CHANGELOG.md for {version} is empty")
    return body


def release_text(tag: str, *, repo: Path, limit: int = NOTES_LIMIT) -> str:
    """The notes of ``tag``, cut after a whole entry when a release cannot hold them all."""
    body = notes(tag, repo=repo)
    if len(body) <= limit:
        return body
    kept = body[:limit].rpartition("\n- ")[0].rstrip()
    return f"{kept}\n\nThe list goes on in [CHANGELOG.md]({CHANGELOG_URL.format(tag=tag)})."


def check_changelog(tag: str, *, repo: Path) -> None:
    """Raise ``RefusedError`` unless the changelog of ``tag`` is written and used every fragment."""
    notes(tag, repo=repo)
    directory = repo / "changelog.d"
    left = [p.name for p in sorted(directory.glob("*.md")) if p.name != "README.md"]
    if left:
        raise RefusedError(
            f"changelog.d/ still holds {len(left)} fragment(s), first {left[0]}: the notes of this "
            "release do not mention them"
        )


def _rows(text: str, heading: str) -> list[list[str]]:
    """The cells of the table under ``## heading``, without its header."""
    section = re.search(rf"^## {re.escape(heading)}$(.*?)(?=^## |\Z)", text, re.M | re.S)
    lines = [x for x in section[1].splitlines() if x.startswith("|")] if section else []
    return [[cell.strip() for cell in line.strip("|").split("|")] for line in lines[2:]]


def _open(cell: str) -> bool:
    return cell.strip("*_ ").lower() in {"", "open", "-", "n/a"}


def open_items(text: str, tag: str) -> list[str]:
    """What is not done in the sign-off ``text`` for ``tag``."""
    found = []
    release = {row[0]: row[1] for row in _rows(text, "Release") if len(row) > 1}
    if release.get("Tag") != tag:
        named = release.get("Tag", "")
        found.append("no tag is named" if _open(named) else f"it is for {named}, not {tag}")
    if not re.fullmatch(r"[0-9a-f]{40}", release.get("Commit reviewed", "")):
        found.append("the commit reviewed is not named by its full hash")
    checks = {row[0]: row[2:4] for row in _rows(text, "Checks") if len(row) > 3}
    for name in SIGNOFF_CHECKS:
        result, evidence = checks.get(name, ["open", "open"])
        if result.lower() != "pass":
            found.append(f"{name}: the result is {result or 'open'}")
        elif _open(evidence):
            found.append(f"{name}: no evidence is named")
    signed = set()
    for row in _rows(text, "Reviewers"):
        if len(row) > 2 and not _open(row[0]) and not _open(row[1]):
            try:
                datetime.date.fromisoformat(row[2])
            except ValueError:
                continue
            signed.add(row[0].casefold())
    if len(signed) < 2:
        found.append(f"{len(signed)} of two reviewers signed with name, role and date")
    return found


def check_signoff(tag: str, *, repo: Path) -> None:
    """Raise ``RefusedError`` unless the sign-off for ``tag`` is complete (from 1.0.0 on)."""
    if not VERSION.match(tag):
        raise RefusedError(f"{tag!r} is not a version tag such as v1.2.3")
    if tag.startswith("v0."):
        return
    path = repo / SIGNOFF
    if not path.is_file():
        raise RefusedError(f"{SIGNOFF.as_posix()} is missing")
    text = path.read_text(encoding="utf-8")
    if found := open_items(text, tag):
        raise RefusedError(f"{SIGNOFF.as_posix()} is not complete: {'; '.join(found)}")
    commit = {row[0]: row[1] for row in _rows(text, "Release")}["Commit reviewed"]
    try:
        _git("merge-base", "--is-ancestor", commit, "HEAD", cwd=repo)
    except subprocess.CalledProcessError as error:
        raise RefusedError(f"the commit reviewed, {commit[:12]}, is not in this history") from error
    changed = _git("diff", "--name-only", commit, "HEAD", cwd=repo).splitlines()
    if others := [name for name in changed if name != SIGNOFF.as_posix()]:
        raise RefusedError(
            f"{len(others)} file(s) changed after the commit reviewed, first {others[0]}"
        )


def check_ready(tag: str, *, repo: Path) -> None:
    """Raise ``RefusedError`` naming everything in the commit that is not ready for ``tag``."""
    reasons = []
    for part in (check_version, check_changelog, check_signoff):
        try:
            part(tag, repo=repo)
        except RefusedError as refused:
            reasons.append(str(refused))
    if reasons:
        raise RefusedError("\n  ".join(dict.fromkeys(reasons)))


def check_ci(answer: object, commit: str) -> str:
    """The address of the green ``ci-ok`` run of ``commit`` in GitHub's list of check runs."""
    runs = answer.get("check_runs", []) if isinstance(answer, dict) else []
    # The app is compared too: anybody's integration can create a check run of any name.
    ours = [
        run
        for run in runs
        if run.get("name") == CI_CHECK
        and run.get("head_sha") == commit
        and (run.get("app") or {}).get("slug") == "github-actions"
    ]
    if not ours:
        raise RefusedError(f"no {CI_CHECK} run of GitHub Actions is recorded for {commit[:12]}")
    newest = max(ours, key=lambda run: str(run.get("started_at") or ""))
    if newest.get("conclusion") != "success":
        state = newest.get("conclusion") or newest.get("status") or "unknown"
        raise RefusedError(f"{CI_CHECK} is not green for {commit[:12]}: {state}")
    return str(newest.get("html_url") or "")


def tag(name: str, record_path: Path, *, repo: Path, dry_run: bool = False) -> str:
    if not record_path.is_file():
        raise RefusedError(f"no privacy suite record at {record_path}: run make privacy-record")
    made = Record(**json.loads(record_path.read_text(encoding="utf-8")))
    check(name, made, repo=repo)
    check_ready(name, repo=repo)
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
    for command in ("check", "notes"):
        commands.add_parser(command).add_argument("name")
    ci = commands.add_parser("ci")
    ci.add_argument("answer", type=Path)
    ci.add_argument("--commit", required=True)
    args = parser.parse_args(argv)
    repo = Path.cwd()
    try:
        if args.command == "record":
            made = record(args.junit, args.run_url, repo=repo, into=args.out, score=args.score)
            sys.stdout.write(f"recorded {made.tests} tests at {made.commit[:12]}\n")
        elif args.command == "check":
            check_ready(args.name, repo=repo)
            sys.stdout.write(f"the commit is ready for {args.name}\n")
        elif args.command == "notes":
            sys.stdout.write(release_text(args.name, repo=repo) + "\n")
        elif args.command == "ci":
            url = check_ci(json.loads(args.answer.read_text(encoding="utf-8")), args.commit)
            sys.stdout.write(f"{CI_CHECK} is green: {url}\n")
        else:
            tag(args.name, args.record, repo=repo, dry_run=args.dry_run)
            sys.stdout.write(f"{'would tag' if args.dry_run else 'tagged'} {args.name}\n")
    except RefusedError as refused:
        sys.stderr.write(f"release refused: {refused}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
