"""Look up everything CodeKavach is built from in the published advisories (E40-02).

Usage::

    python tools/dev/audit_dependencies.py --export build/requirements.txt [--osv-scanner PATH]
    python tools/dev/audit_dependencies.py --export build/requirements.txt --snapshot DIR [--fetch]

The export is the hashed runtime requirements (``check_pins.py --write-export`` or ``uv export``);
the npm lock files of the dashboard and of the VS Code extension are read from the checkout.

With a connection, OSV-Scanner reads all three, pip-audit reads the export and ``npm audit`` reads
the two npm lock files: they use different matchers and sometimes disagree. With ``--snapshot``
OSV-Scanner alone reads a copy of the OSV database and opens no connection; the date of the copy is
printed, and a copy older than ``--max-age`` days fails. ``--fetch`` renews the copy first, which is
the one step that needs a connection.

An advisory passes only with an unexpired entry in ``audit_exceptions.toml``. A tool that ends with
an error, answers nothing or saw no package is a failure, never a clean result.
"""

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

REPO_ROOT: Final = Path(__file__).resolve().parents[2]
EXCEPTIONS: Final = REPO_ROOT / "tools" / "dev" / "audit_exceptions.toml"
PIP_AUDIT: Final = REPO_ROOT / "tools" / "dev" / "pip-audit.txt"
NPM_FOLDERS: Final = ("ui", "extensions/vscode")
ECOSYSTEMS: Final = ("npm", "PyPI")
DATABASE: Final = "osv-scalibr"  # the folder OSV-Scanner keeps its copy in
DATABASE_VARIABLE: Final = "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY"
_MODIFIED: Final = re.compile(rb'"modified":\s*"(\d{4}-\d\d-\d\d)')

Run = Callable[..., subprocess.CompletedProcess[str]]


class AuditError(Exception):
    """The audit could not be done, so nothing may be concluded from it."""


@dataclass(frozen=True)
class Advisory:
    """One advisory about one locked version, with every name it goes by."""

    package: str
    version: str
    ids: frozenset[str]
    summary: str = ""

    def __str__(self) -> str:
        return (
            f"{self.package} {self.version}: {', '.join(sorted(self.ids))} {self.summary}".strip()
        )


@dataclass(frozen=True)
class Exemption:
    """An accepted advisory, with a reason and a last day."""

    id: str
    package: str
    reason: str
    expires: datetime.date
    approved_in: str


def read_exceptions(path: Path = EXCEPTIONS) -> list[Exemption]:
    """The recorded exceptions; an entry that lacks a field is an error."""
    entries = tomllib.loads(path.read_text(encoding="utf-8")).get("exception", [])
    fields = set(Exemption.__dataclass_fields__)
    for entry in entries:
        if set(entry) != fields or not all(entry.values()):
            raise AuditError(
                f"{path.name}: {entry.get('id', entry)} needs {', '.join(sorted(fields))}"
            )
        if type(entry["expires"]) is not datetime.date:
            raise AuditError(f"{path.name}: {entry['id']}: expires is a date such as 2027-01-31")
    return [Exemption(**entry) for entry in entries]


def judge(
    found: Iterable[Advisory], exceptions: Sequence[Exemption], today: datetime.date
) -> tuple[list[str], list[str]]:
    """``(problems, accepted)``: what fails the audit, and what an exception covers."""
    problems: list[str] = []
    accepted: list[str] = []
    used: set[Exemption] = set()
    for advisory in sorted(set(found), key=str):
        covers = [
            e for e in exceptions if e.id in advisory.ids and e.package == advisory.package.lower()
        ]
        used.update(covers)
        if any(e.expires >= today for e in covers):
            accepted.append(f"{advisory} (accepted until {max(e.expires for e in covers)})")
        elif covers:
            problems.append(f"{advisory}: the exception expired on {covers[0].expires}")
        else:
            problems.append(str(advisory))
    problems += [
        f"{e.id} ({e.package}): the exception matches no advisory any more: remove it"
        for e in exceptions
        if e not in used
    ]
    return problems, accepted


def _json(done: subprocess.CompletedProcess[str], name: str, allowed: Sequence[int]) -> Any:
    if done.returncode not in allowed:
        raise AuditError(f"{name} ended with {done.returncode}: {done.stderr.strip()[-600:]}")
    try:
        return json.loads(done.stdout)
    except ValueError as error:
        raise AuditError(f"{name} answered no JSON: {done.stderr.strip()[-600:]}") from error


def osv_advisories(
    scanner: str, export: Path, root: Path, *, snapshot: Path | None, run: Run = subprocess.run
) -> list[Advisory]:
    """What OSV-Scanner finds in the export and the npm lock files."""
    files = [f"requirements.txt:{export}"]
    files += [f"package-lock.json:{root / folder / 'package-lock.json'}" for folder in NPM_FOLDERS]
    command = [scanner, "scan", "source", "--format", "json", "--all-packages"]
    env = dict(os.environ)
    if snapshot is not None:
        command.append("--offline")
        env[DATABASE_VARIABLE] = str(snapshot)
    for file in files:
        command += ["--lockfile", file]
    # 1 means "found something". A snapshot that cannot be read gives 127 and an empty result list.
    data = _json(
        run(command, capture_output=True, text=True, check=False, env=env), "osv-scanner", (0, 1)
    )
    if len(data["results"]) != len(files):
        raise AuditError(f"osv-scanner read {len(data['results'])} of {len(files)} lock files")
    return [
        Advisory(
            package["package"]["name"],
            package["package"]["version"],
            frozenset({*group["ids"], *group.get("aliases", ())}),
            next(
                (
                    v.get("summary", "")
                    for v in package.get("vulnerabilities", ())
                    if v["id"] in group["ids"]
                ),
                "",
            ),
        )
        for result in data["results"]
        for package in result["packages"]
        for group in package.get("groups") or ()
    ]


def pip_audit_advisories(export: Path, *, run: Run = subprocess.run) -> list[Advisory]:
    """What pip-audit, installed from its hashed list, finds in the export."""
    command = [
        "uv", "run", "--isolated", "--no-project", "--with-requirements", str(PIP_AUDIT),
        "pip-audit", "--requirement", str(export), "--require-hashes", "--disable-pip",
        "--format", "json", "--progress-spinner", "off",
    ]  # fmt: skip
    data = _json(run(command, capture_output=True, text=True, check=False), "pip-audit", (0, 1))
    if not data["dependencies"]:
        raise AuditError("pip-audit saw no package")
    skipped = [d["name"] for d in data["dependencies"] if "skip_reason" in d]
    if skipped:
        raise AuditError(f"pip-audit skipped {', '.join(skipped)}")
    return [
        Advisory(d["name"], d["version"], frozenset({v["id"], *v["aliases"]}))
        for d in data["dependencies"]
        for v in d["vulns"]
    ]


def npm_advisories(folder: Path, *, run: Run = subprocess.run) -> list[Advisory]:
    """What ``npm audit`` finds in one ``package-lock.json``."""
    command = ["npm", "audit", "--package-lock-only", "--json"]
    done = run(command, capture_output=True, text=True, check=False, cwd=folder)
    data = _json(done, f"npm audit in {folder.name}", (0, 1))
    if "vulnerabilities" not in data or not data["metadata"]["dependencies"]["total"]:
        raise AuditError(f"npm audit in {folder.name} answered {str(data)[:300]}")
    lock = json.loads((folder / "package-lock.json").read_text(encoding="utf-8"))["packages"]
    found = []
    for name, entry in data["vulnerabilities"].items():
        # A string in "via" names another package of this list, which has the advisory itself.
        for via in (v for v in entry["via"] if isinstance(v, dict)):
            versions = sorted({lock[node]["version"] for node in entry["nodes"] if node in lock})
            advisory = str(via["url"]).rsplit("/", 1)[-1]
            found.append(
                Advisory(name, ", ".join(versions), frozenset({advisory}), str(via["title"]))
            )
    return found


def snapshot_date(snapshot: Path) -> datetime.date:
    """The day of the newest record in the older of the two databases.

    The archive has no dates of its own, and the date of the file would only say when it was copied.
    """
    days = []
    for ecosystem in ECOSYSTEMS:
        path = snapshot / DATABASE / ecosystem / "all.zip"
        try:
            with zipfile.ZipFile(path) as archive:
                changed = (_MODIFIED.search(archive.read(name)) for name in archive.namelist())
                days.append(max(found[1].decode() for found in changed if found))
        except (OSError, ValueError, zipfile.BadZipFile) as error:
            raise AuditError(f"no usable {ecosystem} database in {snapshot}: {error}") from error
    return datetime.date.fromisoformat(min(days))


def fetch_snapshot(
    scanner: str, export: Path, root: Path, snapshot: Path, *, run: Run = subprocess.run
) -> None:
    """Renew the copy of the OSV database in ``snapshot``, only once the new one is complete.

    Only the scanner's own folder in ``snapshot`` is replaced, whatever else the caller keeps there.
    """
    snapshot.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=snapshot, prefix="new-") as made:
        fresh = Path(made)
        command = [
            scanner, "scan", "source", "--offline-vulnerabilities", "--download-offline-databases",
            "--format", "json", "--lockfile", f"requirements.txt:{export}",
            "--lockfile", f"package-lock.json:{root / NPM_FOLDERS[0] / 'package-lock.json'}",
        ]  # fmt: skip
        env = {**os.environ, DATABASE_VARIABLE: str(fresh)}
        done = run(command, capture_output=True, text=True, check=False, env=env)
        if done.returncode not in (0, 1):
            raise AuditError(f"the database was not downloaded: {done.stderr.strip()[-600:]}")
        snapshot_date(fresh)
        for ecosystem in ECOSYSTEMS:
            target = snapshot / DATABASE / ecosystem / "all.zip"
            target.parent.mkdir(parents=True, exist_ok=True)
            (fresh / DATABASE / ecosystem / "all.zip").replace(target)


def main(argv: Sequence[str] | None = None, *, today: datetime.date | None = None) -> int:
    """Print every advisory; 1 when one is not accepted or the audit could not be done."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--export", type=Path, required=True)
    parser.add_argument("--osv-scanner", default="osv-scanner")
    parser.add_argument("--exceptions", type=Path, default=EXCEPTIONS)
    parser.add_argument("--snapshot", type=Path, help="audit offline against this copy")
    parser.add_argument("--fetch", action="store_true", help="renew the copy first")
    parser.add_argument("--max-age", type=int, default=30, help="days a copy may be old")
    args = parser.parse_args(argv)
    day = today or datetime.datetime.now(datetime.UTC).date()
    try:
        exceptions = read_exceptions(args.exceptions)
        if args.snapshot is not None:
            if args.fetch:
                fetch_snapshot(args.osv_scanner, args.export, REPO_ROOT, args.snapshot)
            made = snapshot_date(args.snapshot)
            sys.stdout.write(f"advisories as of {made} (local copy, no connection)\n")
            if (day - made).days > args.max_age:
                raise AuditError(
                    f"the copy is more than {args.max_age} days old: renew it with --fetch"
                )
        else:
            sys.stdout.write(f"advisories as of {day} (osv.dev, PyPI and npm)\n")
        found = osv_advisories(args.osv_scanner, args.export, REPO_ROOT, snapshot=args.snapshot)
        if args.snapshot is None:
            found += pip_audit_advisories(args.export)
            for folder in NPM_FOLDERS:
                found += npm_advisories(REPO_ROOT / folder)
        problems, accepted = judge(found, exceptions, day)
    except (AuditError, OSError) as error:
        sys.stderr.write(f"audit not done: {error}\n")
        return 1
    for line in accepted:
        sys.stdout.write(f"{line}\n")
    for line in problems:
        sys.stderr.write(f"{line}\n")
    if not problems:
        sys.stdout.write("no published advisory is open against a locked package\n")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
