"""Give every file the version of the next release, and write the changelog (E39-01, ADR-0004).

Usage::

    python -m tools.release.prepare 1.0.0                # make release-prepare VERSION=1.0.0
    python -m tools.release.prepare 1.1.0 --development  # PREPARE_ARGS=--development: 1.1.0.dev0

For a release it sets the version and the maturity classifier, lets towncrier turn the fragments of
``changelog.d/`` into a section of ``CHANGELOG.md`` and delete them, and leaves the result to be
read and committed. The make target then renders the Helm chart again, because the recorded
renderings carry the version. It makes no commit and no tag. A pre-release is written as in a tag:
``1.0.0-rc.1``. With ``--development`` only the version changes.

Python files carry the PEP 440 version. npm, Helm and the VS Code marketplace have no form for a
pre-release of that kind, so they carry the release it leads to.
"""

import argparse
import datetime
import re
import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from tools.dev.release_gate import RefusedError, package_version

REPO_ROOT: Final = Path(__file__).resolve().parents[2]
# Where the version stands outside the package metadata: file, and the text around it.
BUILD: Final = {
    "docker-compose.yml": r"\$\{CODEKAVACH_VERSION:-([^}]+)\}",
    ".env.example": r"^#?CODEKAVACH_VERSION=(\S+)$",
    "deploy/docker/Dockerfile.server": r"^ARG VERSION=(\S+)$",
    "deploy/docker/Dockerfile.cli": r"^ARG VERSION=(\S+)$",
    "deploy/docker/Dockerfile.full": r"^ARG VERSION=(\S+)$",
    "docs/guide/deploy.md": r"^\| `VERSION`, `REVISION` \| `([^`]+)`",
}
_PACKAGE: Final = {
    "pyproject.toml": r'^version = "([^"]+)"$',
    "uv.lock": r'^name = "codekavach"\nversion = "([^"]+)"$',
    "deploy/helm/codekavach/Chart.yaml": r'^appVersion: "([^"]+)"$',
}
_LOCK: Final = r'(?:\A\{\n|^    "": \{\n)\s+"name": "[^"]+",\n\s+"version": "([^"]+)"'
_RELEASE: Final = {
    "ui/package.json": r'^  "version": "([^"]+)"',
    "ui/package-lock.json": _LOCK,
    "extensions/vscode/package.json": r'^  "version": "([^"]+)"',
    "extensions/vscode/package-lock.json": _LOCK,
    "deploy/helm/codekavach/Chart.yaml": r"^version: (\S+)$",
    "docs/guide/vscode.md": r"codekavach-(\d+\.\d+\.\d+)\.vsix",
    "extensions/vscode/README.md": r"codekavach-(\d+\.\d+\.\d+)\.vsix",
}
_CLASSIFIER: Final = r'^  "Development Status :: ([^"]+)",$'
STABLE: Final = "5 - Production/Stable"
UNSTABLE: Final = "4 - Beta"


def _set(path: Path, pattern: str, value: str) -> None:
    """Replace what the group of ``pattern`` matches, everywhere in the file."""
    text = path.read_text(encoding="utf-8")

    def swap(found: re.Match[str]) -> str:
        start, end = found.start(1) - found.start(), found.end(1) - found.start()
        return found[0][:start] + value + found[0][end:]

    changed, count = re.subn(pattern, swap, text, flags=re.MULTILINE)
    if not count:
        raise RefusedError(f"{path.name} no longer has the version where this tool looks")
    path.write_text(changed, encoding="utf-8")


def set_version(root: Path, version: str, release: str) -> None:
    """``version`` (PEP 440) in the package and image files, ``release`` (X.Y.Z) in the others."""
    for table, value in ((BUILD, version), (_PACKAGE, version), (_RELEASE, release)):
        for name, pattern in table.items():
            _set(root / name, pattern, value)
    stable = version == release and not version.startswith("0.")
    _set(root / "pyproject.toml", _CLASSIFIER, STABLE if stable else UNSTABLE)


def write_changelog(root: Path, version: str, day: datetime.date) -> None:
    """Move the fragments into a section of ``CHANGELOG.md``."""
    command = [sys.executable, "-m", "towncrier", "build", "--yes"]
    command += ["--version", version, "--date", day.isoformat()]
    done = subprocess.run(command, cwd=root, capture_output=True, text=True, check=False)
    if done.returncode:
        raise RefusedError(f"towncrier: {(done.stderr or done.stdout).strip()[-400:]}")


def prepare(root: Path, wanted: str, *, development: bool, day: datetime.date) -> str:
    """Prepare ``root`` for ``wanted`` (as in a tag, without the ``v``) and return its version."""
    version = package_version(f"v{wanted}")
    release = wanted.partition("-")[0]
    if development and release != wanted:
        raise RefusedError(f"a development version leads to a release such as {release}")
    done = subprocess.run(
        [shutil.which("git") or "git", "status", "--porcelain"],
        cwd=root, capture_output=True, text=True, check=True,
    )  # fmt: skip
    if done.stdout:
        raise RefusedError("the work tree has uncommitted changes")
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    if f"\n## [{version}]" in changelog:
        raise RefusedError(f"CHANGELOG.md has a section for {version} already")
    if development:
        version = f"{release}.dev0"
    set_version(root, version, release)
    if not development:
        write_changelog(root, version, day)
    return version


def main(argv: Sequence[str] | None = None) -> int:
    """Prepare the repository; 1 with the reason when it cannot be done."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("version", help="such as 1.0.0 or 1.0.0-rc.1")
    parser.add_argument("--development", action="store_true", help="set VERSION.dev0 instead")
    args = parser.parse_args(argv)
    today = datetime.datetime.now(datetime.UTC).date()
    try:
        version = prepare(REPO_ROOT, args.version, development=args.development, day=today)
    except RefusedError as refused:
        sys.stderr.write(f"not prepared: {refused}\n")
        return 1
    sys.stdout.write(
        f"every file has version {version} now. Read `git diff HEAD`, run `make lock-check` and "
        "commit it; docs/process/releasing.md has the next steps.\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
