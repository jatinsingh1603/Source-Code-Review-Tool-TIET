"""Build the wheel and the source archive of a commit so that anybody can build them again (E39-01).

Usage::

    python -m tools.release.build build DIR      # part of make release-artefacts
    python -m tools.release.build manifest DIR   # SHA256SUMS of everything in DIR
    python -m tools.release.build compare DIR OTHER

The same commit gives the same bytes: the archives carry the time of the commit
(``SOURCE_DATE_EPOCH``), and the build backend is installed from ``build-constraints.txt`` with its
hash. The dashboard must be built before, because the wheel carries it. A work tree with changes is
refused, because its archives would not be those of the commit.

No state directory, vault, ledger, key or ``.env`` file may be in an archive. The files are chosen
by ``pyproject.toml`` and ``hatch_build.py``; ``refuse_private`` looks at what came out.
"""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tarfile
import zipfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from tools.dev.forbid_runtime_artefacts import offending

REPO_ROOT: Final = Path(__file__).resolve().parents[2]
MANIFEST: Final = "SHA256SUMS"
CONSTRAINTS: Final = Path("tools/release/build-constraints.txt")
# The names of the state directory: never part of a package, wherever they lie.
_STATE: Final = frozenset({"codekavach.db", "server.db", "vault.db"})


class BuildError(Exception):
    """The artefacts cannot be built, or must not be used; the message says why."""


@dataclass(frozen=True)
class BuildResult:
    """The two archives, and the sha256 of each by file name."""

    sdist: Path
    wheel: Path
    digests: Mapping[str, str]


def sha256(path: Path) -> str:
    """The hexadecimal sha256 of a file."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _git(root: Path, *arguments: str) -> str:
    return subprocess.run(
        [shutil.which("git") or "git", *arguments],
        cwd=root, capture_output=True, text=True, check=True,
    ).stdout.strip()  # fmt: skip


def members(archive: Path) -> list[str]:
    """The files in a wheel or a source archive, relative to the project in the latter."""
    if archive.suffix == ".whl":
        with zipfile.ZipFile(archive) as wheel:
            return wheel.namelist()
    with tarfile.open(archive) as sdist:
        return [m.name.partition("/")[2] for m in sdist.getmembers() if not m.isdir()]


def private(names: Sequence[str]) -> list[str]:
    """Which of ``names`` hold, or may hold, the data of somebody's scans or a secret."""
    bad = set(offending(names))
    return [n for n in names if n in bad or n.rpartition("/")[2].lower() in _STATE]


def refuse_private(archive: Path) -> None:
    """Raise when ``archive`` holds something that must never be published."""
    if found := private(members(archive)):
        raise BuildError(f"{archive.name} holds private data: {', '.join(found[:5])}")


def build(
    dist_dir: Path,
    *,
    root: Path = REPO_ROOT,
    source_date_epoch: int | None = None,
    require_dashboard: bool = True,
) -> BuildResult:
    """Build both archives of ``root`` into ``dist_dir``, the wheel from the source archive."""
    if source_date_epoch is None:
        source_date_epoch = int(_git(root, "log", "-1", "--format=%ct"))
    environment = {
        **{key: value for key, value in os.environ.items() if key != "VIRTUAL_ENV"},
        "SOURCE_DATE_EPOCH": str(source_date_epoch),
        "CODEKAVACH_BUILD_REQUIRE_DASHBOARD": "1" if require_dashboard else "0",
    }
    dist_dir.mkdir(parents=True, exist_ok=True)
    command = ["uv", "build", "--out-dir", str(dist_dir.resolve())]
    command += ["--build-constraints", str(CONSTRAINTS), "--require-hashes"]
    done = subprocess.run(
        command, cwd=root, env=environment, capture_output=True, text=True, check=False
    )
    if done.returncode:
        raise BuildError(f"uv build failed:\n{done.stderr.strip()[-2000:]}")
    names = [
        line.rpartition("/")[2]
        for line in done.stderr.splitlines()
        if line.startswith("Successfully built ")
    ]
    made = [dist_dir / name for name in names]
    wheels = [path for path in made if path.suffix == ".whl"]
    sdists = [path for path in made if path.name.endswith(".tar.gz")]
    if len(wheels) != 1 or len(sdists) != 1:
        raise BuildError(f"uv build made {names}, not one wheel and one source archive")
    for path in (*sdists, *wheels):
        refuse_private(path)
    return BuildResult(sdists[0], wheels[0], {p.name: sha256(p) for p in (*sdists, *wheels)})


def write_manifest(dist_dir: Path) -> Path:
    """List every file of ``dist_dir`` in ``SHA256SUMS``, as ``sha256sum --check`` reads it."""
    lines = [
        f"{sha256(path)}  {path.name}\n"
        for path in sorted(dist_dir.iterdir())
        if path.is_file() and path.name not in {MANIFEST, ".gitignore"}
    ]
    if not lines:
        raise BuildError(f"{dist_dir} holds no file")
    manifest = dist_dir / MANIFEST
    manifest.write_text("".join(lines), encoding="utf-8")
    return manifest


def differences(first: Path, second: Path) -> list[str]:
    """The wheels and source archives that are not the same in both directories."""
    found = []
    names = {p.name for d in (first, second) for p in (*d.glob("*.whl"), *d.glob("*.tar.gz"))}
    if not names:
        raise BuildError("there is nothing to compare")
    for name in sorted(names):
        one, two = first / name, second / name
        if not one.is_file() or not two.is_file():
            found.append(f"{name} is in one of them only")
        elif sha256(one) != sha256(two):
            found.append(f"{name} differs")
    return found


def main(argv: Sequence[str] | None = None) -> int:
    """Build, list or compare; 1 with the reason when that fails."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    making = commands.add_parser("build")
    making.add_argument("directory", type=Path)
    making.add_argument("--allow-dirty", action="store_true", help="for a trial, never a release")
    commands.add_parser("manifest").add_argument("directory", type=Path)
    comparing = commands.add_parser("compare")
    comparing.add_argument("directory", type=Path)
    comparing.add_argument("other", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "manifest":
            sys.stdout.write(write_manifest(args.directory).read_text(encoding="utf-8"))
        elif args.command == "compare":
            if found := differences(args.directory, args.other):
                raise BuildError("; ".join(found))
            sys.stdout.write("both hold the same wheel and source archive\n")
        else:
            if not args.allow_dirty and _git(REPO_ROOT, "status", "--porcelain"):
                raise BuildError("the work tree has changes that are not in the commit")
            for name, digest in build(args.directory).digests.items():
                sys.stdout.write(f"{digest}  {name}\n")
    except BuildError as error:
        sys.stderr.write(f"{error}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
