"""Unpack a downloaded Gitleaks archive after checking it against the pinned digest.

Usage: ``uv run python tools/install_gitleaks.py --url`` prints the pinned address, and
``uv run python tools/install_gitleaks.py ARCHIVE DEST`` writes the executable to ``DEST``.

``tools/secret_engines/gitleaks.toml`` holds the version, the address and the SHA-256. The digest is
compared before the archive is opened: a file that differs is never unpacked and never run. The
download itself is done by the caller (``curl`` in the workflow), so this tool needs no network
library. It is development tooling and is not shipped in the package.
"""

import argparse
import hashlib
import io
import sys
import tarfile
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

ROOT = Path(__file__).resolve().parents[1]
PIN: Final = ROOT / "tools" / "secret_engines" / "gitleaks.toml"


class DigestMismatchError(ValueError):
    """The archive is not the one that was pinned."""


@dataclass(frozen=True)
class Pin:
    """One release: where it is, what it must hash to and the file to take out of it."""

    version: str
    url: str
    sha256: str
    member: str


def read_pin(path: Path = PIN) -> Pin:
    """The pinned release."""
    return Pin(**tomllib.loads(path.read_text(encoding="utf-8")))


def install(archive: Path, dest: Path, pin: Pin) -> Path:
    """Check ``archive`` against ``pin`` and write its executable to ``dest``.

    Raises:
        DigestMismatchError: the archive differs. Nothing is written.
    """
    body = archive.read_bytes()
    actual = hashlib.sha256(body).hexdigest()
    if actual != pin.sha256:
        raise DigestMismatchError(f"{archive.name}: expected sha256 {pin.sha256}, got {actual}")
    with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as opened:
        source = opened.extractfile(pin.member)
        if source is None:
            raise DigestMismatchError(f"{archive.name}: {pin.member} is not a file")
        dest.mkdir(parents=True, exist_ok=True)
        target = dest / pin.member
        target.write_bytes(source.read())
    target.chmod(0o755)
    return target


def main(argv: Sequence[str] | None = None) -> int:
    """Print the address, or install."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else "")
    parser.add_argument("--url", action="store_true", help="print the pinned address and stop")
    parser.add_argument("archive", type=Path, nargs="?")
    parser.add_argument("dest", type=Path, nargs="?")
    args = parser.parse_args(argv)
    pin = read_pin()
    if args.url:
        sys.stdout.write(f"{pin.url}\n")
        return 0
    if args.archive is None or args.dest is None:
        parser.error("ARCHIVE and DEST are both needed")
    try:
        target = install(args.archive, args.dest, pin)
    except DigestMismatchError as error:
        sys.stderr.write(f"{error}\n")
        return 1
    sys.stdout.write(f"{target}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
