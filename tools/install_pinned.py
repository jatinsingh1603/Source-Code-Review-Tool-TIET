"""Install a downloaded tool after checking it against its pinned digest.

Usage: ``uv run python tools/install_pinned.py --pin FILE --url`` prints the pinned address, and
``uv run python tools/install_pinned.py --pin FILE DOWNLOAD DEST`` writes the executable to
``DEST``.

The pin file (``tools/secret_engines/gitleaks.toml``, ``tools/dev/osv-scanner.toml``) holds the
version, the address and the SHA-256. The digest is compared before the download is opened: a file
that differs is never unpacked and never run. A ``.tar.gz`` is unpacked, anything else is the
executable itself. The download is done by the caller (``curl`` in the workflow), so this tool needs
no network library. It is development tooling and is not shipped in the package.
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

ARCHIVE: Final = ".tar.gz"


class DigestMismatchError(ValueError):
    """The archive is not the one that was pinned."""


@dataclass(frozen=True)
class Pin:
    """One release: where it is, what it must hash to and the file to take out of it."""

    version: str
    url: str
    sha256: str
    member: str


def read_pin(path: Path) -> Pin:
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
    if pin.url.endswith(ARCHIVE):
        with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as opened:
            source = opened.extractfile(pin.member)
            if source is None:
                raise DigestMismatchError(f"{archive.name}: {pin.member} is not a file")
            body = source.read()
    dest.mkdir(parents=True, exist_ok=True)
    target = dest / pin.member
    target.write_bytes(body)
    target.chmod(0o755)
    return target


def main(argv: Sequence[str] | None = None) -> int:
    """Print the address, or install."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else "")
    parser.add_argument("--pin", type=Path, required=True, help="the file that pins the tool")
    parser.add_argument("--url", action="store_true", help="print the pinned address and stop")
    parser.add_argument("download", type=Path, nargs="?")
    parser.add_argument("dest", type=Path, nargs="?")
    args = parser.parse_args(argv)
    pin = read_pin(args.pin)
    if args.url:
        sys.stdout.write(f"{pin.url}\n")
        return 0
    if args.download is None or args.dest is None:
        parser.error("DOWNLOAD and DEST are both needed")
    try:
        target = install(args.download, args.dest, pin)
    except DigestMismatchError as error:
        sys.stderr.write(f"{error}\n")
        return 1
    sys.stdout.write(f"{target}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
