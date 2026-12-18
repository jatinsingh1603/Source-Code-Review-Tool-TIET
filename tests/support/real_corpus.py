"""The real-world corpus of the nightly renamer run (E28-02): pinned, fetched, never vendored.

``tests/privacy/real_corpus.json`` pins each archive by its registry address and its SHA-256.
``python -m tests.support.real_corpus fetch DIR`` downloads them into ``DIR`` before the test run,
since the test suite itself refuses the network; ``sources`` then reads an archive's source files
in memory, refusing any archive whose digest differs from the pin and any member whose path is
absolute or climbs out of the archive. Nothing is extracted to disk and no source is printed.
"""

import hashlib
import io
import json
import sys
import tarfile
import urllib.request
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final

PINS: Final = Path(__file__).resolve().parents[1] / "privacy" / "real_corpus.json"
SUFFIXES: Final = {"python": (".py",), "javascript": (".js", ".mjs", ".cjs")}
MAX_MEMBER_BYTES: Final = 1_000_000


class CorpusError(Exception):
    """An archive that does not match its pin or holds an unsafe member."""


@dataclass(frozen=True)
class Archive:
    name: str
    language: str
    licence: str
    url: str
    sha256: str

    @property
    def filename(self) -> str:
        return f"{self.name}.tar.gz"


def archives(pins: Path = PINS) -> tuple[Archive, ...]:
    document = json.loads(pins.read_text(encoding="utf-8"))
    assert document["schema_version"] == 1
    return tuple(Archive(**entry) for entry in document["archives"])


def fetch(archive: Archive, into: Path) -> Path:
    """Download ``archive`` into ``into`` and check its digest; a mismatch is deleted and raised."""
    if not archive.url.startswith("https://"):
        raise CorpusError(f"{archive.name}: only https addresses are pinned")
    target = into / archive.filename
    with urllib.request.urlopen(archive.url, timeout=60) as response:  # noqa: S310 - https only
        data = response.read()
    if hashlib.sha256(data).hexdigest() != archive.sha256:
        raise CorpusError(f"{archive.name}: digest differs from the pin")
    target.write_bytes(data)
    return target


def _safe(name: str) -> bool:
    path = PurePosixPath(name)
    return not path.is_absolute() and ".." not in path.parts and "\\" not in name


def sources(archive: Archive, directory: Path) -> Iterator[tuple[str, str]]:
    """``(member name, text)`` for each source file of the fetched ``archive``, read in memory."""
    data = (directory / archive.filename).read_bytes()
    if hashlib.sha256(data).hexdigest() != archive.sha256:
        raise CorpusError(f"{archive.name}: digest differs from the pin")
    suffixes = SUFFIXES[archive.language]
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for member in tar.getmembers():
            if not _safe(member.name):
                raise CorpusError(f"{archive.name}: unsafe member path")
            if not member.isfile() or not member.name.endswith(suffixes):
                continue
            if member.size > MAX_MEMBER_BYTES:
                continue
            handle = tar.extractfile(member)
            if handle is None:
                continue
            try:
                yield member.name, handle.read().decode("utf-8")
            except UnicodeDecodeError:
                continue


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] != "fetch":
        sys.stderr.write("usage: python -m tests.support.real_corpus fetch DIR\n")
        return 2
    into = Path(argv[1])
    into.mkdir(parents=True, exist_ok=True)
    for archive in archives():
        fetch(archive, into)
        sys.stdout.write(f"fetched {archive.name} ({archive.licence})\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
