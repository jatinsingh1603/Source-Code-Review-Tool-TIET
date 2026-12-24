"""Export the base of a change scan into a private directory (ADR-0030).

Owning epic: E06.

The analysers read the base the way they read any tree, so it has to exist as files. Nothing is
checked out: ``git ls-tree`` names the blobs of the commit and ``git cat-file --batch`` prints them
as they are stored, so no hook, content filter, attribute (``export-ignore``, ``export-subst``) or
line-ending setting of the repository can run or change what is compared. The index and the working
tree are not touched and nothing is fetched. Symbolic links and submodules are left out, as in a
clone.

The repository is untrusted. Every name must be a plain relative path that does not enter ``.git``,
the blobs are bounded by the limits of ``[ingest]``, and any failure raises ``BaseTreeError``: the
caller then knows nothing about the base, and says so.
"""

import os
import subprocess
import tempfile
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Final

from codekavach.core.models.paths import normalise_repo_path
from codekavach.ingest.gitmeta import NO_FETCH
from codekavach.ingest.limits import IngestLimits
from codekavach.ingest.sources.git import HARDENING, hardened_environment, run_git
from codekavach.ingest.sources.workdir import private_directory

EXPORT_TIMEOUT_SECONDS: Final = 300.0
_REGULAR: Final = frozenset({"100644", "100755"})
_CHUNK: Final = 1024 * 1024


class BaseTreeError(Exception):
    """The base could not be exported; ``code`` is a machine code without client data."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class _Blob:
    digest: str
    size: int
    path: str


def _safe(name: str) -> str | None:
    """``name`` when it can be written below the export directory, else ``None``."""
    try:
        path = normalise_repo_path(name)
    except ValueError:
        return None
    parts = path.lower().split("/")
    # ".git" also as Windows spells it: a trailing dot or space, or the short name of the directory
    if any(part.rstrip(". ") in {".git", "git~1"} or ":" in part for part in parts):
        return None
    return path


def _listing(root: Path, commit: str, limits: IngestLimits) -> list[_Blob]:
    """The regular files of ``commit`` below ``root``, with paths relative to it."""
    result = run_git(
        ["git", *HARDENING, "ls-tree", "-r", "-l", "-z", commit],
        {**hardened_environment(os.environ), **NO_FETCH},
        root,
        EXPORT_TIMEOUT_SECONDS,
    )
    if result.returncode != 0:
        raise BaseTreeError("base_not_readable")
    blobs: list[_Blob] = []
    for entry in result.stdout.decode("utf-8", "surrogateescape").split("\0"):
        facts, _, name = entry.partition("\t")
        fields = facts.split()
        if len(fields) != 4 or fields[0] not in _REGULAR or not fields[3].isdigit():
            continue
        path = _safe(name)
        if path is not None:
            blobs.append(_Blob(fields[2], int(fields[3]), path))
    if len(blobs) > limits.max_files:
        raise BaseTreeError("base_too_large")
    return blobs


def base_names(root: Path, commit: str, limits: IngestLimits) -> frozenset[str]:
    """The paths of the regular files that ``commit`` holds below ``root``.

    Raises:
        BaseTreeError: the commit cannot be read, or it holds more files than a scan may.
    """
    return frozenset(blob.path for blob in _listing(root, commit, limits))


def committed_file(path: Path, commit: str) -> bytes | None:
    """What the file at ``path`` holds in ``commit``; ``None`` when it is not there.

    The directory of ``path`` has to exist in the working tree, because git starts there.
    """
    result = run_git(
        ["git", *HARDENING, "cat-file", "blob", f"{commit}:./{path.name}"],
        {**hardened_environment(os.environ), **NO_FETCH},
        path.parent,
        EXPORT_TIMEOUT_SECONDS,
    )
    return result.stdout if result.returncode == 0 else None


@contextmanager
def _reader(root: Path, digests: list[str]) -> Iterator[IO[bytes]]:
    """The output of ``git cat-file --batch`` for ``digests``, killed after the time limit."""
    with tempfile.TemporaryFile() as names:
        names.write("".join(f"{digest}\n" for digest in digests).encode("ascii"))
        names.seek(0)
        process = subprocess.Popen(
            ["git", *HARDENING, "cat-file", "--batch"],  # noqa: S607
            stdin=names,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={**hardened_environment(os.environ), **NO_FETCH},
            cwd=root,
        )
    timer = threading.Timer(EXPORT_TIMEOUT_SECONDS, process.kill)
    timer.start()
    try:
        assert process.stdout is not None  # noqa: S101 - stdout=PIPE above
        with process.stdout as output:
            yield output
    finally:
        timer.cancel()
        process.kill()
        process.wait()


def _copy(source: IO[bytes], size: int, into: Path | None) -> None:
    """Take ``size`` bytes and the line feed after them from ``source``; keep them in ``into``."""
    target = None
    if into is not None:
        private_directory(into.parent)
        target = os.fdopen(os.open(into, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb")
    try:
        left = size
        while left:
            chunk = source.read(min(left, _CHUNK))
            if not chunk:
                raise BaseTreeError("base_not_readable")
            if target is not None:
                target.write(chunk)
            left -= len(chunk)
    finally:
        if target is not None:
            target.close()
    if source.read(1) != b"\n":
        raise BaseTreeError("base_not_readable")


def export_base(
    root: Path,
    commit: str,
    into: Path,
    *,
    limits: IngestLimits,
    wanted: Callable[[str], bool] = lambda _path: True,
    checkpoint: Callable[[], None] = lambda: None,
) -> int:
    """Write the files of ``commit`` below ``root`` into ``into``; returns how many.

    ``root`` may be a directory of the repository; paths then start there. ``wanted`` chooses by
    path. A file above ``ingest.max_file_size_bytes`` is left out, because no analyser reads one.

    Raises:
        BaseTreeError: the commit cannot be read, or it is over the limits of a scan.
    """
    blobs = [
        blob
        for blob in _listing(root, commit, limits)
        if blob.size <= limits.max_file_size_bytes and wanted(blob.path)
    ]
    if sum(blob.size for blob in blobs) > limits.max_total_bytes:
        raise BaseTreeError("base_too_large")
    private_directory(into)
    if not blobs:
        return 0
    written = 0
    try:
        with _reader(root, [blob.digest for blob in blobs]) as output:
            for blob in blobs:
                checkpoint()
                header = output.readline(200).split()
                if header != [blob.digest.encode(), b"blob", str(blob.size).encode()]:
                    raise BaseTreeError("base_not_readable")
                target = into / blob.path
                # Two names of the commit may be one name here (case, or a file and a directory).
                usable = not target.exists() and not any(p.is_file() for p in target.parents)
                _copy(output, blob.size, target if usable else None)
                written += usable
    except OSError:
        raise BaseTreeError("base_not_written") from None
    return written
