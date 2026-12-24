"""What a diff scan looks at: the files that differ from its base.

Owning epic: E32.

The base is an earlier scan of the project, compared by the stored hash of each file, or a git ref,
compared by git. Both are read here, before the pipeline starts, because the pipeline sees neither:
the workspace holds no history (``jobs.workspace.mark_revision``) and every scan of the server keeps
its records in a state directory of its own. A base that cannot be read ends the scan with an error.
The command line scans everything in that case and says so; here somebody asked for a small scan
with a model bill in mind, and reads the result on a page that says "diff".
"""

import hashlib
import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from codekavach.core.models import ChangeSet, FileChange
from codekavach.ingest.diff import diff_against_ref, previous_hashes
from codekavach.ingest.options import IngestOptions
from codekavach.server.jobs.workspace import COPY_IGNORE, IntakeError

_CHUNK = 1024 * 1024


@dataclass(frozen=True, slots=True)
class Changes:
    """The added and modified paths since ``base``, and how many are gone."""

    base: str
    changed: tuple[str, ...]
    deleted: int

    def ingest_options(self) -> dict[str, object]:
        """The options that make the ingest stage read these files only."""
        change = ChangeSet(
            base=self.base,
            kind="files",
            files_only=True,
            files=tuple(FileChange(path=path) for path in self.changed),
        )
        return IngestOptions(
            diff_since=self.base, diff_files_only=True, diff_change=change
        ).to_mapping()

    def words(self, base: str) -> str:
        """The sentence for the scan log; ``base`` is how the person knows the base."""
        count = len(self.changed)
        gone = f", {self.deleted} deleted" if self.deleted else ""
        return (
            f"Diff scan: {count} file{'s' if count != 1 else ''} added or changed since "
            f"{base}{gone}; the other files are not scanned"
        )


def since_ref(repository: Path, ref: str, *, name: str) -> Changes:
    """The files of the checkout at ``repository`` that differ from its git ref ``ref``.

    Raises:
        IntakeError: the directory has no such ref, or no history at all.
    """
    found = diff_against_ref(repository, ref)
    if found is None:
        raise IntakeError(
            "diff_base_unresolved",
            f"the project's source has no branch, tag or commit named {name} to compare with",
        )
    return Changes(name, tuple(sorted(found.changed)), len(found.deleted))


def since_scan(source: Path, state_dir: Path | None, core_scan_id: str | None) -> Changes:
    """The files below ``source`` that the earlier scan did not see as they are now.

    Raises:
        IntakeError: the records of that scan are gone (its workspace was removed).
    """
    before = previous_hashes(state_dir, core_scan_id) if state_dir and core_scan_id else None
    if before is None or core_scan_id is None:
        raise IntakeError(
            "diff_base_unresolved",
            "the records of the scan to compare with are gone; run a full scan first",
        )
    now = {name: _digest(path) for name, path in _files(source)}
    changed = tuple(sorted(name for name, digest in now.items() if before.get(name) != digest))
    return Changes(core_scan_id, changed, len(before.keys() - now.keys()))


def _files(root: Path) -> Iterator[tuple[str, Path]]:
    for directory, folders, names in os.walk(root):
        folders[:] = [name for name in folders if name not in COPY_IGNORE]
        for name in names:
            path = Path(directory) / name
            if path.is_file() and not path.is_symlink():
                yield path.relative_to(root).as_posix(), path


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()
