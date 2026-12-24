"""What a diff scan compares the code with: the base as a directory, and what differs from it.

Owning epic: E32.

The base is an earlier scan of the project, whose copy of the code is still in its workspace, or a
git ref, whose files are written into the workspace of the new scan. Both are read here, before the
pipeline starts, because the pipeline sees neither: the workspace holds no history
(``jobs.workspace.mark_revision``). The pipeline then analyses both trees, as ``--diff-since`` does
on the command line (ADR-0030): a finding says whether the change introduced or exposed it or
whether the base has it too, and only the former are reviewed by a model.

A base that cannot be read ends the scan with an error. The command line scans everything in that
case and says so; here somebody asked for a small scan with a model bill in mind, and reads the
result on a page that says "diff".
"""

import hashlib
import os
from collections.abc import Callable, Iterator, Mapping
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from codekavach.config.loader import LoadedConfig
from codekavach.config.models.ingest import IngestSettings
from codekavach.config.of_base import with_base_settings, without_base
from codekavach.core.models import ChangeSet, FileChange
from codekavach.core.models.paths import normalise_repo_path
from codekavach.ingest.base_tree import BaseTreeError, export_base
from codekavach.ingest.diff import base_commit, change_set_since_commit
from codekavach.ingest.limits import IngestLimits
from codekavach.ingest.options import IngestOptions
from codekavach.server.jobs.workspace import COPY_IGNORE, IntakeError

_CHUNK = 1024 * 1024


@dataclass(frozen=True, slots=True)
class Changes:
    """What differs from the base, whose files are in ``change.tree``."""

    change: ChangeSet

    def ingest_options(self) -> dict[str, object]:
        """The options that make the pipeline compare the two trees."""
        return IngestOptions(diff_since=self.change.base, diff_change=self.change).to_mapping()

    def words(self, base: str) -> str:
        """The sentence for the scan log; ``base`` is how the person knows the base."""
        count, deleted = len(self.change.files), len(self.change.deleted)
        gone = f", {deleted} deleted" if deleted else ""
        return (
            f"Diff scan: {count} file{'s' if count != 1 else ''} added or changed since "
            f"{base}{gone}; what was found there already is listed apart and not sent to a model"
        )


def since_ref(repository: Path, ref: str, *, name: str, into: Path) -> Changes:
    """The checkout at ``repository`` compared with its git ref ``ref``, written to ``into``.

    Raises:
        IntakeError: the directory has no such ref, or no history at all, or the base is too large.
    """
    commit = base_commit(repository, ref)
    change = change_set_since_commit(repository, name, commit) if commit else None
    if commit is None or change is None:
        raise IntakeError(
            "diff_base_unresolved",
            f"the project's source has no branch, tag or commit named {name} to compare with",
        )
    try:
        export_base(repository, commit, into, limits=IngestLimits.from_settings(IngestSettings()))
    except BaseTreeError as error:
        raise IntakeError(
            "diff_base_unresolved", f"the files of {name} cannot be compared with ({error.code})"
        ) from None
    return Changes(change.model_copy(update={"kind": "tree", "tree": str(into)}))


def since_scan(source: Path, base_source: Path | None, *, name: str) -> Changes:
    """The files below ``source`` compared with those the earlier scan ``name`` read.

    Raises:
        IntakeError: the copy of the code of that scan is gone (its workspace was removed).
    """
    if base_source is None or not base_source.is_dir():
        raise IntakeError(
            "diff_base_unresolved",
            "the records of the scan to compare with are gone; run a full scan first",
        )
    before = {name: _digest(path) for name, path in _files(base_source)}
    now = {name: _digest(path) for name, path in _files(source)}
    gone = before.keys() - now.keys()
    # A file that moved without a change is not a new one.
    moved = {before[name]: name for name in sorted(gone, reverse=True)}
    files = tuple(
        FileChange(path=name, previous_path=moved.get(digest) if name not in before else None)
        for name, digest in sorted(now.items())
        if before.get(name) != digest
    )
    renamed = {file.previous_path for file in files}
    return Changes(
        ChangeSet(
            base=name,
            kind="tree",
            tree=str(base_source),
            files=files,
            deleted=tuple(sorted(gone - renamed)),
        )
    )


def settings_of_change(
    loaded: LoadedConfig,
    ingest: Mapping[str, object],
    source: Path,
    load: Callable[..., LoadedConfig],
) -> LoadedConfig:
    """``loaded``, in a diff scan with what the base says of its scan and rating (ADR-0029)."""
    change = IngestOptions.from_mapping(ingest).diff_change
    if change is None:
        return loaded
    if change.tree is None:
        return without_base(loaded, target=source)
    tree, root = Path(change.tree), source.resolve()

    def read(path: Path) -> bytes | None:
        if not path.is_relative_to(root):
            return None
        before = tree / path.relative_to(root)
        return None if before.is_symlink() or not before.is_file() else before.read_bytes()

    return with_base_settings(
        loaded, target=source, read=read, load=lambda text: load(project_text=text)
    )


def _files(root: Path) -> Iterator[tuple[str, Path]]:
    for directory, folders, names in os.walk(root):
        folders[:] = [name for name in folders if name not in COPY_IGNORE]
        for name in names:
            path = Path(directory) / name
            if path.is_file() and not path.is_symlink():
                with suppress(ValueError):  # a name that a scan refuses too
                    yield normalise_repo_path(path.relative_to(root).as_posix()), path


def _digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()
