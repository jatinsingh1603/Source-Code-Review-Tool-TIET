"""Diff mode: what changed since a base (E06-03, ADR-0030).

Owning epic: E06.

The base is either a git ref (a branch, a tag or a commit, resolved in the scanned tree) or the id
of an earlier scan, whose stored per-file ``sha256`` values are compared with the current ones,
which makes the mode work for archive and stdin sources that have no history.

**Two uses.** ``change_set`` says which lines of which files differ, for a scan that reads the whole
tree and reports what the change did. ``resolve_diff`` gives the changed paths only, for a scan that
reads nothing else (``--diff-files-only``).

**Honesty.** A files-only scan reviews fewer files, so the caller records the base and how many
were left out (:class:`~codekavach.ingest.discovery.DiscoveryReport`). When the base cannot be
resolved this module returns ``None`` and the caller scans everything and says so: a silent empty
scan is the dangerous failure.

**Git.** ``git diff --name-status`` compares the working tree with the base and its paths are made
relative to the scanned directory (``--relative``), so a sub-directory of a repository works.
Files that are not yet tracked count as added. A deleted path is not scanned, because there is
nothing to analyse; ``include_deleted`` only changes whether the report counts it. A renamed file is
a delete and an add for ``resolve_diff``; ``change_set`` pairs it with the path the base keeps it
under. The same hardened switches as the clone apply, no external diff or text-conversion program
is run, nothing is fetched and submodules are not opened. Comparing the working tree would run the
content filters of the repository, so a repository whose own configuration names one gives no base
(and a full scan).

**Lines.** The lines come from ``git diff -U0``. The patch is read by the line counts of its block
headers, so a line of code that looks like a header is never taken for one. A file without blocks (a
binary one, or one whose attributes switch the text diff off) counts as changed throughout.
"""

import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from codekavach.core.log import get_logger
from codekavach.core.models import ChangeSet, FileChange, RepoPath
from codekavach.core.models.paths import normalise_repo_path
from codekavach.core.pipeline import keys
from codekavach.core.store.artefacts import OnDiskArtefactStore
from codekavach.core.store.base import ArtefactError
from codekavach.core.store.layout import StateLayout, StateLayoutError
from codekavach.ingest.gitmeta import NO_FETCH, has_own_filters
from codekavach.ingest.models import SourceFile
from codekavach.ingest.sources.git import (
    HARDENING,
    GitRunner,
    check_ref,
    hardened_environment,
    run_git,
)

_log = get_logger("codekavach.ingest.diff")

GIT_TIMEOUT_SECONDS: Final = 60.0
_SCAN_ID: Final = re.compile(r"^scan_[0-9A-HJKMNP-TV-Z]{26}$")
_DELETED: Final = "D"
_COMMIT: Final = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
# A plain ref with ancestry steps, as in ``HEAD~1`` or ``main^2``: the steps are checked here and
# the name by ``check_ref``, so nothing that reads as an option or a range reaches git.
_ANCESTRY: Final = re.compile(r"^(?P<name>.+?)(?P<steps>(?:[~^][0-9]{0,4}){1,8})$")


@dataclass(frozen=True, slots=True)
class DiffResult:
    """The paths that differ from the base; ``changed`` are added or modified."""

    base: str
    changed: frozenset[RepoPath]
    deleted: frozenset[RepoPath]


def is_scan_id(value: str) -> bool:
    """Whether ``value`` has the shape of a scan id (``scan_`` and 26 ULID characters)."""
    return _SCAN_ID.fullmatch(value) is not None


def _git(runner: GitRunner, git: str, root: Path, *arguments: str) -> tuple[int, bytes]:
    env = {**hardened_environment(os.environ), **NO_FETCH}
    result = runner([git, *HARDENING, *arguments], env, root, GIT_TIMEOUT_SECONDS)
    return result.returncode, result.stdout


def _split(output: bytes) -> list[str]:
    return output.decode("utf-8", "surrogateescape").split("\0")


def _parse_name_status(output: bytes) -> tuple[set[RepoPath], set[RepoPath]]:
    tokens = _split(output)
    changed: set[RepoPath] = set()
    deleted: set[RepoPath] = set()
    index = 0
    while index + 1 < len(tokens):
        status, path = tokens[index], tokens[index + 1]
        index += 2
        if path:
            (deleted if status.startswith(_DELETED) else changed).add(path)
    return changed, deleted


def base_commit(
    root: Path, since: str, *, runner: GitRunner = run_git, git: str = "git"
) -> str | None:
    """The commit that ``since`` names in the repository of ``root``, or ``None``."""
    steps = _ANCESTRY.match(since)
    try:
        base = check_ref(steps["name"]) + steps["steps"] if steps else check_ref(since)
    except ValueError:
        return None
    code, out = _git(runner, git, root, "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}")
    commit = out.decode("ascii", "replace").strip()
    return commit if code == 0 and _COMMIT.fullmatch(commit) else None


def diff_against_ref(
    root: Path, since: str, *, runner: GitRunner = run_git, git: str = "git"
) -> DiffResult | None:
    """The paths below ``root`` that differ from git ref ``since``, or ``None`` if unresolvable."""
    base = base_commit(root, since, runner=runner, git=git)
    if base is None or has_own_filters(root):
        return None
    code, listing = _git(
        runner,
        git,
        root,
        "diff",
        "--name-status",
        "--no-renames",
        "--no-ext-diff",
        "--no-textconv",
        "--ignore-submodules=dirty",
        "--relative",
        "-z",
        base,
        "--",
    )
    if code != 0:
        return None
    changed, deleted = _parse_name_status(listing)
    code, untracked = _git(runner, git, root, "ls-files", "--others", "--exclude-standard", "-z")
    if code == 0:
        changed.update(path for path in _split(untracked) if path)
    return DiffResult(base=since, changed=frozenset(changed), deleted=frozenset(deleted))


_QUOTED: Final = re.compile(rb"\\([0-7]{3}|.)", re.DOTALL)
_ESCAPES: Final = {b"a": b"\a", b"b": b"\b", b"t": b"\t", b"n": b"\n", b"v": b"\v", b"f": b"\f",
                   b"r": b"\r"}  # fmt: skip
_BLOCK: Final = re.compile(rb"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _header_path(value: bytes) -> str | None:
    """The path of a ``+++`` header without its ``b/``; ``None`` for ``/dev/null``."""
    value = value.rstrip(b"\t")  # git ends a name that holds a space with a tab
    if value.startswith(b'"') and value.endswith(b'"'):
        value = _QUOTED.sub(
            lambda m: bytes([int(m[1], 8)]) if len(m[1]) == 3 else _ESCAPES.get(m[1], m[1]),
            value[1:-1],
        )
    if not value.startswith(b"b/"):
        return None
    return value[2:].decode("utf-8", "surrogateescape")


@dataclass(frozen=True, slots=True)
class ChangedLines:
    """What a patch does to one file, in lines of the new version."""

    added: tuple[tuple[int, int], ...] = ()  # first and last line of every block with new lines
    removed_after: tuple[int, ...] = ()  # the line before every block that only removes lines


def changed_lines(patch: bytes) -> dict[str, ChangedLines]:
    """What a ``git diff -U0`` patch does to each file, by path."""
    found: dict[str, list[tuple[int, int]]] = {}
    path: str | None = None
    skip = 0
    for line in patch.split(b"\n"):
        if skip and not line.startswith(b"\\"):  # "\ No newline at end of file" is not counted
            skip -= 1
            continue
        if line.startswith(b"diff --git "):
            path = None
        elif line.startswith(b"+++ "):
            path = _header_path(line[4:])
            if path is not None:
                found.setdefault(path, [])
        elif path is not None and (block := _BLOCK.match(line)) is not None:
            removed = int(block[1]) if block[1] is not None else 1
            start = int(block[2])
            added = int(block[3]) if block[3] is not None else 1
            skip = removed + added
            found[path].append((start, start + added - 1))  # nothing added: the last is before
    return {
        name: ChangedLines(
            added=tuple((first, last) for first, last in blocks if last >= first),
            removed_after=tuple(first for first, last in blocks if last < first),
        )
        for name, blocks in found.items()
    }


def _renames(output: bytes) -> tuple[dict[str, str | None], set[str]]:
    """New path to the path in the base (``None`` for an added file), and the deleted paths."""
    tokens = _split(output)
    changed: dict[str, str | None] = {}
    deleted: set[str] = set()
    index = 0
    while index + 1 < len(tokens):
        status = tokens[index]
        if status.startswith(("R", "C")):
            old, new = tokens[index + 1], tokens[index + 2]
            changed[new] = old if status.startswith("R") else None
            index += 3
            continue
        path = tokens[index + 1]
        index += 2
        if status.startswith(_DELETED):
            deleted.add(path)
        elif path:
            changed[path] = None if status.startswith("A") else path
    return changed, deleted


def _named(path: str | None) -> str | None:
    """``path`` as discovery names it; ``None`` for a name discovery refuses as well."""
    try:
        return normalise_repo_path(path) if path else None
    except ValueError:
        return None


def change_set_since_commit(
    root: Path, base: str, commit: str, *, runner: GitRunner = run_git, git: str = "git"
) -> ChangeSet | None:
    """What differs below ``root`` from ``commit``; ``None`` when git cannot say.

    Files git does not track yet are part of the change, and count as changed throughout.
    """
    if has_own_filters(root):
        return None
    options = ("--find-renames", "--no-ext-diff", "--no-textconv", "--ignore-submodules=dirty",
               "--relative")  # fmt: skip
    code, listing = _git(
        runner, git, root, "diff", "--name-status", *options, "-z", commit, "--"
    )  # fmt: skip
    if code != 0:
        return None
    code, patch = _git(
        runner, git, root, "-c", "core.quotePath=false", "diff", "-U0", "--inter-hunk-context=0",
        "--no-color", "--src-prefix=a/", "--dst-prefix=b/", *options, commit, "--",
    )  # fmt: skip
    if code != 0:
        return None
    changed, deleted = _renames(listing)
    lines = changed_lines(patch)
    code, untracked = _git(runner, git, root, "ls-files", "--others", "--exclude-standard", "-z")
    if code != 0:
        return None
    files: dict[str, FileChange] = {}
    for path, old in changed.items():
        if (name := _named(path)) is not None:
            before = _named(old)
            # An added file is new throughout, whatever the patch shows of it.
            what = lines.get(path) if old is not None else None
            files[name] = FileChange(
                path=name,
                previous_path=before if before != name else None,
                lines=what.added if what is not None else None,
                removed_after=what.removed_after if what is not None else (),
            )
    for path in _split(untracked):
        if (name := _named(path)) is not None:
            files.setdefault(name, FileChange(path=name))
    return ChangeSet(
        base=base,
        kind="commit",
        commit=commit,
        files=tuple(files[path] for path in sorted(files)),
        deleted=tuple(sorted(name for path in deleted if (name := _named(path)) is not None)),
    )


def change_set(
    root: Path,
    since: str,
    files: Sequence[SourceFile],
    *,
    state_dir: Path | None = None,
    runner: GitRunner = run_git,
    git: str = "git",
) -> ChangeSet:
    """What differs from ``since``, a git ref or the id of an earlier scan.

    ``kind`` is ``None`` when neither gives a base: the caller then treats every finding as one the
    change is answerable for.
    """
    found: ChangeSet | None = None
    if is_scan_id(since):
        previous = previous_hashes(state_dir, since) if state_dir is not None else None
        if previous is not None:
            diff = diff_against_scan(since, previous, files)
            found = ChangeSet(
                base=since,
                kind="scan",
                files=tuple(FileChange(path=path) for path in sorted(diff.changed)),
                deleted=tuple(sorted(diff.deleted)),
            )
    elif (commit := base_commit(root, since, runner=runner, git=git)) is not None:
        found = change_set_since_commit(root, since, commit, runner=runner, git=git)
    if found is None:
        _log.warning("diff_base_unresolved", kind="scan" if is_scan_id(since) else "ref")
        return ChangeSet(base=since)
    return found


def previous_hashes(state_dir: Path, scan_id: str) -> dict[RepoPath, str] | None:
    """Path to ``sha256`` of the files of an earlier scan, or ``None`` if its records are gone."""
    if not is_scan_id(scan_id):
        return None
    try:
        store = OnDiskArtefactStore.open_existing(StateLayout(state_dir), scan_id)
        files = store.get_list(keys.FILES, SourceFile)
    except (ArtefactError, StateLayoutError, OSError, ValueError):
        return None
    return {file.path: file.sha256 for file in files}


def diff_against_scan(
    since: str, previous: Mapping[RepoPath, str], current: Sequence[SourceFile]
) -> DiffResult:
    """Compare the current per-file hashes with those of the earlier scan ``since``."""
    now = {file.path: file.sha256 for file in current}
    changed = {path for path, digest in now.items() if previous.get(path) != digest}
    deleted = set(previous) - set(now)
    return DiffResult(base=since, changed=frozenset(changed), deleted=frozenset(deleted))


def resolve_diff(
    root: Path,
    since: str,
    files: Sequence[SourceFile],
    *,
    state_dir: Path | None = None,
    runner: GitRunner = run_git,
    git: str = "git",
) -> DiffResult | None:
    """Resolve ``since`` as a scan id or a git ref; ``None`` when neither gives a base."""
    if is_scan_id(since):
        previous = previous_hashes(state_dir, since) if state_dir is not None else None
        if previous is not None:
            return diff_against_scan(since, previous, files)
        _log.warning("diff_base_unresolved", kind="scan")
        return None
    result = diff_against_ref(root, since, runner=runner, git=git)
    if result is None:
        _log.warning("diff_base_unresolved", kind="ref")
    return result


def changed_paths(
    root: Path, since: str, *, runner: GitRunner = run_git, git: str = "git"
) -> set[RepoPath] | None:
    """The added and modified paths since git ref ``since``; ``None`` if it cannot be resolved."""
    result = diff_against_ref(root, since, runner=runner, git=git)
    return None if result is None else set(result.changed)
