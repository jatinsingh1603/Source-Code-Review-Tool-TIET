"""Commit, branch and dirtiness of the scanned repository, without its remote (E06-02).

Owning epic: E06.

The commit and the branch are read straight from ``.git/HEAD``, the ref file it points at and
``packed-refs``; no ``git`` process is needed for them. ``.git/config`` is never opened, so the
remote URL (it names the client, the vendor and often an internal host, and would be the cheapest
re-identification for adversary A1) cannot reach a model field, a log line or an artefact. The
dirty flag needs ``git status`` and is therefore captured only on request, and ``None`` means
"not known", never "clean".

``git`` is an untrusted-repository execution vector (CVE-2024-32002, hooks, ``core.fsmonitor``),
so it runs with hooks and fsmonitor switched off, without optional locks, without a prompt, without
the ``GIT_*`` variables of the caller and never above the repository it was given. It does not look
inside submodules, whose configuration is another repository's. A content filter is a command that
``git status`` would run, so a repository whose own configuration names one is not asked: its dirty
flag stays "not known". (A filter of the user's own configuration, such as Git LFS, is trusted.)
A repository can also say that its missing objects are fetched on demand, and name the program that
serves them: git is told to fetch nothing, over no transport, so an object that is missing is an
error. ``run_read_only`` is how every other module asks git about a local repository.
Everything in ``.git`` is attacker-controlled: names are validated, reads are size-bounded and a
ref that resolves outside the git directory is ignored.
"""

import os
import re
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import ClassVar, Final

from codekavach.core.log import get_logger
from codekavach.core.models import DataClassification, KavachModel

_log = get_logger("codekavach.ingest.gitmeta")

HEAD_FILE_MAX_BYTES: Final = 4096
PACKED_REFS_MAX_BYTES: Final = 16 * 1024 * 1024
STATUS_TIMEOUT_SECONDS: Final = 30.0
MAX_BRANCH_LENGTH: Final = 255
GITMODULES_MAX_BYTES: Final = 1024 * 1024
MAX_SUBMODULES: Final = 1000

_COMMIT = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
# git-check-ref-format: no space, control character or any of ~^:?*[\\
_REF_NAME = re.compile(r"^refs/[^\x00-\x20\x7f~^:?*\[\\]{1,500}$")
_FILTER_COMMANDS: Final = r"^filter\..*\.(clean|process)$"
_REPOSITORY_SCOPES: Final = ("local", "worktree")
_HEADS = "refs/heads/"
NO_FETCH: Final = {
    "GIT_NO_LAZY_FETCH": "1",  # git 2.45 and the security releases of older versions
    "GIT_ALLOW_PROTOCOL": "none",  # every other version: no transport has this name
}
"""Environment of a git call on a repository that is not ours: it must not fetch an object."""
_SUBMODULE_PATH = re.compile(r"^[ \t]*path[ \t]*=[ \t]*(\S[^\r\n]*?)[ \t]*$", re.MULTILINE)


class GitMetadata(KavachModel):
    """What the report may say about the repository's state; each field is ``None`` if unknown.

    Branch names can identify a client or a ticket, so the model is classified as raw.
    """

    DATA_CLASSIFICATION: ClassVar[DataClassification] = DataClassification.RAW

    commit: str | None = None
    branch: str | None = None
    dirty: bool | None = None


def _read_small(path: Path, limit: int) -> str | None:
    """The text of a regular file of at most ``limit`` bytes, or ``None``."""
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
            return None
        return path.read_text(encoding="utf-8", errors="strict")
    except (OSError, UnicodeDecodeError):
        return None


def _git_dir(root: Path) -> Path | None:
    """``root/.git`` as a directory, following a ``gitdir:`` file (worktree, submodule)."""
    dot_git = root / ".git"
    try:
        if dot_git.is_dir() and not dot_git.is_symlink():
            return dot_git
    except OSError:
        return None
    text = _read_small(dot_git, HEAD_FILE_MAX_BYTES)
    if text is None or not text.startswith("gitdir:"):
        return None
    target = Path(text.removeprefix("gitdir:").strip())
    candidate = target if target.is_absolute() else root / target
    try:
        return candidate if candidate.is_dir() else None
    except OSError:
        return None


def _common_dir(git_dir: Path) -> Path:
    """Where the refs of a linked worktree live; ``git_dir`` itself for every other repository."""
    text = _read_small(git_dir / "commondir", HEAD_FILE_MAX_BYTES)
    if text is None or not text.strip():
        return git_dir
    target = Path(text.strip())
    common = target if target.is_absolute() else git_dir / target
    try:
        return common.resolve() if common.is_dir() else git_dir
    except OSError:
        return git_dir


def find_repository(start: Path, ceiling: Path) -> Path | None:
    """The nearest directory at or above ``start`` that holds ``.git``, not above ``ceiling``.

    ``None`` when there is none. Outside ``ceiling`` only ``start`` itself is looked at: the scan
    was not asked about the directories above it.
    """
    try:
        here, top = start.resolve(), ceiling.resolve()
    except OSError:
        return None
    candidates = [here]
    if here != top and here.is_relative_to(top):
        candidates += [parent for parent in here.parents if parent.is_relative_to(top)]
    return next((item for item in candidates if _git_dir(item) is not None), None)


def _inside(path: Path, directory: Path) -> bool:
    try:
        path.resolve().relative_to(directory.resolve())
    except (OSError, ValueError):
        return False
    return True


def _packed_ref(git_dir: Path, ref: str) -> str | None:
    packed = git_dir / "packed-refs"
    try:
        if packed.is_symlink() or not packed.is_file():
            return None
        if packed.stat().st_size > PACKED_REFS_MAX_BYTES:
            return None
        with packed.open(encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.startswith(("#", "^")):
                    continue
                digest, _, name = line.strip().partition(" ")
                if name == ref and _COMMIT.match(digest):
                    return digest
    except OSError:
        return None
    return None


def _resolve_ref(git_dir: Path, ref: str) -> str | None:
    if not _REF_NAME.match(ref) or ".." in ref or not ref.isprintable():
        return None
    ref_file = git_dir / ref
    if _inside(ref_file, git_dir):
        text = _read_small(ref_file, HEAD_FILE_MAX_BYTES)
        if text is not None and _COMMIT.match(text.strip()):
            return text.strip()
    return _packed_ref(git_dir, ref)


def _commit_and_branch(git_dir: Path) -> tuple[str | None, str | None]:
    head = _read_small(git_dir / "HEAD", HEAD_FILE_MAX_BYTES)
    if head is None:
        return None, None
    head = head.strip()
    if _COMMIT.match(head):
        return head, None  # detached HEAD: the hash, no branch
    if not head.startswith("ref:"):
        return None, None
    ref = head.removeprefix("ref:").strip()
    branch = ref.removeprefix(_HEADS) if ref.startswith(_HEADS) else None
    if branch is not None and (
        not branch or len(branch) > MAX_BRANCH_LENGTH or not branch.isprintable()
    ):
        branch = None
    return _resolve_ref(_common_dir(git_dir), ref), branch


def run_read_only(
    root: Path, *arguments: str, timeout: float
) -> "subprocess.CompletedProcess[bytes] | None":
    """Run a read-only ``git`` command at ``root``; ``None`` when it cannot run."""
    git = shutil.which("git")
    if git is None:
        return None
    command = [
        git,
        "-c",
        f"core.hooksPath={os.devnull}",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "safe.bareRepository=explicit",
        "--no-optional-locks",
        "-C",
        str(root),
        *arguments,
    ]
    inherited = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    env = {
        **inherited,
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_CEILING_DIRECTORIES": str(root.resolve().parent),
        **NO_FETCH,
    }
    try:
        return subprocess.run(
            command,
            capture_output=True,
            check=False,
            timeout=timeout,
            env=env,
            stdin=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        _log.debug("git_unavailable")
        return None


def has_own_filters(root: Path, timeout: float = STATUS_TIMEOUT_SECONDS) -> bool:
    """Whether the repository's own configuration names a filter command, or could not be asked.

    Only the names of the settings are printed, never a value, so no remote URL is read.
    """
    asked = run_read_only(
        root, "config", "--show-scope", "--includes", "--name-only", "-z",
        "--get-regexp", _FILTER_COMMANDS, timeout=timeout,
    )  # fmt: skip
    if asked is None or asked.returncode not in {0, 1}:  # 1: no such setting
        return True
    scopes = asked.stdout.decode("utf-8", "replace").split("\0")[::2]
    return any(scope in _REPOSITORY_SCOPES for scope in scopes)


def _is_dirty(root: Path, timeout: float, exclude: Sequence[Path]) -> bool | None:
    if has_own_filters(root, timeout):
        _log.debug("git_status_not_asked")
        return None
    top = root.resolve()
    inside = [path.resolve() for path in exclude if path.resolve().is_relative_to(top)]
    left_out = [
        f":(exclude,literal){path.relative_to(top).as_posix()}" for path in inside if path != top
    ]
    completed = run_read_only(
        root, "status", "--porcelain", "--ignore-submodules=dirty", "--", ".", *left_out,
        timeout=timeout,
    )  # fmt: skip
    if completed is None:
        return None
    if completed.returncode != 0:
        _log.debug("git_status_failed", returncode=completed.returncode)
        return None
    return bool(completed.stdout.strip())


def unfetched_submodules(root: Path) -> tuple[str, ...]:
    """Submodule paths named by ``.gitmodules`` whose directory is missing or empty.

    A scan never fetches submodules (CVE-2024-32002), so these are code the scan did not read;
    the report states them. The file is attacker-controlled: it is read with a size bound, at
    most ``MAX_SUBMODULES`` paths are kept and an absolute or ``..`` path is ignored.
    """
    text = _read_small(root / ".gitmodules", GITMODULES_MAX_BYTES)
    if text is None:
        return ()
    found: list[str] = []
    for match in _SUBMODULE_PATH.finditer(text):
        parts = [part for part in match.group(1).replace("\\", "/").split("/") if part != "."]
        if not parts or ".." in parts or match.group(1).startswith("/"):
            continue
        relative = "/".join(parts)
        directory = root.joinpath(*parts)
        try:
            empty = not directory.is_dir() or not any(directory.iterdir())
        except OSError:
            empty = True
        if empty and relative not in found:
            found.append(relative)
        if len(found) >= MAX_SUBMODULES:
            break
    return tuple(found)


def read_git_metadata(
    root: Path,
    *,
    check_dirty: bool = False,
    timeout: float = STATUS_TIMEOUT_SECONDS,
    exclude: Sequence[Path] = (),
) -> GitMetadata:
    """The commit, branch and (when ``check_dirty``) dirtiness of the repository at ``root``.

    A directory that is not a git repository, or a repository that cannot be read, gives
    all-``None`` metadata; this never raises. The remote URL is not read. ``exclude`` names
    directories whose content does not count as a change (the reports this tool writes).
    """
    git_dir = _git_dir(root)
    if git_dir is None:
        return GitMetadata()
    commit, branch = _commit_and_branch(git_dir)
    dirty = _is_dirty(root, timeout, exclude) if check_dirty else None
    return GitMetadata(commit=commit, branch=branch, dirty=dirty)
