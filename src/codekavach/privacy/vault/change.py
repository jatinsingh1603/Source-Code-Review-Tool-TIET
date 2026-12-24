"""Changes to a vault that survive an interruption: who may make one, and how it is finished.

Owning epic: E10. Invariant I3: nothing here reads a mapping, and the journal holds no key.

A rotation touches several stores: the vault file, the header of the egress ledger beside it (its
payloads are sealed under the same key source) and the keyring. No file system replaces two files
at once, so a rotation is written down first, in ``vault.db.change`` beside the vault:

1. ``preparing``: the keyring entries about to be made are named, then the new key is stored and
   finished copies are written beside the originals. Nothing in use has changed. Interrupted here,
   the copies and the new entries are removed and everything opens with the old key.
2. ``committed``: both copies are complete and on disk. Interrupted from here on, the copies are
   renamed into place and the old keyring entries are removed. No key is needed for that, so it
   happens at the next use of the vault or the ledger, whoever makes it.

``destroying`` is the same for a destruction: once it is written, the next use finishes it. There
is thus no moment at which the vault needs one key and the ledger another for longer than it takes
to open either of them.

**Who may make a change.** An open ``Vault`` holds a shared lock on ``vault.db.lock`` until it is
closed, and a change needs the lock alone, so neither a rotation nor a destruction can pull the
vault away from a scan that has it open. The operating system releases the lock of a process that
died. A file system without locks, and Windows (which has no shared lock in the standard library),
are left with the write lock of SQLite and with the check ``Vault`` makes before each write.
"""

import contextlib
import importlib
import json
import os
import re
import sqlite3
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from codekavach.core.log import get_logger
from codekavach.core.store.layout import FILE_MODE, atomic_write_bytes
from codekavach.privacy.vault.errors import VaultError
from codekavach.privacy.vault.keys import forget_master_key

_LOG = get_logger("codekavach.privacy.vault")
VAULT_DIR_NAME: Final = "vault"
VAULT_FILE_NAME: Final = "vault.db"
JOURNAL_SUFFIX: Final = ".change"
LOCK_SUFFIX: Final = ".lock"
COPY_SUFFIX: Final = ".rotating"
LOCK_SECONDS: Final = 30.0
ALONE_SECONDS: Final = 1.0  # a status request holds the vault for a moment, a scan for minutes
_POLL_SECONDS: Final = 0.02
_WINDOWS: Final = os.name == "nt"
_ACCOUNT: Final = re.compile(r"^(vault|ledger)-[0-9a-f]{16}$")
_VAULT_ID: Final = re.compile(r"^[0-9a-f]{16}$")

type ChangeState = Literal["preparing", "committed", "destroying"]
type Account = tuple[str, str]
"""A stored master key: the name of its key source and its account there."""
type Seal = Callable[[bytes, str], tuple[bytes, str | None]]
"""``(data key, account) -> (data key sealed under the new master key, scrypt record)``."""


class VaultBusyError(VaultError):
    """Something else is using the vault; nothing was changed."""


class ChangePendingError(VaultError):
    """The change is decided and not finished yet; the next use of the vault finishes it."""


@dataclass(frozen=True, slots=True)
class Change:
    """What the journal says. ``fresh`` accounts belong to the new state, ``retired`` to the old."""

    state: ChangeState
    vault_id: str
    fresh: tuple[Account, ...] = ()
    retired: tuple[Account, ...] = ()

    def to_json(self) -> bytes:
        """The journal's text; account names and states, no key."""
        document = {
            "v": 1,
            "state": self.state,
            "vault_id": self.vault_id,
            "fresh": [list(item) for item in self.fresh],
            "retired": [list(item) for item in self.retired],
        }
        return json.dumps(document, sort_keys=True).encode("ascii")

    @classmethod
    def from_json(cls, raw: bytes) -> "Change":
        """Read a journal.

        Raises:
            ValueError: it is not one. Only accounts of this package's shape are accepted, so a
                planted journal cannot name another program's keyring entry.
        """
        data = json.loads(raw)
        if not isinstance(data, dict) or data.get("v") != 1:
            raise ValueError("not a journal")
        state, vault_id = data.get("state"), str(data.get("vault_id"))
        if state not in {"preparing", "committed", "destroying"}:
            raise ValueError("unknown state")
        if not _VAULT_ID.fullmatch(vault_id):
            raise ValueError("bad vault id")
        return cls(
            state, vault_id, _accounts(data.get("fresh", [])), _accounts(data.get("retired", []))
        )


def _accounts(value: object) -> tuple[Account, ...]:
    if not isinstance(value, list):
        raise ValueError("not a list of accounts")
    found: list[Account] = []
    for item in value:
        if not (isinstance(item, list) and len(item) == 2 and _ACCOUNT.fullmatch(str(item[1]))):
            raise ValueError("bad account")
        found.append((str(item[0]), str(item[1])))
    return tuple(found)


def reached(step: str) -> None:
    """Called at every point where an interruption is tested; the tests replace it."""


# --- the lock ---------------------------------------------------------------------------------


def _try_lock(descriptor: int, *, shared: bool) -> bool:
    """Take the lock at once; ``False`` when somebody else has it.

    Raises:
        OSError: this file system has no locks.
    """
    if _WINDOWS:
        if shared:
            raise OSError("no shared locks here")
        msvcrt = importlib.import_module("msvcrt")
        os.lseek(descriptor, 0, os.SEEK_SET)
        try:
            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
        except PermissionError:
            return False
        return True
    fcntl = importlib.import_module("fcntl")
    mode = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
    try:
        fcntl.flock(descriptor, mode | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


class Hold:
    """A lock on the vault at ``path`` that ends with ``release`` or with the process."""

    __slots__ = ("_descriptor",)

    def __init__(self, path: Path, *, shared: bool, wait: float = LOCK_SECONDS) -> None:
        self._descriptor: int | None = None
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        try:
            self._descriptor = os.open(path.with_name(path.name + LOCK_SUFFIX), flags, FILE_MODE)
        except OSError:  # nothing to lock with: no directory yet, or a read-only one
            return
        deadline = time.monotonic() + wait
        try:
            while not _try_lock(self._descriptor, shared=shared):
                if time.monotonic() >= deadline:
                    self.release()
                    raise VaultBusyError("the vault is in use; stop the scan and try again")
                time.sleep(_POLL_SECONDS)
        except OSError:
            _LOG.debug("vault_lock_unsupported")
            self.release()

    def release(self) -> None:
        """Give the lock back; again is harmless."""
        descriptor, self._descriptor = self._descriptor, None
        if descriptor is not None:
            with contextlib.suppress(OSError):
                os.close(descriptor)

    def __del__(self) -> None:
        self.release()


def use(path: Path) -> Hold:
    """Hold the vault at ``path`` against a change, after finishing one that was interrupted.

    Raises:
        VaultError: a change is under way, or an interrupted one cannot be finished here.
    """
    while True:
        settle(path)
        hold = Hold(path, shared=True)
        if not journal_path(path).exists():
            return hold
        hold.release()  # a change began between the two lines above


@contextlib.contextmanager
def in_use(path: Path) -> Iterator[None]:
    """Keep the vault at ``path`` from being rotated or destroyed for the length of the block."""
    hold = use(path)
    try:
        yield
    finally:
        hold.release()


@contextlib.contextmanager
def alone(path: Path, *, wait: float = ALONE_SECONDS) -> Iterator[None]:
    """Have the vault at ``path`` to oneself.

    Raises:
        VaultBusyError: something has it open and did not close it within ``wait`` seconds.
    """
    hold = Hold(path, shared=False, wait=wait)
    try:
        yield
    finally:
        hold.release()


# --- the files --------------------------------------------------------------------------------


def journal_path(path: Path) -> Path:
    """The journal of the vault at ``path``."""
    return path.with_name(path.name + JOURNAL_SUFFIX)


def copy_path(original: Path) -> Path:
    """Where the next version of ``original`` is prepared."""
    return original.with_name(original.name + COPY_SUFFIX)


def ledger_header(path: Path) -> Path:
    """The header of the egress ledger in the state directory of the vault at ``path``."""
    return path.parent.parent / "ledger" / "header.json"


def sidecars(path: Path) -> list[Path]:
    """The files SQLite may keep beside a database."""
    return [path.with_name(path.name + suffix) for suffix in ("-wal", "-shm", "-journal")]


def fsync_file(path: Path) -> None:
    """Flush a file's content."""
    descriptor = os.open(path, os.O_RDWR | getattr(os, "O_BINARY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def fsync_directory(directory: Path) -> None:
    """Flush the entries of a directory; a platform that cannot open one skips it."""
    try:
        descriptor = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        with contextlib.suppress(OSError):
            os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write_change(path: Path, change: Change) -> None:
    """Put ``change`` in the journal; it is on disk when this returns."""
    journal = journal_path(path)
    atomic_write_bytes(journal, change.to_json())
    fsync_directory(journal.parent)


def read_change(path: Path) -> Change | None:
    """The unfinished change of the vault at ``path``.

    Raises:
        VaultError: there is a journal and it cannot be read. Nothing is guessed from it.
    """
    try:
        raw = journal_path(path).read_bytes()
    except FileNotFoundError:
        return None
    except OSError:
        raise VaultError("the journal of an unfinished vault change cannot be read") from None
    try:
        return Change.from_json(raw)
    except ValueError:
        raise VaultError("the journal of an unfinished vault change is not valid") from None


def forget(accounts: Iterable[Account]) -> bool:
    """Remove stored master keys; whether at least one entry was removed."""
    removed = False
    for source, account in accounts:
        removed = forget_master_key(source, account) or removed
    return removed


def shred(path: Path) -> None:
    """Overwrite the sealed data key and the sealed salt, so no record opens again."""
    if not path.is_file():
        return
    connection = sqlite3.connect(path, timeout=LOCK_SECONDS, isolation_level=None)
    try:
        connection.execute("PRAGMA secure_delete = ON")
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            "UPDATE header SET wrapped_key = randomblob(length(wrapped_key)), "
            "salt_ciphertext = CASE WHEN salt_ciphertext IS NULL THEN NULL "
            "ELSE randomblob(length(salt_ciphertext)) END WHERE id = 1"
        )
        connection.execute("COMMIT")
        connection.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    finally:
        connection.close()
    fsync_file(path)


def remove(paths: Iterable[Path]) -> int:
    """Delete files; how many were there.

    Raises:
        OSError: one could not be deleted.
    """
    count = 0
    for path in paths:
        try:
            path.unlink()
        except FileNotFoundError:
            continue
        count += 1
    return count


def discard_copies(path: Path) -> None:
    """Remove the prepared copies of the vault and of the ledger's header."""
    copy = copy_path(path)
    with contextlib.suppress(sqlite3.Error, OSError):
        shred(copy)  # its data key is sealed under a key that somebody may have written down
    remove((*sidecars(copy), copy, copy_path(ledger_header(path))))


def _vault_id(path: Path) -> str | None:
    if not path.is_file():
        return None
    connection = sqlite3.connect(path, timeout=LOCK_SECONDS)
    try:
        row = connection.execute("SELECT vault_id FROM header WHERE id = 1").fetchone()
    except sqlite3.Error:
        return None
    finally:
        connection.close()
    return None if row is None else str(row[0])


# --- finishing --------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Finished:
    """What finishing a change did."""

    state: ChangeState
    keys_removed: bool = False
    files_removed: int = 0


def finish(path: Path) -> Finished | None:
    """Bring the change in the journal to its end; ``None`` when there is none.

    The caller has the vault to itself (``alone``). Every step may be repeated, so an interruption
    in here is finished by the next call.
    """
    change = read_change(path)
    if change is None:
        return None
    if change.state == "preparing":
        done = _undo(path, change)
    elif change.state == "committed":
        done = _complete(path, change)
    else:
        done = _destroy(path, change)
    reached("before-clear")
    remove((journal_path(path),))
    fsync_directory(path.parent)
    _LOG.info("vault_change_finished", state=change.state)
    return done


def _undo(path: Path, change: Change) -> Finished:
    discard_copies(path)
    reached("undo-copies")
    return Finished("preparing", forget(change.fresh))


def _complete(path: Path, change: Change) -> Finished:
    header = ledger_header(path)
    for original, step in ((path, "vault-replaced"), (header, "ledger-replaced")):
        copy = copy_path(original)
        if copy.exists():
            if original == path:
                remove(sidecars(path))  # of the old file, whose log is empty
            copy.replace(original)
            fsync_directory(original.parent)
        reached(step)
    removed = forget(change.retired)
    reached("keys-retired")
    return Finished("committed", removed)


def _destroy(path: Path, change: Change) -> Finished:
    found = _vault_id(path)
    if found is not None and found != change.vault_id:
        # Another vault took its place (a restored backup): it is not the one that was given up.
        return Finished("destroying", forget(change.retired))
    try:
        shred(path)
    except sqlite3.DatabaseError as error:
        if "locked" in str(error) or "busy" in str(error):
            raise VaultBusyError("the vault is in use; stop the scan and try again") from None
        _LOG.warning("vault_shred_failed", error_type=type(error).__name__)  # not a vault: delete
    reached("shredded")
    removed = forget(change.retired)
    reached("key-forgotten")
    copy = copy_path(path)
    files = remove((*sidecars(copy), copy, *sidecars(path), path))
    fsync_directory(path.parent)
    reached("files-removed")
    return Finished("destroying", removed, files)


def settle(path: Path) -> None:
    """Finish a change that was interrupted, before the vault or its ledger is used.

    Raises:
        VaultError: there is one and it cannot be finished here (another process is at it, or a
            file cannot be written); nothing may be read as if it had not happened.
    """
    if not journal_path(path).exists():
        return
    with alone(path, wait=LOCK_SECONDS):
        try:
            finish(path)
        except (OSError, sqlite3.Error):
            raise ChangePendingError(
                "a change of the vault was interrupted and cannot be finished here; "
                "check that the state directory can be written"
            ) from None


def settle_state(state_dir: Path) -> None:
    """``settle`` for the vault of a state directory, for what is kept beside it."""
    settle(state_dir / VAULT_DIR_NAME / VAULT_FILE_NAME)
