"""The protected-content store: what was registered, as keyed hashes and counts.

Owning epic: E25.

One JSON file, ``<state>/protected.json``, mode 0600, replaced atomically. An entry is the code
below one path (fingerprints per function, a keyed hash of each file's path) or the values of one
list (``codekavach.privacy.protect.values``). It holds the action, a label the operator chose, a
date and counts. No code, name, path or value is in it.

**Key.** ``ProtectKey`` is derived from the project salt in the vault, so the file alone says
nothing. On the server every scan has a vault of its own, so the secret comes from the
organisation's data key instead (``codekavach.server.protected``).

**Fail closed (I4).** The file carries an authentication code over everything in it. A file that
cannot be read, is not in this format, was changed, or was written under another key raises
``ProtectError``, and the scan then sends nothing. Only a file that does not exist is an empty
store: whoever may delete files in the state directory can also delete the vault.
"""

import hashlib
import hmac
import json
import re
import secrets
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import date
from enum import StrEnum
from pathlib import Path
from typing import Any, Final, Self

from codekavach.core.models.canonical import canonical_json
from codekavach.core.models.timeutil import utc_now
from codekavach.core.pipeline.salt import ScanSalt
from codekavach.core.store.layout import atomic_write_bytes
from codekavach.privacy.protect.errors import ProtectError, RegistrationError
from codekavach.privacy.protect.values import HashedValue

FILE_NAME: Final = "protected.json"
SCHEMA: Final = 1
MAX_BYTES: Final = 256 * 1024 * 1024
KEY_BYTES: Final = 32
_LABEL: Final = re.compile(r"^[\w][\w .:/+-]{0,63}$")
_ENTRY_ID: Final = re.compile(r"^prot_[0-9a-f]{12}$")
_ROOT_LABEL: Final = b"ck-protected-content-v1"


class ProtectAction(StrEnum):
    """What happens to a file that holds protected code."""

    BLOCK = "block"  # like privacy.never_send
    L4 = "l4"  # abstract facts only


class ProtectKey:
    """The key material of one store; it cannot be printed, logged or stored by accident."""

    __slots__ = ("_value",)
    __ck_never_persist__ = True

    def __init__(self, value: bytes) -> None:
        if len(value) != KEY_BYTES:
            raise ValueError(f"a protection key has {KEY_BYTES} bytes")
        self._value = value

    @classmethod
    def from_salt(cls, salt: ScanSalt) -> Self:
        """The key of a store, from the secret that belongs to its project."""
        return cls(hmac.new(salt.reveal(), _ROOT_LABEL, hashlib.sha256).digest())

    def part(self, purpose: str) -> bytes:
        """The sub-key for one purpose."""
        return hmac.new(self._value, purpose.encode("ascii"), hashlib.sha256).digest()

    def __repr__(self) -> str:
        return "ProtectKey(<redacted>)"

    __str__ = __repr__

    def __reduce__(self) -> Any:
        raise TypeError("a protection key is not serialised")


@dataclass(frozen=True, slots=True, repr=False)
class CodePrint:
    """One protected function: how long it is and its fingerprints."""

    tokens: int
    prints: frozenset[bytes]


@dataclass(frozen=True, slots=True, repr=False)
class Entry:
    """One registration."""

    id: str
    label: str
    action: ProtectAction
    created: str
    code: tuple[CodePrint, ...] = ()
    paths: frozenset[bytes] = frozenset()  # keyed hashes of the registered files' paths
    values: tuple[HashedValue, ...] = ()
    too_small: int = 0  # functions with too little structure to be recognised elsewhere

    @property
    def kind(self) -> str:
        """``values`` or ``code``."""
        return "values" if self.values else "code"

    def summary(self) -> dict[str, Any]:
        """What a listing shows: the label, the action and counts."""
        return {
            "id": self.id,
            "kind": self.kind,
            "label": self.label,
            "action": self.action.value,
            "created": self.created,
            "files": len(self.paths),
            "functions": len(self.code),
            "too_small": self.too_small,
            "values": len(self.values),
        }

    def __repr__(self) -> str:
        return f"Entry({self.id}, {self.kind})"


def check_label(label: str) -> str:
    """``label``, or ``RegistrationError`` when it is empty, long or holds odd characters."""
    if not _LABEL.fullmatch(label):
        raise RegistrationError(
            "a label has 1 to 64 letters, digits, spaces and the characters _ . : / + -"
        )
    return label


def new_entry(label: str, action: ProtectAction, **parts: Any) -> Entry:
    """An entry with a fresh id and today's date."""
    return Entry(
        id=f"prot_{secrets.token_hex(6)}",
        label=check_label(label),
        action=action,
        created=utc_now().date().isoformat(),
        **parts,
    )


def path_hash(key: ProtectKey, path: str) -> bytes:
    """The keyed hash under which the store knows a project path."""
    return hmac.new(key.part("path"), path.encode("utf-8"), hashlib.sha256).digest()[:16]


@dataclass(frozen=True, slots=True, repr=False)
class ProtectStore:
    """The entries of one store. It is immutable: a change gives a new store to ``save``."""

    entries: tuple[Entry, ...] = field(default=())

    def __repr__(self) -> str:
        return f"ProtectStore({len(self.entries)} entries)"

    @property
    def has_code(self) -> bool:
        """Whether any code is registered."""
        return any(entry.kind == "code" for entry in self.entries)

    @property
    def values(self) -> tuple[HashedValue, ...]:
        """Every registered value."""
        return tuple(value for entry in self.entries for value in entry.values)

    def adding(self, entry: Entry) -> "ProtectStore":
        """This store with ``entry``."""
        return replace(self, entries=(*self.entries, entry))

    def without(self, entry_id: str) -> "ProtectStore":
        """This store without ``entry_id`` (``KeyError`` when there is no such entry)."""
        kept = tuple(entry for entry in self.entries if entry.id != entry_id)
        if len(kept) == len(self.entries):
            raise KeyError(entry_id)
        return replace(self, entries=kept)

    def dumps(self, key: ProtectKey) -> bytes:
        """The store as it is written, authenticated under ``key``."""
        body = {"schema": SCHEMA, "entries": [_dump(entry) for entry in self.entries]}
        return json.dumps({**body, "mac": _mac(key, body)}, indent=1).encode("utf-8")

    def save(self, path: Path, key: ProtectKey) -> None:
        """Write the store to ``path`` under ``key``, replacing it atomically."""
        atomic_write_bytes(path, self.dumps(key))

    @classmethod
    def load(cls, path: Path, key: ProtectKey) -> "ProtectStore":
        """The store at ``path``; an empty one when there is no such file.

        Raises:
            ProtectError: the file cannot be read, was changed, or belongs to another key.
        """
        if not present(path):
            return cls()
        try:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
                raise ProtectError("the protected-content store is not a plain file")
            raw = path.read_bytes()
        except OSError:
            raise ProtectError("the protected-content store cannot be read") from None
        return cls.loads(raw, key)

    @classmethod
    def loads(cls, raw: bytes, key: ProtectKey) -> "ProtectStore":
        """The store that ``dumps`` wrote.

        Raises:
            ProtectError: it is not one, was changed, or belongs to another key.
        """
        try:
            document = json.loads(raw)
            mac = document.pop("mac")
            if document["schema"] != SCHEMA:
                raise ProtectError("the protected-content store has an unknown format")
            genuine = hmac.compare_digest(str(mac), _mac(key, document))
        except ProtectError:
            raise
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            raise ProtectError("the protected-content store cannot be read") from None
        if not genuine:
            raise ProtectError(
                "the protected-content store was changed, or was written with another vault"
            )
        try:
            return cls(tuple(_entry(item) for item in document["entries"]))
        except (ValueError, KeyError, TypeError, AttributeError):
            raise ProtectError("the protected-content store cannot be read") from None


def present(path: Path) -> bool:
    """Whether there is anything at ``path``, a broken link included."""
    try:
        path.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        return True  # it is there and cannot be looked at: loading it fails closed
    return True


def _mac(key: ProtectKey, body: Mapping[str, Any]) -> str:
    return hmac.new(key.part("mac"), canonical_json(dict(body)), hashlib.sha256).hexdigest()


def _hexes(values: Iterable[bytes]) -> list[str]:
    return sorted(value.hex() for value in values)


def _dump(entry: Entry) -> dict[str, Any]:
    return {
        "id": entry.id,
        "label": entry.label,
        "action": entry.action.value,
        "created": entry.created,
        "too_small": entry.too_small,
        "paths": _hexes(entry.paths),
        "code": [{"tokens": each.tokens, "prints": _hexes(each.prints)} for each in entry.code],
        "values": [
            {"digest": v.digest.hex(), "length": v.length, "bucket": v.bucket.hex()}
            for v in entry.values
        ],
    }


def _entry(item: Mapping[str, Any]) -> Entry:
    if not _ENTRY_ID.fullmatch(item["id"]):
        raise ValueError("entry id")
    return Entry(
        id=item["id"],
        label=check_label(item["label"]),
        action=ProtectAction(item["action"]),
        created=date.fromisoformat(item["created"]).isoformat(),
        too_small=int(item["too_small"]),
        paths=frozenset(bytes.fromhex(value) for value in item["paths"]),
        code=tuple(
            CodePrint(int(c["tokens"]), frozenset(bytes.fromhex(v) for v in c["prints"]))
            for c in item["code"]
        ),
        values=tuple(
            HashedValue(bytes.fromhex(v["digest"]), int(v["length"]), bytes.fromhex(v["bucket"]))
            for v in item["values"]
        ),
    )
