"""Status, key rotation and destruction of a project's vault, for the command line and the server.

Owning epic: E10. Invariant I3: metadata and counts leave this module, never a mapping, a key or a
passphrase.

``vault.lifecycle`` changes one vault. This module knows what belongs together: the egress ledger
in the same state directory is sealed under the same key source, so a rotation moves both, and
``vault.change`` makes sure that an interruption leaves neither behind. It lives beside the vault
package and not in it because the vault must not import the ledger.

The command line and the server load it by name at run time (contracts ``cli-no-direct-egress`` and
``vault-record-locality`` in ``.importlinter``).
"""

import json
import sqlite3
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final

from codekavach.config import Settings
from codekavach.core.models.enums import PlaceholderKind
from codekavach.privacy.egress.ledger import LedgerKeyChange, LedgerLockedError
from codekavach.privacy.vault import lifecycle
from codekavach.privacy.vault.change import ChangePendingError, VaultBusyError, in_use
from codekavach.privacy.vault.errors import KeySourceUnavailable, VaultError, VaultKeyError
from codekavach.privacy.vault.info import count_rows
from codekavach.privacy.vault.keys import (
    KEYRING_SERVICE,
    KeySource,
    KmsClient,
    ScryptParams,
    derive_passphrase_key,
    load_kms_source,
)
from codekavach.privacy.vault.salt import vault_path
from codekavach.privacy.vault.store import (
    CIPHER_NAME,
    VaultHeader,
    connect,
    read_header,
    unlock_data_key,
)

__all__ = [
    "ChangePendingError",
    "KeySourceUnavailable",
    "LedgerLockedError",
    "NewKeyUnavailableError",
    "SamePassphraseError",
    "VaultAdmin",
    "VaultBusyError",
    "VaultError",
    "VaultKeyError",
]

Prompt = Callable[[], str]
_TERMS: Final = "terms"


class SamePassphraseError(VaultError):
    """The new passphrase opens the vault already, so rotating to it would change nothing."""


class NewKeyUnavailableError(VaultError):
    """The key source to rotate to cannot supply a key here; the old key stays in use."""


@dataclass(frozen=True, slots=True)
class VaultMetadata:
    """What can be said about a vault without a key; ``exists`` is false when there is none."""

    exists: bool
    path: Path | None = None
    format_version: int | None = None
    cipher: str | None = None
    key_backend: str | None = None
    created_at: datetime | None = None
    rotated_at: datetime | None = None
    size_bytes: int | None = None
    entries: int | None = None
    scans: int | None = None
    key_service: str | None = None
    kdf: str | None = None
    kdf_params: Mapping[str, int] | None = None


@dataclass(frozen=True, slots=True)
class Rotated:
    """What a rotation did; ``previous_backend`` differs when the key moved to another source."""

    entries: int
    key_backend: str
    previous_backend: str
    rotated_at: datetime
    previous_rotated_at: datetime | None
    ledger_moved: bool


@dataclass(frozen=True, slots=True)
class Destroyed:
    """What a destruction removed, and what it cannot promise."""

    path: Path
    entries: int
    scans: int
    files: int
    keyring_entry_removed: bool
    caveats: tuple[str, ...]


def _moment(stamp: str | None) -> datetime | None:
    try:
        return None if stamp is None else datetime.fromisoformat(stamp)
    except ValueError:
        return None


class VaultAdmin:
    """The administrative interface of the vaults of one configuration.

    ``passphrase`` supplies the passphrase in use when the settings name none (a prompt). A key is
    never returned, and a ``VaultError`` never quotes one.
    """

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        env: Mapping[str, str] | None = None,
        passphrase: Prompt | None = None,
        kms: KmsClient | None = None,
    ) -> None:
        self._settings = settings
        self._env = env
        self._passphrase = passphrase
        self._kms = kms

    def __repr__(self) -> str:
        return "VaultAdmin(<configuration>)"

    def _header(self, state_dir: Path) -> VaultHeader:
        header = read_header(vault_path(state_dir))
        if header is None:
            raise VaultError("there is no vault in this state directory")
        return header

    def info(self, state_dir: Path) -> VaultMetadata:
        """Metadata from the header, the tables and the file; needs no key.

        Raises:
            VaultFormatError: the file is not a vault.
        """
        path = vault_path(state_dir)
        with in_use(path):
            header = read_header(path)
            if header is None:
                return VaultMetadata(False)
            records, scans, _ = count_rows(path)
            size = path.stat().st_size
        kdf = None if header.kdf is None else ScryptParams.from_json(json.loads(header.kdf))
        return VaultMetadata(
            exists=True,
            path=path,
            format_version=header.format_version,
            cipher=CIPHER_NAME,
            key_backend=header.key_source,
            created_at=_moment(header.created_at),
            rotated_at=_moment(header.rotated_at),
            size_bytes=size,
            entries=records,
            scans=scans,
            key_service=KEYRING_SERVICE if header.key_source == KeySource.KEYRING else None,
            kdf=None if kdf is None else "scrypt",
            kdf_params=None if kdf is None else {"n": kdf.n, "r": kdf.r, "p": kdf.p},
        )

    def needs_passphrase(self, state_dir: Path) -> bool:
        """Whether opening the vault takes a passphrase that the settings do not name."""
        named = self._settings is not None and self._settings.privacy.vault.passphrase is not None
        return not named and self._header(state_dir).key_source == KeySource.PASSPHRASE.value

    def counts(self, state_dir: Path) -> dict[str, int]:
        """Entries per kind, after opening the vault with its key; no record is decrypted.

        Raises:
            VaultError: the vault does not open.
        """
        path = vault_path(state_dir)
        with in_use(path):
            header = self._header(state_dir)
            self._unlock(header)
            connection = connect(path)
            try:
                rows = connection.execute("SELECT kind, COUNT(*) FROM records GROUP BY kind")
                found = {str(kind): int(count) for kind, count in rows}
            finally:
                connection.close()
        terms = found.pop(PlaceholderKind.TERM.value, 0)
        return {"identifiers": sum(found.values()), _TERMS: terms}

    def _unlock(self, header: VaultHeader) -> None:
        try:
            source = KeySource(header.key_source)
        except ValueError:
            raise VaultError("unknown vault key source") from None
        unlock_data_key(
            header,
            source=source,
            settings=self._settings,
            prompt=self._passphrase,
            env=self._env,
            kms=lambda: self._kms or load_kms_source(self._settings, self._env),
        )

    def rotate(
        self,
        state_dir: Path,
        *,
        new_backend: str | None = None,
        new_passphrase: Prompt | None = None,
    ) -> Rotated:
        """Encrypt every entry under a new data key, sealed under a new master key.

        The egress ledger beside the vault keeps its data key and gets the same new master key.
        ``new_passphrase`` is asked for a vault that will be under a passphrase. Without it the
        passphrase named in the settings is used again, with a new key derivation salt.

        Raises:
            VaultKeyError, KeySourceUnavailable: the vault does not open with the key in use.
            NewKeyUnavailableError: the new key source supplies no key.
            SamePassphraseError: ``new_passphrase`` gave the passphrase in use.
            LedgerLockedError: the ledger does not open, so its key cannot be moved.
            VaultBusyError: the vault is in use.
            ChangePendingError: the rotation is decided and the next use of the vault finishes it.
            VaultError: the vault is missing or not one. But for a pending change, every error
                leaves the old key opening both.
        """
        with in_use(vault_path(state_dir)):
            header = self._header(state_dir)
            self._unlock(header)
        target = new_backend or header.key_source
        given: list[str] = []

        def asked() -> str:
            if not given and new_passphrase is not None:
                given.append(new_passphrase())
                self._refuse_same(header, given[0])
            return given[0]

        beside = LedgerKeyChange.of(
            state_dir, settings=self._settings, prompt=self._passphrase, env=self._env
        )
        try:
            result = lifecycle.rotate_key(
                state_dir,
                new_backend=target,
                new_data_key=True,
                settings=self._settings,
                env=self._env,
                prompt=self._passphrase,
                new_prompt=asked if new_passphrase is not None else None,
                kms=self._kms,
                companions=(beside,),
            )
        except KeySourceUnavailable as error:  # the key in use was at hand a moment ago
            raise NewKeyUnavailableError(str(error)) from None
        rotated = datetime.fromisoformat(result.rotated_at)
        return Rotated(
            entries=result.records_reencrypted,
            key_backend=result.new_source,
            previous_backend=result.old_source,
            rotated_at=rotated,
            previous_rotated_at=_moment(header.rotated_at),
            ledger_moved=beside.moved,
        )

    @staticmethod
    def _refuse_same(header: VaultHeader, passphrase: str) -> None:
        if header.key_source != KeySource.PASSPHRASE.value or header.kdf is None:
            return
        params = ScryptParams.from_json(json.loads(header.kdf))
        try:
            unlock_data_key(
                header,
                source=KeySource.PASSPHRASE,
                master=derive_passphrase_key(passphrase, params),
            )
        except VaultKeyError:
            return
        raise SamePassphraseError("the new passphrase is the one in use")

    def destroy(self, state_dir: Path) -> Destroyed:
        """Make every entry unreadable, then delete the key and the files; needs no key.

        The caller has asked for confirmation. The ledger stays: it is the record of what was sent
        and holds pseudonyms only.

        Raises:
            VaultBusyError: the vault is in use; nothing was changed.
            ChangePendingError: it is decided, and the next use of the vault finishes it.
        """
        path = vault_path(state_dir)
        try:
            result = lifecycle.destroy(state_dir, confirm=lifecycle.confirmation_token(state_dir))
        except sqlite3.Error:
            raise VaultError("the vault file cannot be read") from None
        return Destroyed(
            path=path,
            entries=result.records_removed,
            scans=result.scans_removed,
            files=result.files_removed,
            keyring_entry_removed=result.key_entry_removed,
            caveats=result.caveats,
        )
