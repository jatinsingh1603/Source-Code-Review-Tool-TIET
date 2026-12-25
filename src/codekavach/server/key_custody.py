"""Where the server's two root keys are kept, and whether they lie beside what they protect.

Owning epic: E32.

The vault passphrase opens the pseudonym vaults of every scan, and the server key opens the sealed
provider keys of every organisation. Without a setting the server makes both and writes them into
its data directory (mode 0600), so that it starts without preparation; a copy of that directory
then carries the keys with the data. An operator keeps them elsewhere with a variable of the key,
or with the same variable and ``_FILE`` for a file outside the data directory (a mounted secret).
``CODEKAVACH_SERVER_REQUIRE_EXTERNAL_KEYS=1`` makes the server refuse to start in any other case.
"""

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from codekavach.server.config import (
    REQUIRE_EXTERNAL_KEYS_ENV,
    VAULT_PASSPHRASE_ENV,
    ServerConfig,
)
from codekavach.server.db.secrets import SERVER_KEY_ENV, SealError, parse_server_key

VAULT_PASSPHRASE_FILE: Final = "vault.passphrase"  # noqa: S105 - a file name
SERVER_KEY_FILE: Final = "server.key"


class KeyCustodyError(ValueError):
    """A key cannot be read, or lies where the operator does not allow it; names no secret."""


@dataclass(frozen=True)
class KeyPlace:
    """Where one key comes from. ``repr`` never shows the key."""

    label: str
    variable: str
    generated: Path
    source: str  # "generated", "environment" or "file"
    beside_data: bool

    def value(self) -> str | None:
        """The key the operator gave, or ``None`` when the server keeps its own.

        Raises:
            KeyCustodyError: the named file cannot be read or is empty.
        """
        if self.source == "environment":
            return os.environ[self.variable]  # as it is: existing vaults were sealed with that
        if self.source != "file":
            return None
        variable = f"{self.variable}_FILE"
        try:
            text = Path(os.environ[variable].strip()).expanduser().read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            raise KeyCustodyError(
                f"{variable} names a file that cannot be read ({type(error).__name__})"
            ) from None
        if not text.strip():
            raise KeyCustodyError(f"{variable} names an empty file")
        return text.rstrip("\r\n")  # as the container's launcher reads it for the command line


def _place(config: ServerConfig, label: str, variable: str, name: str) -> KeyPlace:
    generated = config.data_dir / name
    named = os.environ.get(f"{variable}_FILE", "").strip()
    given = os.environ.get(variable, "").strip()
    source = "file" if named else "environment" if given else "generated"
    if source == "environment" and generated.is_file():
        # The container's launcher, and an earlier start in this process, pass on its content.
        try:
            same = generated.read_text(encoding="utf-8").strip() == given
        except (OSError, UnicodeDecodeError):
            same = False
        source = "generated" if same else source
    inside = bool(named) and Path(named).expanduser().resolve().is_relative_to(config.data_dir)
    # A generated file that is still there goes into every copy of the directory, used or not.
    beside = source == "generated" or inside or generated.is_file()
    return KeyPlace(label, variable, generated, source, beside)


def vault_passphrase(config: ServerConfig) -> KeyPlace:
    """Where the passphrase of the pseudonym vaults comes from."""
    return _place(config, "vault passphrase", VAULT_PASSPHRASE_ENV, VAULT_PASSPHRASE_FILE)


def server_key(config: ServerConfig) -> KeyPlace:
    """Where the key that seals provider keys comes from."""
    return _place(config, "server key", SERVER_KEY_ENV, SERVER_KEY_FILE)


def beside_data(config: ServerConfig) -> list[KeyPlace]:
    """The keys that a copy of the data directory carries with the data."""
    return [place for place in (vault_passphrase(config), server_key(config)) if place.beside_data]


def remedy(places: list[KeyPlace]) -> str:
    """What the operator does about ``places``."""
    files = " and ".join(place.generated.name for place in places)
    variables = " and ".join(f"{place.variable}_FILE" for place in places)
    return (
        f"move {files} out of the data directory and name the new place in {variables}; keep the "
        "content, or the existing vaults and saved provider keys no longer open"
    )


def check(config: ServerConfig) -> None:
    """Refuse a server whose operator requires keys outside the data directory and has none.

    Raises:
        KeyCustodyError: see above, or a named file is unusable.
    """
    vault_passphrase(config).value()
    if (key := server_key(config).value()) is not None:
        try:
            parse_server_key(key)
        except SealError as error:
            named = SERVER_KEY_ENV if os.environ.get(SERVER_KEY_ENV) == key else (
                f"the file of {SERVER_KEY_ENV}_FILE"
            )  # fmt: skip
            raise KeyCustodyError(f"{named} cannot be used: {error}") from None
    places = beside_data(config)
    if config.require_external_keys and places:
        names = " and the ".join(place.label for place in places)
        raise KeyCustodyError(
            f"{REQUIRE_EXTERNAL_KEYS_ENV} is set, but the {names} would be kept in the data "
            f"directory: {remedy(places)}"
        )
