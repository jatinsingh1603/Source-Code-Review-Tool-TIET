"""A process that changes a vault and is killed on the way; run by the vault tests, not a test.

Usage: ``python -m tests.support.vault_change <state dir> <keyring file> <action> <target> <step>``.
``action`` is ``rotate``, ``destroy`` or ``settle``; ``target`` a key source; at ``step`` (see
``change.reached``) the process ends at once with status 9, without running any handler, as a power
cut or ``kill -9`` would end it. The keyring is a file, so that it outlives the process.
"""

import importlib
import json
import os
import sys
from pathlib import Path
from typing import Any

from codekavach.config import Settings
from codekavach.privacy.vault import change
from codekavach.privacy.vault.salt import vault_path
from codekavach.privacy.vault_admin import VaultAdmin

KILLED = 9
OLD = "the first passphrase"
NEW = "the second passphrase"
ENV = {"CK_TEST_OLD": OLD, "CK_TEST_NEW": NEW}


def settings(source: str, name: str = "CK_TEST_OLD") -> Settings:
    """The configuration of a project whose vault key comes from ``source``."""
    vault: dict[str, Any] = {"key_source": source}
    if source == "passphrase":
        vault["passphrase"] = f"env:{name}"
    return Settings.model_validate({"privacy": {"vault": vault}})


def use_keyring_file(path: Path) -> None:
    """Make ``path`` the keyring of this process."""
    backend = importlib.import_module("keyring.backend")
    errors = importlib.import_module("keyring.errors")

    class FileKeyring(backend.KeyringBackend):  # type: ignore[misc,name-defined]
        priority = 1

        def get_password(self, service: str, username: str) -> str | None:
            return entries(path).get(f"{service}/{username}")

        def set_password(self, service: str, username: str, password: str) -> None:
            path.write_text(json.dumps(entries(path) | {f"{service}/{username}": password}))

        def delete_password(self, service: str, username: str) -> None:
            kept = entries(path)
            if kept.pop(f"{service}/{username}", None) is None:
                raise errors.PasswordDeleteError(username)
            path.write_text(json.dumps(kept))

    importlib.import_module("keyring").set_keyring(FileKeyring())


def entries(path: Path) -> dict[str, str]:
    """What the keyring file holds."""
    return dict(json.loads(path.read_text())) if path.exists() else {}


def main(state: str, keyring: str, action: str, target: str, stop_at: str) -> None:
    def reached(step: str) -> None:
        if step == stop_at:
            os._exit(KILLED)

    change.reached = reached
    use_keyring_file(Path(keyring))
    admin = VaultAdmin(settings("passphrase"), env=ENV)
    if action == "rotate":
        new = (lambda: NEW) if target == "passphrase" else None
        admin.rotate(Path(state), new_backend=target, new_passphrase=new)
    elif action == "destroy":
        admin.destroy(Path(state))
    else:
        change.settle(vault_path(Path(state)))


if __name__ == "__main__":
    main(*sys.argv[1:])
