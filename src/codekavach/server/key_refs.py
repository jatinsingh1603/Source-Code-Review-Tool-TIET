"""Which secret references an administrator may name through the API.

Owning epic: E32.

A reference (``env:``, ``file:`` or ``keyring:``) stored as a provider's key is resolved by the
server and sent to that provider as its API key. Accepting any reference would let whoever may
change the settings send another secret (the vault passphrase, the server key, a sign-in client
secret, any readable file) to an outside endpoint. So a provider key may name only:

* the variables documented for that provider (``CODEKAVACH_AGENTROUTER_API_KEY`` for
  ``agentrouter``, ``OPENAI_API_KEY`` for ``openai``), or the file its ``<VARIABLE>_FILE`` names;
* what the operator listed in ``CODEKAVACH_SERVER_PROVIDER_KEY_REFS`` for any provider: whole
  references, or a directory of secret files written ``file:/run/secrets/``.

A tenant's ``vault_key_ref`` may name only what ``CODEKAVACH_SERVER_VAULT_KEY_REFS`` lists, and a
reference on that list is never a provider key. The server's own secrets and everything in its
data directory are refused even when a list names them.
"""

import os
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Final

from codekavach.config.keys import DEFAULT_KEY_ENV, ParsedSecretRef, parse_secret_ref

if TYPE_CHECKING:
    from codekavach.server.config import ServerConfig

PROVIDER_KEY_REFS_ENV: Final = "CODEKAVACH_SERVER_PROVIDER_KEY_REFS"
VAULT_KEY_REFS_ENV: Final = "CODEKAVACH_SERVER_VAULT_KEY_REFS"
SERVER_SECRET_PREFIX: Final = "CODEKAVACH_SERVER_"  # noqa: S105 - a variable prefix
SERVER_SECRET_VARIABLES: Final = frozenset(
    {
        "CODEKAVACH_ADMIN_PASSWORD",
        "CODEKAVACH_VAULT_PASSPHRASE",
        "CODEKAVACH_SERVER_VAULT_PASSPHRASE",
        "CODEKAVACH_SERVER_KEY",
        "CODEKAVACH_GOOGLE_CLIENT_SECRET",
        "CODEKAVACH_OIDC_CLIENT_SECRET",
    }
)
OPERATOR_REF: Final = "set by the operator"
# The service under which the vault keeps its key in the operating system's keyring.
VAULT_KEYRING_SERVICE: Final = "codekavach-vault"


class KeyRefNotAllowedError(ValueError):
    """A well-formed reference that the server does not allow; the message names no path."""


def refs_from_env(name: str, environ: Mapping[str, str] | None = None) -> tuple[str, ...]:
    """The comma-separated references of the variable ``name``.

    Raises:
        ValueError: an entry is not a reference, so that a typing error stops the server at start
            and is not found out when a scan fails.
    """
    env = os.environ if environ is None else environ
    entries = tuple(item.strip() for item in env.get(name, "").split(",") if item.strip())
    for entry in entries:
        try:
            parse_secret_ref(entry)
        except ValueError as error:
            raise ValueError(f"{name}: {error}") from None
    return entries


def _file(parsed: ParsedSecretRef) -> Path:
    return Path(parsed.locator).expanduser().resolve()


def _server_secret(parsed: ParsedSecretRef, config: "ServerConfig") -> bool:
    """Whether the reference names one of the server's own secrets, however it is spelt."""
    if parsed.scheme == "env":
        name = parsed.locator.upper()  # Windows variable names have no case
        base = name.removesuffix("_FILE")
        return name.startswith(SERVER_SECRET_PREFIX) or base in SERVER_SECRET_VARIABLES
    if parsed.scheme == "memory":  # a value held for one running scan is nobody's to name
        return True
    if parsed.scheme == "keyring":
        return parsed.service == VAULT_KEYRING_SERVICE
    path = _file(parsed)
    if path.is_relative_to(config.data_dir):
        return True
    named = (os.environ.get(f"{variable}_FILE", "") for variable in SERVER_SECRET_VARIABLES)
    return any(path == Path(item.strip()).expanduser().resolve() for item in named if item.strip())


def _listed(parsed: ParsedSecretRef, allowed: Iterable[str]) -> bool:
    for entry in allowed:
        listed = parse_secret_ref(entry)
        if listed.scheme != parsed.scheme:
            continue
        if parsed.scheme != "file":
            if listed == parsed:
                return True
            continue
        root = _file(listed)
        if entry.endswith(("/", "\\")):
            # Resolved on both sides, so neither ".." nor a link leads out of the directory.
            if _file(parsed) != root and _file(parsed).is_relative_to(root):
                return True
        elif _file(parsed) == root:
            return True
    return False


def documented_refs(provider_id: str) -> tuple[str, ...]:
    """The references documented for a provider preset: its key variables and ``*_FILE`` files."""
    from codekavach.config.models.llm import PRESETS  # noqa: PLC0415

    preset = PRESETS.get(provider_id)
    if preset is None:
        return ()
    names = list(DEFAULT_KEY_ENV.get(str(preset.kind.value), ()))
    if preset.api_key is not None and preset.api_key.startswith("env:"):
        # A gateway's own variable replaces its wire format's: OPENAI_API_KEY is a secret of the
        # OpenAI account and must not reach another vendor that speaks the same protocol.
        names = [preset.api_key.removeprefix("env:")]
    refs = [f"env:{name}" for name in names]
    refs += [f"file:{path}" for name in names if (path := os.environ.get(f"{name}_FILE", ""))]
    return tuple(refs)


def public_ref(reference: str) -> str:
    """``reference`` as anyone may read it: a documented variable, else only that one is set.

    A file path, a keyring entry or a variable the operator chose tells where the server keeps a
    secret, and that is the operator's to know.
    """
    from codekavach.config.models.llm import PRESETS  # noqa: PLC0415

    documented = {f"env:{name}" for names in DEFAULT_KEY_ENV.values() for name in names}
    documented |= {
        preset.api_key
        for preset in PRESETS.values()
        if preset.api_key is not None and preset.api_key.startswith("env:")
    }
    return reference if reference in documented else OPERATOR_REF


def check_provider_key_ref(reference: str, provider_id: str, config: "ServerConfig") -> None:
    """Refuse ``reference`` as the key of ``provider_id`` unless the server allows it.

    Raises:
        KeyRefNotAllowedError: the reference is not allowed for this provider.
        ValueError: ``reference`` is not a secret reference.
    """
    parsed = parse_secret_ref(reference)
    allowed = (*documented_refs(provider_id), *config.provider_key_refs)
    if (
        _server_secret(parsed, config)
        or _listed(parsed, config.vault_key_refs)
        or not _listed(parsed, allowed)
    ):
        documented = (ref for ref in documented_refs(provider_id) if ref.startswith("env:"))
        own = ", ".join(documented) or "none"
        raise KeyRefNotAllowedError(
            f"this key reference is not allowed for the provider {provider_id} (documented: "
            f"{own}); the operator lists further references in {PROVIDER_KEY_REFS_ENV}"
        )


def check_vault_key_ref(reference: str, config: "ServerConfig") -> None:
    """Refuse ``reference`` as a tenant's vault key unless the operator listed it.

    Raises:
        KeyRefNotAllowedError: the reference is not on the operator's list.
        ValueError: ``reference`` is not a secret reference.
    """
    parsed = parse_secret_ref(reference)
    if _server_secret(parsed, config) or not _listed(parsed, config.vault_key_refs):
        raise KeyRefNotAllowedError(
            "this vault key reference is not allowed; the operator lists the allowed references "
            f"in {VAULT_KEY_REFS_ENV}"
        )
