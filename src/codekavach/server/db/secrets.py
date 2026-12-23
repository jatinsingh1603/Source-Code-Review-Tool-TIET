"""Sealed per-tenant secrets: AES-256-GCM under a per-tenant data key (E32-01).

Owning epic: E32.

Each tenant has its own random 256-bit data key. The data key is stored only wrapped (sealed) by
the server key, which never enters the database: it comes from ``CODEKAVACH_SERVER_KEY`` (64 hex
characters) or from ``data_dir/server.key`` (created on first use, mode 0600). A provider API key
saved through the server is sealed with its tenant's data key and bound to the tenant and provider
by the authenticated data, so a sealed value copied to another row or tenant does not open.

``describe`` never returns a secret, only whether one is stored and its fingerprint (the first 16
hex characters of its SHA-256).
"""

import hashlib
import os
import secrets as random
from collections.abc import Callable
from typing import Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select
from sqlalchemy.orm import Session

from codekavach.server.db.models import ProviderConfig, Tenant, utcnow

SERVER_KEY_ENV: Final = "CODEKAVACH_SERVER_KEY"
VERSION: Final = b"ck1"
NONCE_BYTES: Final = 12


class SealError(ValueError):
    """A sealed value did not open: wrong key, wrong binding or tampered bytes."""


def parse_server_key(value: str) -> bytes:
    """The 32-byte server key from its hex text.

    Raises:
        SealError: the text is not 64 hexadecimal characters.
    """
    try:
        key = bytes.fromhex(value.strip())
    except ValueError as exc:
        raise SealError("the server key must be 64 hexadecimal characters") from exc
    if len(key) != 32:
        raise SealError("the server key must be 64 hexadecimal characters")
    return key


def load_server_key(secret_file: Callable[[str], str] | None = None) -> bytes:
    """The server key from ``CODEKAVACH_SERVER_KEY``, else from the server's key file."""
    preset = os.environ.get(SERVER_KEY_ENV)
    if preset:
        return parse_server_key(preset)
    if secret_file is None:
        raise SealError(f"set {SERVER_KEY_ENV} or start the server once to create server.key")
    return parse_server_key(secret_file("server.key"))


def seal(key: bytes, plaintext: bytes, *, binding: str) -> bytes:
    """``plaintext`` encrypted with ``key``; ``binding`` must match to open it again."""
    nonce = random.token_bytes(NONCE_BYTES)
    return VERSION + nonce + AESGCM(key).encrypt(nonce, plaintext, binding.encode("utf-8"))


def open_sealed(key: bytes, sealed: bytes, *, binding: str) -> bytes:
    """The plaintext of a value made by ``seal``.

    Raises:
        SealError: the value was sealed with another key or binding, or was changed.
    """
    if not sealed.startswith(VERSION) or len(sealed) < len(VERSION) + NONCE_BYTES + 16:
        raise SealError("not a sealed value")
    nonce = sealed[len(VERSION) : len(VERSION) + NONCE_BYTES]
    try:
        return AESGCM(key).decrypt(nonce, sealed[len(VERSION) + NONCE_BYTES :], binding.encode())
    except InvalidTag as exc:
        raise SealError("the sealed value does not open with this key and binding") from exc


def tenant_data_key(session: Session, tenant: Tenant, server_key: bytes) -> bytes:
    """The tenant's data key, created and stored wrapped on first use."""
    binding = f"tenant-data-key:{tenant.id}"
    if tenant.data_key is None:
        data_key = AESGCM.generate_key(bit_length=256)
        tenant.data_key = seal(server_key, data_key, binding=binding)
        session.flush()
        return data_key
    return open_sealed(server_key, tenant.data_key, binding=binding)


def _binding(tenant_id: str, provider_id: str) -> str:
    return f"provider-key:{tenant_id}:{provider_id}"


def store_provider_key(
    session: Session,
    *,
    tenant: Tenant,
    provider_id: str,
    api_key: str,
    server_key: bytes,
    model: str | None = None,
) -> ProviderConfig:
    """Seal ``api_key`` for ``provider_id`` in ``tenant``, replacing an earlier one.

    ``model`` is the model its requests ask for unless a scan names another.
    """
    if not api_key.strip():
        raise ValueError("the API key is empty")
    data_key = tenant_data_key(session, tenant, server_key)
    sealed = seal(data_key, api_key.encode("utf-8"), binding=_binding(tenant.id, provider_id))
    row = session.scalars(
        select(ProviderConfig).where(
            ProviderConfig.tenant_id == tenant.id, ProviderConfig.provider_id == provider_id
        )
    ).first()
    if row is None:
        row = ProviderConfig(
            id=f"pcf_{random.token_hex(8)}",
            tenant_id=tenant.id,
            provider_id=provider_id,
            sealed_key=sealed,
            key_fingerprint=fingerprint(api_key),
            options={"model": model} if model else {},
        )
        session.add(row)
    else:
        row.sealed_key = sealed
        row.key_fingerprint = fingerprint(api_key)
        row.options = {"model": model} if model else {}
        row.updated_at = utcnow()
    session.flush()
    return row


def open_provider_key(
    session: Session, *, tenant: Tenant, provider_id: str, server_key: bytes
) -> str | None:
    """The API key stored for ``provider_id`` in ``tenant``, or ``None``."""
    row = session.scalars(
        select(ProviderConfig).where(
            ProviderConfig.tenant_id == tenant.id, ProviderConfig.provider_id == provider_id
        )
    ).first()
    if row is None or row.sealed_key is None:
        return None
    data_key = tenant_data_key(session, tenant, server_key)
    return open_sealed(data_key, row.sealed_key, binding=_binding(tenant.id, provider_id)).decode()


def fingerprint(api_key: str) -> str:
    """The first 16 hex characters of the key's SHA-256: enough to tell keys apart, not to use."""
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()[:16]


def describe(row: ProviderConfig) -> dict[str, object]:
    """What the API may show about a stored provider key: never the key itself."""
    return {
        "provider_id": row.provider_id,
        "key_stored": row.sealed_key is not None,
        "key_fingerprint": row.key_fingerprint,
        "model": (row.options or {}).get("model"),
        "updated_at": row.updated_at.isoformat(),
    }
