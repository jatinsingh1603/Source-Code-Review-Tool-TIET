"""Ed25519 signatures of the integrity manifest and of the privacy attestation.

Owning epic: E31 (E31-04).

Both are JSON documents. ``sign`` adds a ``signature`` member with the algorithm, the public key,
its id and the signature over the canonical JSON of every other member (keys sorted, no spaces,
other characters than ASCII escaped). One signed manifest therefore covers every report file,
because it lists their hashes.

A signature proves that a holder of the private key wrote the document and that nothing in it
changed since. It says who that was only when the reader has the public key from the signer by
another route: the key inside the document could be anybody's, so ``check`` keeps ``confirmed``
(made with the key the reader brought) apart from ``consistent`` (made with the key it names).

The private key is read through the secret reference ``reporting.integrity.signing_key_ref`` and
is not logged. A server without one makes its own (``new_private_key``).
"""

import base64
import binascii
import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, Literal

from codekavach.config.errors import ConfigError
from codekavach.config.keys import resolve_secret

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
    )

    from codekavach.config import Settings

ALGORITHM: Final = "ed25519"
MEMBER: Final = "signature"
COVERS: Final = "canonical JSON of this document without its signature member"
_KEY_BYTES: Final = 32
_SIGNATURE_BYTES: Final = 64
MAX_KEY_FILE_BYTES: Final = 16 * 1024

type SignatureState = Literal["confirmed", "consistent", "unsigned", "other_key", "invalid"]
"""``confirmed``: made with the key the reader brought. ``consistent``: made with the key the
document names, which nobody vouched for. ``unsigned``: there is no signature. ``other_key``: valid,
but not made with the reader's key. ``invalid``: changed after signing, or not a signature."""


class SigningKeyError(Exception):
    """A signing or public key cannot be used; the message never holds key material."""


def key_id(raw_public_key: bytes) -> str:
    """The id of a public key: the SHA-256 of its 32 bytes, in hexadecimal."""
    return hashlib.sha256(raw_public_key).hexdigest()


def canonical(document: Mapping[str, Any]) -> bytes:
    """The bytes a signature covers: ``document`` without its ``signature`` member."""
    body = {name: value for name, value in document.items() if name != MEMBER}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("ascii")


@dataclass(frozen=True)
class ReportSigner:
    """Signs documents with one Ed25519 key."""

    key: "Ed25519PrivateKey" = field(repr=False)

    @property
    def public_bytes(self) -> bytes:
        """The 32 bytes of the public key."""
        return self.key.public_key().public_bytes_raw()

    @property
    def key_id(self) -> str:
        """The id of the public key (``key_id``)."""
        return key_id(self.public_bytes)

    def public_pem(self) -> str:
        """The public key as a PEM ``SubjectPublicKeyInfo``, to hand to whoever verifies."""
        from cryptography.hazmat.primitives.serialization import (  # noqa: PLC0415
            Encoding,
            PublicFormat,
        )

        return (
            self.key.public_key()
            .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
            .decode("ascii")
        )

    def sign(self, document: Mapping[str, Any]) -> dict[str, Any]:
        """``document`` with its ``signature`` member; an earlier one is replaced."""
        # Read back first, so that what is signed is what a reader of the JSON will see.
        body: dict[str, Any] = json.loads(json.dumps(dict(document)))
        body.pop(MEMBER, None)
        body[MEMBER] = {
            "algorithm": ALGORITHM,
            "covers": COVERS,
            "key_id": self.key_id,
            "public_key": base64.b64encode(self.public_bytes).decode("ascii"),
            "value": base64.b64encode(self.key.sign(canonical(body))).decode("ascii"),
        }
        return body


def new_private_key() -> str:
    """A fresh Ed25519 private key as unencrypted PEM PKCS#8 text."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: PLC0415
        Ed25519PrivateKey,
    )
    from cryptography.hazmat.primitives.serialization import (  # noqa: PLC0415
        Encoding,
        NoEncryption,
        PrivateFormat,
    )

    key = Ed25519PrivateKey.generate()
    return key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode("ascii")


def signer_from_pem(pem: str) -> ReportSigner:
    """The signer of a PEM PKCS#8 Ed25519 private key without a passphrase.

    Raises:
        SigningKeyError: the text is something else.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: PLC0415
        Ed25519PrivateKey,
    )
    from cryptography.hazmat.primitives.serialization import (  # noqa: PLC0415
        load_pem_private_key,
    )

    try:
        key = load_pem_private_key(pem.encode("utf-8"), password=None)
    except TypeError:
        raise SigningKeyError(
            "the report signing key is encrypted; store it without a passphrase in a secret "
            "store or a private file"
        ) from None
    except ValueError:
        raise SigningKeyError("the report signing key is not a PEM private key") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise SigningKeyError("the report signing key is not an Ed25519 key")
    return ReportSigner(key)


def configured_signer(
    settings: "Settings", project_root: Path | None = None
) -> ReportSigner | None:
    """The signer of ``reporting.integrity.signing_key_ref``; ``None`` when none is configured.

    Raises:
        SigningKeyError: a key is configured and cannot be used. A report that was asked to be
            signed is not written unsigned.
    """
    ref = settings.reporting.integrity.signing_key_ref
    if ref is None:
        return None
    try:
        pem = resolve_secret(ref, project_root=project_root).get_secret_value()
    except ConfigError as error:
        raise SigningKeyError(
            f"reporting.integrity.signing_key_ref: {error.issues[0].message}"
        ) from None
    return signer_from_pem(pem)


def load_public_key(path: Path) -> bytes:
    """The 32 bytes of an Ed25519 public key in a PEM ``SubjectPublicKeyInfo`` file.

    Raises:
        SigningKeyError: the file cannot be read or holds something else.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: PLC0415
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.serialization import (  # noqa: PLC0415
        load_pem_public_key,
    )

    try:
        with path.open("rb") as handle:
            data = handle.read(MAX_KEY_FILE_BYTES)
    except OSError:
        raise SigningKeyError("the public key cannot be read") from None
    try:
        key = load_pem_public_key(data)
    except (ValueError, TypeError):
        raise SigningKeyError("the public key is not a PEM public key") from None
    if not isinstance(key, Ed25519PublicKey):
        raise SigningKeyError("the public key is not an Ed25519 key")
    return key.public_bytes_raw()


@dataclass(frozen=True)
class SignatureCheck:
    """What the signature of one document is worth, and the id of the key that made it."""

    state: SignatureState
    key_id: str | None = None


def _decoded(value: object, size: int) -> bytes | None:
    if not isinstance(value, str):
        return None
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw if len(raw) == size else None


def check(document: Mapping[str, Any], public_key: bytes | None = None) -> SignatureCheck:
    """Check the signature of ``document``, against ``public_key`` when the reader has one."""
    from cryptography.exceptions import InvalidSignature  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: PLC0415
        Ed25519PublicKey,
    )

    member = document.get(MEMBER)
    if member is None:
        return SignatureCheck("unsigned")
    if not isinstance(member, dict) or member.get("algorithm") != ALGORITHM:
        return SignatureCheck("invalid")
    named = _decoded(member.get("public_key"), _KEY_BYTES)
    signature = _decoded(member.get("value"), _SIGNATURE_BYTES)
    if named is None or signature is None or member.get("key_id") != key_id(named):
        return SignatureCheck("invalid")
    try:
        key: Ed25519PublicKey = Ed25519PublicKey.from_public_bytes(named)
        key.verify(signature, canonical(document))
    except (InvalidSignature, ValueError):
        return SignatureCheck("invalid", key_id(named))
    if public_key is None:
        return SignatureCheck("consistent", key_id(named))
    return SignatureCheck("confirmed" if public_key == named else "other_key", key_id(named))
