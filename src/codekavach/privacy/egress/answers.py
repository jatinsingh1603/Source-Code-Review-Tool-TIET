"""Protection of cached answers: who may read them again, and in what form they are on disk.

Owning epic: E22 (used by ``codekavach.llm.cache`` through the egress session).

A cached answer is text about client code in pseudonym space, the same class of data as the
payload bodies of the ledger, so it is kept the same way: with ``privacy.egress.encrypt_at_rest``
on, sealed with AES-256-GCM under a key derived from the ledger's data key for this one purpose.
The name of an entry is authenticated with it, so an entry that is moved, or that comes from
another state directory, does not open and counts as absent.

``scope`` says whose answers these are: a keyed digest of the salt that made the pseudonyms of the
scan. It becomes part of every entry's name. An answer therefore serves only requests whose
pseudonyms came from the same salt, also when the payload itself holds none. The salt cannot be
computed from the digest, and the LLM layer sees neither the salt nor the key (I3).
"""

import hashlib
import hmac
import secrets
from typing import Final

from codekavach.privacy.vault.crypto import NONCE_BYTES, RecordCipher
from codekavach.privacy.vault.errors import VaultError

ANSWERS_KEY_LABEL: Final = b"ck-llm-answers-v1"
_SCOPE_LABEL: Final = b"ck-llm-answers-scope-v1"
_PREFIX_LABEL: Final = b"ck-llm-prefix-cache-v1"
_AAD: Final = b"ck-llm-answer-v1\x00"


def answer_scope(salt: bytes) -> str:
    """The scope of answers about payloads whose pseudonyms were made with ``salt``."""
    return hmac.new(salt, _SCOPE_LABEL, hashlib.sha256).hexdigest()


def prefix_cache_salt(scope: str) -> str:
    """What separates this scan in the prefix cache of a model server of the organisation.

    It lasts as long as the pseudonyms: one scan, or the project with ``per_engagement``.

    The server receives it, so it is not the scope itself, which names the cached answers here.
    """
    return hmac.new(scope.encode(), _PREFIX_LABEL, hashlib.sha256).hexdigest()[:32]


class AnswerSeal:
    """Seals and opens cached answers of one scope; without a key they stay readable on disk."""

    __slots__ = ("_cipher", "scope")

    def __init__(self, scope: str, key: bytes | None) -> None:
        self.scope = scope
        self._cipher = None if key is None else RecordCipher(key)

    def __repr__(self) -> str:
        return f"AnswerSeal(encrypted={self.encrypted})"

    @property
    def encrypted(self) -> bool:
        """Whether entries are unreadable without the ledger's key."""
        return self._cipher is not None

    def seal(self, name: str, data: bytes) -> bytes:
        """The bytes to store for the entry ``name``."""
        if self._cipher is None:
            return data
        nonce = secrets.token_bytes(NONCE_BYTES)
        return nonce + self._cipher.seal(nonce, _AAD + name.encode(), data)

    def open(self, name: str, blob: bytes) -> bytes | None:
        """What was stored for ``name``, or ``None`` when it was not sealed for it here."""
        if self._cipher is None:
            return blob
        try:
            return self._cipher.open(blob[:NONCE_BYTES], _AAD + name.encode(), blob[NONCE_BYTES:])
        except (VaultError, ValueError):
            return None
