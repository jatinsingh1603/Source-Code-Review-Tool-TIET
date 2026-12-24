"""GitHub App installation tokens (E34-01).

Owning epic: E34.

An App authenticates with a short-lived JSON Web Token signed with its private key (RS256), and
exchanges it for an installation token that lasts an hour. ``InstallationTokens`` asks for a token
for named repositories and permissions, reuses it, and refreshes it ``REFRESH_MARGIN`` before it
expires. The private key and the tokens are held in private attributes and never logged or put in
an error message. The exchange goes through ``GitHubClient`` (the integration's only HTTP client).

The key may stay elsewhere: instead of its bytes a ``Signer`` can be given, a function that returns
the RS256 signature of what it gets, for example by asking a key management service.
"""

import base64
import json
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
from typing import Any, Final

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from codekavach.integrations.github.transport import GitHubClient, GitHubError

REFRESH_MARGIN: Final = 300.0  # seconds before expiry when a new token is fetched
JWT_LIFETIME: Final = 540  # GitHub accepts at most ten minutes

type Signer = Callable[[bytes], bytes]


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def pem_signer(private_key_pem: bytes) -> Signer:
    """A signer with the key ``private_key_pem``.

    Raises:
        GitHubError: it is not an RSA key in PEM form; the message holds nothing of it.
    """
    try:
        key = serialization.load_pem_private_key(private_key_pem, password=None)
    except (ValueError, TypeError):
        raise GitHubError("the GitHub App private key could not be read") from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise GitHubError("the GitHub App private key is not an RSA key")
    return lambda data: key.sign(data, padding.PKCS1v15(), hashes.SHA256())


def app_jwt(app_id: str, key: bytes | Signer, *, now: float | None = None) -> str:
    """The RS256-signed JSON Web Token that authenticates the App itself."""
    issued = int(now if now is not None else time.time()) - 60
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {"iat": issued, "exp": issued + JWT_LIFETIME, "iss": app_id}
    signing_input = (
        f"{_b64(json.dumps(header, separators=(',', ':')).encode())}."
        f"{_b64(json.dumps(claims, separators=(',', ':')).encode())}"
    )
    sign = pem_signer(key) if isinstance(key, bytes) else key
    return f"{signing_input}.{_b64(sign(signing_input.encode('ascii')))}"


class InstallationTokens:
    """Fetches, caches and refreshes the tokens of one App installation."""

    def __init__(
        self,
        app_id: str,
        key: bytes | Signer,
        installation_id: int,
        *,
        client_factory: Callable[[str], GitHubClient],
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._app_id = app_id
        self._sign = pem_signer(key) if isinstance(key, bytes) else key
        self._installation = installation_id
        self._client_factory = client_factory
        self._clock = clock
        self._lock = threading.Lock()
        self._tokens: dict[str, tuple[str, float]] = {}
        self.fetches = 0

    def __repr__(self) -> str:
        return f"InstallationTokens(app_id={self._app_id!r}, installation={self._installation})"

    def token(
        self,
        *,
        repositories: Sequence[str] = (),
        permissions: Mapping[str, str] | None = None,
    ) -> str:
        """A valid token, fetched again only near its expiry.

        ``repositories`` are names without their owner. Without them, and without ``permissions``,
        the token has all the installation has.
        """
        scope: dict[str, Any] = {}
        if repositories:
            scope["repositories"] = sorted(repositories)
        if permissions:
            scope["permissions"] = dict(sorted(permissions.items()))
        with self._lock:
            return self._held(scope)

    def _held(self, scope: dict[str, Any]) -> str:
        asked = json.dumps(scope)
        now = self._clock()
        self._tokens = {
            key: held for key, held in self._tokens.items() if now < held[1] - REFRESH_MARGIN
        }
        if asked in self._tokens:
            return self._tokens[asked][0]
        jwt = app_jwt(self._app_id, self._sign, now=now)
        with self._client_factory(jwt) as client:
            answer: Any = client.request(
                "POST",
                f"/app/installations/{self._installation}/access_tokens",
                json=scope or None,
            ).json()
        token = answer.get("token") if isinstance(answer, dict) else None
        expires = answer.get("expires_at") if isinstance(answer, dict) else None
        if not isinstance(token, str) or not isinstance(expires, str):
            raise GitHubError("GitHub returned no installation token")
        until = datetime.fromisoformat(expires.replace("Z", "+00:00")).timestamp()
        self._tokens[asked] = (token, until)
        self.fetches += 1
        return token
