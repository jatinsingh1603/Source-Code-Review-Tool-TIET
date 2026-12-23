"""Generic OpenID Connect sign-in: discovery, JWKS signature checks, claim checks. Off by default.

Owning epic: E32.

Nothing here runs unless ``CODEKAVACH_OIDC_ISSUER``, ``CODEKAVACH_OIDC_CLIENT_ID`` and
``CODEKAVACH_OIDC_CLIENT_SECRET`` are set (each also readable from a ``*_FILE``) and
``CODEKAVACH_OIDC_ALLOWED_DOMAINS`` says who may sign in: e-mail domains, or ``*`` for everyone the
issuer vouches for, which suits an issuer that serves one organisation only. The flow is the
authorisation-code flow with PKCE (S256), ``state`` and ``nonce``; the implicit flow is not
offered and no token is passed on to another service. The server contacts the issuer to read its
discovery document and key set (cached for an hour) and to exchange the code: identity traffic
about the person signing in, carrying no source code, outside the code egress transport and not
in the egress ledger. Secrets, codes and tokens are never logged.

Unlike the Google flow, the ID token's signature is checked against the issuer's published keys
(RS256, RS384, RS512 or ES256), and each failed check has its own reason code: ``state``,
``nonce_missing``, ``nonce_mismatch``, ``expired``, ``issuer``, ``audience``, ``signature``,
``token``, ``unverified``, ``not_allowed``. An identity is linked to a local account by issuer and
subject (``oidc_identities``), never by name alone.
"""

import base64
import binascii
import hmac
import json
import os
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Final
from urllib.parse import urlencode

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from codekavach.server.auth.google import ANYONE, Pending, SsoError, _env, _items
from codekavach.server.rbac import Role

ISSUER_ENV: Final = "CODEKAVACH_OIDC_ISSUER"
CLIENT_ID_ENV: Final = "CODEKAVACH_OIDC_CLIENT_ID"
CLIENT_SECRET_ENV: Final = "CODEKAVACH_OIDC_CLIENT_SECRET"  # noqa: S105 - a variable name
ALLOWED_DOMAINS_ENV: Final = "CODEKAVACH_OIDC_ALLOWED_DOMAINS"
DEFAULT_ROLE_ENV: Final = "CODEKAVACH_OIDC_DEFAULT_ROLE"
DISPLAY_NAME_ENV: Final = "CODEKAVACH_OIDC_NAME"
PUBLIC_URL_ENV: Final = "CODEKAVACH_PUBLIC_URL"
CALLBACK_PATH: Final = "/api/v1/auth/oidc/callback"
STATE_COOKIE: Final = "ck_oidc_sso"
CLOCK_SKEW_SECONDS: Final = 60
CACHE_SECONDS: Final = 3600
TIMEOUT_SECONDS: Final = 10.0
MAX_USERNAME: Final = 64
JWT_PARTS: Final = 3
RSA_HASHES: Final[dict[str, type[hashes.HashAlgorithm]]] = {
    "RS256": hashes.SHA256,
    "RS384": hashes.SHA384,
    "RS512": hashes.SHA512,
}

# ``fetch(url)`` returns the JSON document at ``url``; ``exchange(config, code, verifier, uri)``
# returns the token endpoint's JSON. Tests replace both.
Fetch = Callable[[str], Mapping[str, Any]]
Exchange = Callable[["Provider", str, str, str], Mapping[str, Any]]


@dataclass(frozen=True)
class OidcConfig:
    """The OpenID Connect settings of one server."""

    issuer: str
    client_id: str
    client_secret: str
    allowed_domains: tuple[str, ...] = ()
    default_role: str = Role.viewer.value
    display_name: str = "single sign-on"
    public_url: str = ""

    def __repr__(self) -> str:
        """The settings without the secret, so a logged config cannot leak it."""
        return f"OidcConfig(issuer={self.issuer!r}, client_id={self.client_id!r})"

    def allows(self, email: str) -> bool:
        """Whether ``email`` may sign in: nobody when no domain is listed."""
        return ANYONE in self.allowed_domains or (
            email.lower().rpartition("@")[2] in self.allowed_domains
        )

    def describe(self) -> str:
        """One line for the start-up banner: who may sign in, never the secret."""
        who = (
            "anyone the issuer vouches for"
            if ANYONE in self.allowed_domains
            else ", ".join(self.allowed_domains) or "nobody"
        )
        return f"on for {who} at {self.issuer} (new accounts: {self.default_role})"


def off_reason(environ: Mapping[str, str] | None = None) -> str | None:
    """Why configured issuer credentials do not switch the sign-in on, or ``None``."""
    env = os.environ if environ is None else environ
    if not all(_env(env, name) for name in (ISSUER_ENV, CLIENT_ID_ENV, CLIENT_SECRET_ENV)):
        return None
    if _items(env.get(ALLOWED_DOMAINS_ENV, "")):
        return None
    return (
        f"OFF: nobody is allowed yet; set {ALLOWED_DOMAINS_ENV} "
        f"({ANYONE} admits anyone the issuer vouches for)"
    )


def from_env(environ: Mapping[str, str] | None = None) -> OidcConfig | None:
    """The settings from the environment; ``None`` (feature off) unless they are complete.

    Complete means an issuer, a client id, a client secret and an allow-list (``off_reason``).
    """
    env = os.environ if environ is None else environ
    issuer = _env(env, ISSUER_ENV).rstrip("/")
    client_id = _env(env, CLIENT_ID_ENV)
    secret = _env(env, CLIENT_SECRET_ENV)
    if not issuer or not client_id or not secret:
        return None
    if not issuer.startswith("https://"):
        raise ValueError(f"{ISSUER_ENV} must be an https:// URL")
    if off_reason(env) is not None:
        return None
    role = env.get(DEFAULT_ROLE_ENV, "").strip().lower()
    return OidcConfig(
        issuer=issuer,
        client_id=client_id,
        client_secret=secret,
        allowed_domains=_items(env.get(ALLOWED_DOMAINS_ENV, "")),
        default_role=role if role in {item.value for item in Role} else Role.viewer.value,
        display_name=env.get(DISPLAY_NAME_ENV, "").strip() or "single sign-on",
        public_url=env.get(PUBLIC_URL_ENV, "").strip().rstrip("/"),
    )


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _int(value: str) -> int:
    return int.from_bytes(_unb64(value), "big")


def http_fetch(url: str) -> Mapping[str, Any]:
    """GET a JSON document over https (10 s timeout)."""
    import httpx  # noqa: PLC0415 - loaded only when OpenID Connect sign-in is used

    if not url.startswith("https://"):
        raise SsoError("discovery")
    try:
        response = httpx.get(url, timeout=TIMEOUT_SECONDS, follow_redirects=False)
        body = response.json() if response.status_code == httpx.codes.OK else None
    except (httpx.HTTPError, ValueError) as error:
        raise SsoError("discovery") from error
    if not isinstance(body, dict):
        raise SsoError("discovery")
    return body


@dataclass
class Provider:
    """The issuer's discovery document and key set, cached for ``CACHE_SECONDS``."""

    config: OidcConfig
    fetch: Fetch = http_fetch
    _discovery: dict[str, Any] = field(default_factory=dict)
    _keys: dict[str, dict[str, Any]] = field(default_factory=dict)
    _loaded: float = 0.0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def discovery(self, now: float | None = None) -> dict[str, Any]:
        """The discovery document; its issuer must be the configured one."""
        moment = time.time() if now is None else now
        with self._lock:
            if self._discovery and moment - self._loaded < CACHE_SECONDS:
                return self._discovery
            document = dict(self.fetch(f"{self.config.issuer}/.well-known/openid-configuration"))
            if str(document.get("issuer", "")).rstrip("/") != self.config.issuer:
                raise SsoError("issuer")
            for name in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
                if not str(document.get(name, "")).startswith("https://"):
                    raise SsoError("discovery")
            self._discovery, self._keys, self._loaded = document, {}, moment
            return document

    def key(self, kid: str | None, now: float | None = None) -> Mapping[str, Any]:
        """The published key ``kid`` (the only key when the token names none)."""
        document = self.discovery(now)
        with self._lock:
            if not self._keys:
                body = self.fetch(str(document["jwks_uri"]))
                keys = body.get("keys")
                if not isinstance(keys, list):
                    raise SsoError("discovery")
                self._keys = {
                    str(item.get("kid", "")): item for item in keys if isinstance(item, dict)
                }
            if kid is None and len(self._keys) == 1:
                return next(iter(self._keys.values()))
            found = self._keys.get(kid or "")
        if found is None:
            raise SsoError("signature")
        return found


def authorization_url(provider: Provider, pending: Pending, base: str) -> str:
    """Where the browser goes to sign in at the issuer."""
    query = {
        "client_id": provider.config.client_id,
        "redirect_uri": redirect_uri(base),
        "response_type": "code",
        "scope": "openid email profile",
        "state": pending.state,
        "nonce": pending.nonce,
        "code_challenge": pending.challenge,
        "code_challenge_method": "S256",
    }
    return f"{provider.discovery()['authorization_endpoint']}?{urlencode(query)}"


def redirect_uri(base: str) -> str:
    """The callback URL to register with the issuer for the server at ``base``."""
    return f"{base.rstrip('/')}{CALLBACK_PATH}"


def exchange_code(provider: Provider, code: str, verifier: str, callback: str) -> Mapping[str, Any]:
    """Exchange the authorisation code at the issuer's token endpoint (10 s timeout)."""
    import httpx  # noqa: PLC0415 - loaded only when OpenID Connect sign-in is used

    config = provider.config
    try:
        response = httpx.post(
            str(provider.discovery()["token_endpoint"]),
            data={
                "grant_type": "authorization_code",
                "code": code,
                "client_id": config.client_id,
                "client_secret": config.client_secret,
                "redirect_uri": callback,
                "code_verifier": verifier,
            },
            timeout=TIMEOUT_SECONDS,
        )
        body = response.json() if response.status_code == httpx.codes.OK else None
    except (httpx.HTTPError, ValueError) as error:
        raise SsoError("exchange") from error
    if not isinstance(body, dict):
        raise SsoError("exchange")
    return body


def _verify_signature(
    header: Mapping[str, Any], key: Mapping[str, Any], signed: bytes, sig: bytes
) -> None:
    alg = str(header.get("alg", ""))
    try:
        if alg in RSA_HASHES and key.get("kty") == "RSA":
            public = rsa.RSAPublicNumbers(_int(str(key["e"])), _int(str(key["n"]))).public_key()
            public.verify(sig, signed, padding.PKCS1v15(), RSA_HASHES[alg]())
            return
        if alg == "ES256" and key.get("kty") == "EC" and key.get("crv") == "P-256":
            numbers = ec.EllipticCurvePublicNumbers(
                _int(str(key["x"])), _int(str(key["y"])), ec.SECP256R1()
            )
            half = len(sig) // 2
            der = encode_dss_signature(
                int.from_bytes(sig[:half], "big"), int.from_bytes(sig[half:], "big")
            )
            numbers.public_key().verify(der, signed, ec.ECDSA(hashes.SHA256()))
            return
    except (InvalidSignature, KeyError, ValueError, TypeError) as error:
        raise SsoError("signature") from error
    raise SsoError("signature")  # "none", HS256 and anything else are refused


@dataclass(frozen=True)
class Identity:
    """The verified person of an ID token."""

    issuer: str
    subject: str
    email: str
    name: str


def verify_id_token(
    provider: Provider, id_token: object, nonce: str, now: float | None = None
) -> Identity:
    """Check an ID token's signature and claims; ``SsoError`` with its reason otherwise."""
    if not isinstance(id_token, str) or len(id_token.split(".")) != JWT_PARTS:
        raise SsoError("token")
    head, body, signature = id_token.split(".")
    try:
        header = json.loads(_unb64(head))
        claims = json.loads(_unb64(body))
        sig = _unb64(signature)
    except (ValueError, binascii.Error) as error:
        raise SsoError("token") from error
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise SsoError("token")
    kid = header.get("kid")
    key = provider.key(str(kid) if kid is not None else None, now)
    _verify_signature(header, key, f"{head}.{body}".encode("ascii"), sig)
    return _identity(provider.config, claims, nonce, time.time() if now is None else now)


def _identity(config: OidcConfig, claims: dict[str, Any], nonce: str, moment: float) -> Identity:
    """The person of verified ``claims``, after the issuer, audience, time and nonce checks."""
    if str(claims.get("iss", "")).rstrip("/") != config.issuer:
        raise SsoError("issuer")
    audience = claims.get("aud")
    audiences = audience if isinstance(audience, list) else [audience]
    if config.client_id not in audiences:
        raise SsoError("audience")
    if len(audiences) > 1 and claims.get("azp") != config.client_id:
        raise SsoError("audience")
    expiry = claims.get("exp")
    if not isinstance(expiry, int | float) or expiry + CLOCK_SKEW_SECONDS < moment:
        raise SsoError("expired")
    issued = claims.get("iat")
    if isinstance(issued, int | float) and issued - CLOCK_SKEW_SECONDS > moment:
        raise SsoError("token")
    if "nonce" not in claims:
        raise SsoError("nonce_missing")
    if not hmac.compare_digest(str(claims["nonce"]).encode(), nonce.encode()):
        raise SsoError("nonce_mismatch")
    subject = str(claims.get("sub", "")).strip()
    email = str(claims.get("email", "")).strip().lower()
    if not subject:
        raise SsoError("token")
    if claims.get("email_verified") not in {True, "true"} or "@" not in email:
        raise SsoError("unverified")
    if len(email) > MAX_USERNAME or not config.allows(email):
        raise SsoError("not_allowed")
    return Identity(config.issuer, subject[:256], email, str(claims.get("name", "")).strip()[:128])
