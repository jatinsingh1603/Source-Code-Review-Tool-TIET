"""OpenID Connect: a fake issuer with generated keys; success and each rejection reason."""

import base64
import json
import time
from collections.abc import Mapping
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from codekavach.server.auth.google import SsoError
from codekavach.server.auth.oidc import (
    OidcConfig,
    Provider,
    from_env,
    off_reason,
    verify_id_token,
)

ISSUER = "https://id.example.test"
CONFIG = OidcConfig(
    issuer=ISSUER, client_id="codekavach", client_secret="s3cret", allowed_domains=("*",)
)
RSA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
EC_KEY = ec.generate_private_key(ec.SECP256R1())
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
NOW = 1_800_000_000.0


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def num(value: int) -> str:
    return b64(value.to_bytes((value.bit_length() + 7) // 8, "big"))


def jwks() -> dict[str, Any]:
    public = RSA_KEY.public_key().public_numbers()
    point = EC_KEY.public_key().public_numbers()
    return {
        "keys": [
            {"kty": "RSA", "kid": "r1", "n": num(public.n), "e": num(public.e)},
            {"kty": "EC", "kid": "e1", "crv": "P-256", "x": num(point.x), "y": num(point.y)},
        ]
    }


def fetch(url: str) -> Mapping[str, Any]:
    if url.endswith("/.well-known/openid-configuration"):
        return {
            "issuer": ISSUER,
            "authorization_endpoint": f"{ISSUER}/authorize",
            "token_endpoint": f"{ISSUER}/token",
            "jwks_uri": f"{ISSUER}/jwks",
        }
    return jwks()


def claims(**changes: Any) -> dict[str, Any]:
    body = {
        "iss": ISSUER,
        "aud": "codekavach",
        "sub": "user-42",
        "email": "Asha@Example.org",
        "email_verified": True,
        "name": "Asha",
        "nonce": "n-1",
        "iat": NOW - 10,
        "exp": NOW + 300,
    }
    body.update(changes)
    return {key: value for key, value in body.items() if value is not None}


def token(body: dict[str, Any], *, alg: str = "RS256", kid: str = "r1", key: Any = None) -> str:
    head = b64(json.dumps({"alg": alg, "kid": kid}).encode())
    payload = b64(json.dumps(body).encode())
    signed = f"{head}.{payload}".encode()
    if alg == "RS256":
        sig = (key or RSA_KEY).sign(signed, padding.PKCS1v15(), hashes.SHA256())
    elif alg == "ES256":
        r, s = decode_dss_signature(EC_KEY.sign(signed, ec.ECDSA(hashes.SHA256())))
        sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    else:
        sig = b""
    return f"{head}.{payload}.{b64(sig)}"


def provider() -> Provider:
    return Provider(CONFIG, fetch)


def test_a_valid_rs256_and_es256_token_identifies_the_person() -> None:
    who = verify_id_token(provider(), token(claims()), "n-1", now=NOW)
    assert (who.issuer, who.subject, who.email, who.name) == (
        ISSUER,
        "user-42",
        "asha@example.org",
        "Asha",
    )
    es256 = verify_id_token(provider(), token(claims(), alg="ES256", kid="e1"), "n-1", now=NOW)
    assert es256.subject == "user-42"


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (
            lambda: token(
                claims(), key=rsa.generate_private_key(public_exponent=65537, key_size=2048)
            ),
            "signature",
        ),
        (lambda: token(claims(), alg="none"), "signature"),
        (lambda: token(claims(), alg="HS256"), "signature"),
        (lambda: token(claims(), kid="unknown"), "signature"),
        (lambda: token(claims(iss="https://evil.test")), "issuer"),
        (lambda: token(claims(aud="someone-else")), "audience"),
        (lambda: token(claims(aud=["codekavach", "other"])), "audience"),
        (lambda: token(claims(exp=NOW - 120)), "expired"),
        (lambda: token(claims(nonce=None)), "nonce_missing"),
        (lambda: token(claims(nonce="other")), "nonce_mismatch"),
        (lambda: token(claims(email_verified=False)), "unverified"),
        (lambda: "not-a-jwt", "token"),
    ],
)
def test_each_failed_check_has_its_own_reason(raw: Any, reason: str) -> None:
    with pytest.raises(SsoError) as caught:
        verify_id_token(provider(), raw(), "n-1", now=NOW)
    assert caught.value.code == reason


def test_clock_skew_and_domain_rules() -> None:
    late = verify_id_token(provider(), token(claims(exp=NOW - 30)), "n-1", now=NOW)
    assert late.subject == "user-42"
    narrow = Provider(
        OidcConfig(ISSUER, "codekavach", "s3cret", allowed_domains=("tiet.edu",)), fetch
    )
    with pytest.raises(SsoError) as caught:
        verify_id_token(narrow, token(claims()), "n-1", now=NOW)
    assert caught.value.code == "not_allowed"


def test_an_empty_allow_list_refuses_a_stranger() -> None:
    closed = Provider(OidcConfig(ISSUER, "codekavach", "s3cret"), fetch)
    with pytest.raises(SsoError) as caught:
        verify_id_token(closed, token(claims()), "n-1", now=NOW)
    assert caught.value.code == "not_allowed"


def test_discovery_must_name_the_configured_issuer() -> None:
    def lying(url: str) -> Mapping[str, Any]:
        return {**fetch(url), "issuer": "https://other.test"} if "well-known" in url else jwks()

    with pytest.raises(SsoError) as caught:
        verify_id_token(Provider(CONFIG, lying), token(claims()), "n-1", now=time.time())
    assert caught.value.code == "issuer"


def test_settings_from_the_environment() -> None:
    assert from_env({}) is None
    env = {
        "CODEKAVACH_OIDC_ISSUER": f"{ISSUER}/",
        "CODEKAVACH_OIDC_CLIENT_ID": "codekavach",
        "CODEKAVACH_OIDC_CLIENT_SECRET": "s3cret",  # pragma: allowlist secret
        "CODEKAVACH_OIDC_DEFAULT_ROLE": "developer",
    }
    # Without a list of domains nobody is allowed, so the sign-in stays off and says why.
    assert from_env(env) is None
    assert "CODEKAVACH_OIDC_ALLOWED_DOMAINS" in str(off_reason(env))
    assert off_reason({}) is None
    env["CODEKAVACH_OIDC_ALLOWED_DOMAINS"] = "Example.org"
    config = from_env(env)
    assert config is not None and config.issuer == ISSUER and config.default_role == "developer"
    assert "s3cret" not in repr(config) and "s3cret" not in config.describe()
    assert config.allows("asha@example.org") and not config.allows("asha@other.test")
    everyone = from_env({**env, "CODEKAVACH_OIDC_ALLOWED_DOMAINS": "*"})
    assert everyone is not None and everyone.allows("asha@other.test")
    with pytest.raises(ValueError, match="https"):
        from_env({**env, "CODEKAVACH_OIDC_ISSUER": "http://id.example.test"})
