"""Signing in to a cloud for a short-lived credential of a model provider (E22-02).

Owning epic: E22. Governed by ADR-0003 and its exception record
``docs/adr/ADR-0003-exception-cloud-sign-in.md``: beside the transport this is the only module of
the egress package that may import a network client library.

**What crosses the connection.** The proof of an identity: a signed assertion, an application
secret, a federated token, an AWS signature or the token of ``aws sso login``. No client code, no
payload and no file name is an input of this module.

**Where it goes.** One fixed host per method (``sign_in_host``), and nothing a credential file, an
answer or a redirect says can change it. A service-account file that names another token address is
refused. The two methods that ask the machine itself use the link-local metadata address, over
plain http, which is the only form it has.

**What is kept.** The credential stays in memory, in the session of one scan. It is asked for again
``RENEW_SECONDS`` before it runs out. Each time, an entry is written to the record of sign-ins
before the connection is made; when it cannot be written, there is no connection.

Every failure is an ``IdentityError`` with a reason code: no message, log line or ``repr`` holds a
secret, a token or anything of an answer.
"""

import base64
import json
import os
import re
import threading
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, Final
from urllib.parse import quote, urlencode, urlsplit

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from pydantic import SecretStr

from codekavach.config.aws import aws_credentials, sso_login, valid_region
from codekavach.config.errors import ConfigError
from codekavach.config.identity import Credential, IdentityError, IdentityMethod, ProviderIdentity
from codekavach.config.keys import resolve_secret
from codekavach.config.models.llm import ProviderSettings
from codekavach.core.log import get_logger
from codekavach.privacy.egress.sigv4 import sign_v4

_log = get_logger("codekavach.privacy.egress.identity")

GOOGLE_HOST: Final = "oauth2.googleapis.com"
AZURE_HOST: Final = "login.microsoftonline.com"
METADATA_HOST: Final = "169.254.169.254"  # the machine's own cloud answers here, and nobody else
GOOGLE_SCOPE: Final = "https://www.googleapis.com/auth/cloud-platform"
AZURE_SCOPE: Final = "https://cognitiveservices.azure.com/.default"
RENEW_SECONDS: Final = 300
TIMEOUT_SECONDS: Final = 10.0
MAX_RESPONSE_BYTES: Final = 64 * 1024
_HOUR: Final = 3600
_ROLE_NAME: Final = re.compile(r"[\w+=,.@-]{1,128}")
_KEPT_HEADERS: Final = frozenset({"content-type", "metadata-flavor"})
_FORM: Final = {"content-type": "application/x-www-form-urlencoded"}


def _google_url() -> str:
    return f"https://{GOOGLE_HOST}/token"


def sign_in_host(provider: ProviderSettings, env: Mapping[str, str], now: datetime) -> str:
    """The one host that a sign-in of ``provider`` contacts.

    Raises:
        IdentityError: what the host follows from is missing.
    """
    method = _identity(provider).method
    if method is IdentityMethod.SERVICE_ACCOUNT:
        return GOOGLE_HOST
    if method in {IdentityMethod.CLIENT_SECRET, IdentityMethod.WORKLOAD_IDENTITY}:
        return AZURE_HOST
    if method is IdentityMethod.ASSUME_ROLE:
        return f"sts.{_region(provider)}.amazonaws.com"
    if method is IdentityMethod.SSO:
        login = sso_login(provider.aws_profile or "", env, now=now)
        if login is None:
            raise IdentityError("sso_login_missing_or_expired")
        return f"portal.sso.{login.region}.amazonaws.com"
    return METADATA_HOST


def _identity(provider: ProviderSettings) -> ProviderIdentity:
    if provider.identity is None:
        raise IdentityError("identity_not_configured")
    return provider.identity


def _region(provider: ProviderSettings) -> str:
    if provider.region is None or not valid_region(provider.region):
        raise IdentityError("region_not_usable")
    return provider.region


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def service_account_assertion(key_file: str, now: datetime) -> str:
    """The signed statement (RS256) by which a service account asks for an access token.

    Raises:
        IdentityError: the text is not a service-account key, or it names another token address.
    """
    try:
        document = json.loads(key_file)
        email, pem = document["client_email"], document["private_key"].encode("ascii")
        key = serialization.load_pem_private_key(pem, password=None)
    except (ValueError, KeyError, TypeError, AttributeError, UnicodeError):
        raise IdentityError("service_account_file_not_usable") from None
    if not isinstance(key, rsa.RSAPrivateKey) or not isinstance(email, str):
        raise IdentityError("service_account_file_not_usable")
    if document.get("token_uri", _google_url()) != _google_url():
        raise IdentityError("sign_in_host_not_allowed")
    issued = int(now.timestamp())
    header = {"alg": "RS256", "typ": "JWT", "kid": str(document.get("private_key_id", ""))}
    claims = {
        "iss": email,
        "scope": GOOGLE_SCOPE,
        "aud": _google_url(),
        "iat": issued,
        "exp": issued + _HOUR,
    }
    signed = ".".join(_b64(json.dumps(part).encode("utf-8")) for part in (header, claims))
    signature = key.sign(signed.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    return f"{signed}.{_b64(signature)}"


def _moment(value: object) -> datetime:
    """An expiry as the services write it: ISO 8601, or seconds or milliseconds since 1970."""
    try:
        if isinstance(value, int | float) and not isinstance(value, bool):
            return datetime.fromtimestamp(value / 1000 if value > 1e11 else value, UTC)
        moment = datetime.fromisoformat(str(value))
    except (ValueError, OverflowError, OSError):
        raise IdentityError("sign_in_answer_not_readable") from None
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


def _text(document: Mapping[str, Any], name: str) -> str:
    value = document.get(name)
    # the value becomes a header, so a line break or a letter outside ASCII is no credential
    if not isinstance(value, str) or not value or not (value.isascii() and value.isprintable()):
        raise IdentityError("sign_in_answer_not_readable")
    return value


def _aws(document: Mapping[str, Any], names: tuple[str, str, str, str]) -> Credential:
    access, secret, token, until = names
    return Credential(
        token=SecretStr(_text(document, token)),
        expires_at=_moment(document.get(until)),
        access_key=SecretStr(_text(document, access)),
        secret_key=SecretStr(_text(document, secret)),
    )


class SignIn:
    """The credential of one provider entry for the length of a session; safe to share."""

    def __init__(
        self,
        provider: ProviderSettings,
        record: Callable[[IdentityMethod, str], None],
        *,
        env: Mapping[str, str] | None = None,
        http_transport: httpx.BaseTransport | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._provider = provider
        self._record = record
        self._env = os.environ if env is None else env
        self._http = http_transport
        self._clock = clock
        self._lock = threading.Lock()
        self._held: Credential | None = None

    def __repr__(self) -> str:
        return "SignIn(<redacted>)"

    def credential(self) -> Credential:
        """The credential, asked for when there is none or it is about to run out.

        Raises:
            IdentityError: there is none; the message is a reason code.
        """
        with self._lock:
            now, held = self._clock(), self._held
            if held is not None and held.expires_at - now > timedelta(seconds=RENEW_SECONDS):
                return held
            try:
                self._held = self._acquire(now)
            except IdentityError as error:
                _log.warning("cloud_sign_in_failed", reason=str(error))
                if held is not None and held.expires_at > now:
                    return held  # it still holds; the next request tries again
                raise
            return self._held

    def _acquire(self, now: datetime) -> Credential:
        method = _identity(self._provider).method
        host = sign_in_host(self._provider, self._env, now)
        flows: Mapping[IdentityMethod, Callable[[str, datetime], Credential]] = {
            IdentityMethod.SERVICE_ACCOUNT: self._service_account,
            IdentityMethod.METADATA_SERVER: self._google_machine,
            IdentityMethod.CLIENT_SECRET: self._azure,
            IdentityMethod.WORKLOAD_IDENTITY: self._azure,
            IdentityMethod.ASSUME_ROLE: self._assume_role,
            IdentityMethod.SSO: self._sso,
            IdentityMethod.INSTANCE_ROLE: self._aws_machine,
        }
        found = flows[method](host, now)
        if found.expires_at <= now:
            raise IdentityError("sign_in_answer_already_expired")
        return found

    # -- one connection --------------------------------------------------------------------

    def _announce(self, host: str) -> None:
        """Write down the sign-in; without the entry there is no connection."""
        try:
            self._record(_identity(self._provider).method, host)
        except Exception as error:  # noqa: BLE001 - any failure to record forbids the connection
            _log.warning("cloud_sign_in_not_recorded", error_type=type(error).__name__)
            raise IdentityError("sign_in_not_recorded") from None

    def _ask(
        self,
        host: str,
        method: str,
        path: str,
        *,
        headers: Mapping[str, str],
        body: bytes | None = None,
    ) -> httpx.Response:
        scheme = "http" if host == METADATA_HOST else "https"
        url = f"{scheme}://{host}{path}"
        if urlsplit(url).netloc != host:  # nothing in ``path`` may move the request elsewhere
            raise IdentityError("sign_in_host_not_allowed")
        try:
            with httpx.Client(
                transport=self._http,
                follow_redirects=False,
                timeout=TIMEOUT_SECONDS,
                trust_env=False,
                verify=True,
            ) as client:
                asked = client.build_request(method, url, headers=dict(headers), content=body)
                answer = client.send(asked, stream=True)
                try:
                    content = self._read(answer)
                finally:
                    answer.close()
        except httpx.HTTPError:
            raise IdentityError("sign_in_service_not_reached") from None
        except (httpx.InvalidURL, ValueError):  # a stored secret that no header can hold
            raise IdentityError("sign_in_secret_not_usable") from None
        if answer.status_code != httpx.codes.OK:
            _log.info("cloud_sign_in_refused", status=answer.status_code)
            raise IdentityError("sign_in_refused")
        # what was read is decoded already, so nothing of the first coding is said of it
        kept = {name: value for name, value in answer.headers.items() if name in _KEPT_HEADERS}
        return httpx.Response(answer.status_code, headers=kept, content=content)

    @staticmethod
    def _read(answer: httpx.Response) -> bytes:
        """The body, given up once it is larger than any answer of these services."""
        content = b""
        for part in answer.iter_bytes():
            content += part
            if len(content) > MAX_RESPONSE_BYTES:
                raise IdentityError("sign_in_answer_not_readable")
        return content

    @staticmethod
    def _json(answer: httpx.Response) -> Mapping[str, Any]:
        try:
            document = answer.json()
        except ValueError:
            document = None
        if not isinstance(document, dict):
            raise IdentityError("sign_in_answer_not_readable")
        return document

    def _bearer(self, answer: httpx.Response, now: datetime) -> Credential:
        document = self._json(answer)
        seconds = document.get("expires_in")
        if isinstance(seconds, str) and seconds.isdigit():
            seconds = int(seconds)
        if isinstance(seconds, bool) or not isinstance(seconds, int):
            raise IdentityError("sign_in_answer_not_readable")
        until = now + timedelta(seconds=min(max(seconds, 0), 24 * _HOUR))
        return Credential(token=SecretStr(_text(document, "access_token")), expires_at=until)

    def _secret(self) -> str:
        reference = self._provider.api_key
        if reference is None:
            raise IdentityError("sign_in_secret_not_available")
        try:
            return resolve_secret(reference, env=self._env).get_secret_value().strip()
        except ConfigError:
            raise IdentityError("sign_in_secret_not_available") from None

    # -- the flows -------------------------------------------------------------------------

    def _service_account(self, host: str, now: datetime) -> Credential:
        assertion = service_account_assertion(self._secret(), now)
        form = {
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion,
        }
        self._announce(host)
        answer = self._ask(host, "POST", "/token", headers=_FORM, body=urlencode(form).encode())
        return self._bearer(answer, now)

    def _google_machine(self, host: str, now: datetime) -> Credential:
        flavour = {"Metadata-Flavor": "Google"}
        path = "/computeMetadata/v1/instance/service-accounts/default/token"
        self._announce(host)
        answer = self._ask(host, "GET", path, headers=flavour)
        if answer.headers.get("metadata-flavor") != "Google":
            raise IdentityError("sign_in_answer_not_readable")
        return self._bearer(answer, now)

    def _azure(self, host: str, now: datetime) -> Credential:
        identity = _identity(self._provider)
        form = {
            "grant_type": "client_credentials",
            "client_id": identity.client_id or "",
            "scope": AZURE_SCOPE,
        }
        if identity.method is IdentityMethod.CLIENT_SECRET:
            form["client_secret"] = self._secret()
        else:  # read each time: the platform replaces the token's file every hour or so
            form["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
            form["client_assertion"] = self._secret()
        path = f"/{quote(identity.tenant_id or '', safe='')}/oauth2/v2.0/token"
        self._announce(host)
        answer = self._ask(host, "POST", path, headers=_FORM, body=urlencode(form).encode())
        return self._bearer(answer, now)

    def _assume_role(self, host: str, now: datetime) -> Credential:
        keys = aws_credentials(self._provider.aws_profile, self._env)
        if keys is None:
            raise IdentityError("aws_credentials_not_available")
        form = {
            "Action": "AssumeRole",
            "Version": "2011-06-15",
            "RoleArn": _identity(self._provider).role_arn or "",
            "RoleSessionName": "codekavach",
            "DurationSeconds": str(_HOUR),
        }
        body = urlencode(form).encode()
        signed = sign_v4(
            method="POST",
            url=f"https://{host}/",
            headers=_FORM,
            body=body,
            region=_region(self._provider),
            service="sts",
            access_key=keys[0].get_secret_value(),
            secret_key=keys[1].get_secret_value(),
            session_token=keys[2].get_secret_value() if keys[2] else None,
            now=now,
        )
        self._announce(host)
        answer = self._ask(host, "POST", "/", headers={**_FORM, **signed}, body=body)
        names = ("AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration")
        # four plain values of a fixed document: no XML parser is needed, and none can be abused
        found = {
            name: match[1]
            for name in names
            if (match := re.search(rf"<{name}>([^<&]+)</{name}>", answer.text)) is not None
        }
        return _aws(found, names)

    def _sso(self, host: str, now: datetime) -> Credential:
        login = sso_login(self._provider.aws_profile or "", self._env, now=now)
        if login is None:
            raise IdentityError("sso_login_missing_or_expired")
        wanted = urlencode({"role_name": login.role_name, "account_id": login.account_id})
        headers = {"x-amz-sso_bearer_token": login.token.get_secret_value()}
        self._announce(host)
        answer = self._ask(host, "GET", f"/federation/credentials?{wanted}", headers=headers)
        found = self._json(answer).get("roleCredentials")
        if not isinstance(found, dict):
            raise IdentityError("sign_in_answer_not_readable")
        return _aws(found, ("accessKeyId", "secretAccessKey", "sessionToken", "expiration"))

    def _aws_machine(self, host: str, now: datetime) -> Credential:
        lifetime = {"X-aws-ec2-metadata-token-ttl-seconds": "300"}
        self._announce(host)
        session = self._ask(host, "PUT", "/latest/api/token", headers=lifetime).text.strip()
        if not session.isascii() or not session.isprintable():
            raise IdentityError("sign_in_answer_not_readable")
        headers = {"X-aws-ec2-metadata-token": session}
        path = "/latest/meta-data/iam/security-credentials/"
        role = self._ask(host, "GET", path, headers=headers).text.strip()
        if _ROLE_NAME.fullmatch(role) is None:
            raise IdentityError("sign_in_answer_not_readable")
        found = self._json(self._ask(host, "GET", f"{path}{quote(role)}", headers=headers))
        return _aws(found, ("AccessKeyId", "SecretAccessKey", "Token", "Expiration"))


__all__ = ["RENEW_SECONDS", "SignIn", "service_account_assertion", "sign_in_host"]
