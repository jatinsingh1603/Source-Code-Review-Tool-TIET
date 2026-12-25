"""Signing in to a cloud: each flow, its one host, renewal, and what is never shown (E22-02)."""

import base64
import hashlib
import json
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from structlog.testing import capture_logs

from codekavach.config.identity import IdentityError, IdentityMethod
from codekavach.config.models.llm import ProviderSettings, key_available
from codekavach.privacy.egress.identity import RENEW_SECONDS, SignIn, service_account_assertion

NOW = datetime(2026, 12, 24, 10, 0, tzinfo=UTC)
TOKEN = "tok-SYNTHETIC-0001"  # pragma: allowlist secret
SECRET = "app-SYNTHETIC-secret"  # pragma: allowlist secret
ROLE = "arn:aws:iam::123456789012:role/review"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def key_file(**changes: Any) -> str:
    pem = KEY.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    fields = {"client_email": "r@p.iam.example", "private_key": pem, "private_key_id": "k1"}
    return json.dumps({**fields, "token_uri": "https://oauth2.googleapis.com/token", **changes})


def vertex(method: str, **fields: Any) -> dict[str, Any]:
    options = {"project": "proj", "location": "europe-west4"}
    return {"kind": "vertex", "options": options, "identity": {"method": method}, **fields}


def azure(method: str) -> dict[str, Any]:
    identity = {"method": method, "tenant_id": "tenant-1", "client_id": "client-1"}
    base = "https://res.openai.azure.com"
    return {"kind": "azure-openai", "base_url": base, "api_key": "env:S", "identity": identity}


def bedrock(method: str, **fields: Any) -> dict[str, Any]:
    identity = {"method": method, **({"role_arn": ROLE} if method == "assume_role" else {})}
    return {"kind": "bedrock", "region": "eu-west-1", "identity": identity, **fields}


def bearer(**fields: Any) -> httpx.Response:
    headers = {"Metadata-Flavor": "Google"}
    body = {"access_token": TOKEN, "expires_in": 3600, "token_type": "Bearer", **fields}
    return httpx.Response(200, json=body, headers=headers)


class Cloud:
    """Answers the sign-in services from ``routes`` and keeps what was asked and written down."""

    def __init__(self, **routes: httpx.Response) -> None:
        self.routes = routes or {"": bearer()}
        self.asked: list[httpx.Request] = []
        self.written: list[tuple[str, str]] = []
        self.now = NOW

    def __call__(self, request: httpx.Request) -> httpx.Response:
        assert self.written, "a connection was made before its entry was written"
        self.asked.append(request)
        matching = [part for part in self.routes if part in str(request.url)]
        return self.routes[max(matching, key=len)]

    def sign_in(self, entry: dict[str, Any], env: dict[str, str] | None = None) -> SignIn:
        settings = ProviderSettings.model_validate({"model": "m", **entry})
        settings.check("p")
        return SignIn(
            settings,
            lambda method, host: self.written.append((method.value, host)),
            env={"S": SECRET, **(env or {})},
            http_transport=httpx.MockTransport(self),
            clock=lambda: self.now,
        )


AWS_ENV = {"AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE", "AWS_SECRET_ACCESS_KEY": "synthetic"}
STS = (
    "<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIA1</AccessKeyId>"
    f"<SecretAccessKey>aws+/secret</SecretAccessKey><SessionToken>{TOKEN}</SessionToken>"
    "<Expiration>2026-12-24T11:00:00Z</Expiration></Credentials></AssumeRoleResult>"
    "</AssumeRoleResponse>"
)


@pytest.fixture
def aws_home(tmp_path: Path) -> dict[str, str]:
    """A home directory in which ``aws sso login`` was run for the profile ``review``."""
    folder = tmp_path / ".aws"
    cache = folder / "sso" / "cache"
    cache.mkdir(parents=True)
    (folder / "config").write_text(
        "[profile review]\nsso_session = corp\nsso_account_id = 123456789012\n"
        "sso_role_name = Reviewer\n[sso-session corp]\nsso_region = eu-central-1\n"
        "sso_start_url = https://corp.example.org/start\n",
        encoding="utf-8",
    )
    name = hashlib.sha1(b"corp", usedforsecurity=False).hexdigest()
    login = {"accessToken": "sso-SYNTHETIC", "expiresAt": "2099-01-01T00:00:00Z"}
    (cache / f"{name}.json").write_text(json.dumps(login), encoding="utf-8")
    return {"HOME": str(tmp_path)}


def test_a_service_account_proves_itself_with_a_signed_assertion() -> None:
    cloud = Cloud()
    entry = vertex("service_account", api_key="env:SA")
    found = cloud.sign_in(entry, {"SA": key_file()}).credential()
    assert found.token.get_secret_value() == TOKEN
    assert found.expires_at == NOW + timedelta(hours=1)
    (request,) = cloud.asked
    assert (request.method, str(request.url)) == ("POST", "https://oauth2.googleapis.com/token")
    (assertion,) = parse_qs(request.content.decode())["assertion"]
    head, claims, signature = assertion.split(".")

    def decoded(part: str) -> bytes:
        return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))

    KEY.public_key().verify(
        decoded(signature), f"{head}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256()
    )
    assert json.loads(decoded(head)) == {"alg": "RS256", "typ": "JWT", "kid": "k1"}
    said = json.loads(decoded(claims))
    assert said["aud"] == "https://oauth2.googleapis.com/token"
    assert (said["iss"], said["exp"] - said["iat"]) == ("r@p.iam.example", 3600)
    assert cloud.written == [("service_account", "oauth2.googleapis.com")]


def test_the_account_of_a_google_machine_is_asked_at_the_metadata_address() -> None:
    cloud = Cloud()
    assert cloud.sign_in(vertex("metadata_server")).credential().token.get_secret_value() == TOKEN
    (request,) = cloud.asked
    assert request.url.scheme == "http" and request.url.host == "169.254.169.254"
    assert request.headers["metadata-flavor"] == "Google"
    fake = Cloud(**{"": httpx.Response(200, json={"access_token": "x", "expires_in": 60})})
    with pytest.raises(IdentityError, match="sign_in_answer_not_readable"):
        fake.sign_in(vertex("metadata_server")).credential()  # something else answers there


@pytest.mark.parametrize(
    ("method", "field"),
    [("client_secret", "client_secret"), ("workload_identity", "client_assertion")],
)
def test_an_azure_application_signs_in_to_its_tenant(method: str, field: str) -> None:
    cloud = Cloud()
    assert cloud.sign_in(azure(method)).credential().token.get_secret_value() == TOKEN
    (request,) = cloud.asked
    assert str(request.url) == "https://login.microsoftonline.com/tenant-1/oauth2/v2.0/token"
    form = {name: value for name, (value,) in parse_qs(request.content.decode()).items()}
    assert form["grant_type"] == "client_credentials"
    assert (form["client_id"], form[field]) == ("client-1", SECRET)
    assert form["scope"] == "https://cognitiveservices.azure.com/.default"
    assert ("client_secret" in form) == (method == "client_secret")


def test_a_role_is_assumed_with_a_signed_request() -> None:
    cloud = Cloud(**{"": httpx.Response(200, text=STS)})
    found = cloud.sign_in(bedrock("assume_role"), AWS_ENV).credential()
    assert found.access_key is not None and found.secret_key is not None
    assert found.access_key.get_secret_value() == "ASIA1"
    assert found.secret_key.get_secret_value() == "aws+/secret"
    assert (found.token.get_secret_value(), found.expires_at) == (TOKEN, NOW + timedelta(hours=1))
    (request,) = cloud.asked
    assert str(request.url) == "https://sts.eu-west-1.amazonaws.com/"
    assert "/20261224/eu-west-1/sts/aws4_request" in request.headers["authorization"]
    assert parse_qs(request.content.decode())["RoleArn"] == [ROLE]
    assert "synthetic" not in str(request.headers) + request.content.decode()


def test_the_login_of_aws_sso_gives_the_keys_of_its_role(aws_home: dict[str, str]) -> None:
    until = int((NOW + timedelta(hours=1)).timestamp() * 1000)
    keys = {"accessKeyId": "ASIA2", "secretAccessKey": "s", "sessionToken": TOKEN}
    answer = httpx.Response(200, json={"roleCredentials": {**keys, "expiration": until}})
    cloud = Cloud(**{"": answer})
    entry = bedrock("sso", aws_profile="review")
    found = cloud.sign_in(entry, aws_home).credential()
    assert found.expires_at == NOW + timedelta(hours=1)
    (request,) = cloud.asked
    assert request.url.host == "portal.sso.eu-central-1.amazonaws.com"
    assert dict(request.url.params) == {"role_name": "Reviewer", "account_id": "123456789012"}
    assert request.headers["x-amz-sso_bearer_token"] == "sso-SYNTHETIC"
    settings = ProviderSettings.model_validate({"model": "m", **entry})
    assert key_available(settings, aws_home) and not key_available(settings, {"HOME": "/none"})


def test_an_expired_sso_login_is_named_and_nothing_is_asked(aws_home: dict[str, str]) -> None:
    (cached,) = (Path(aws_home["HOME"]) / ".aws" / "sso" / "cache").iterdir()
    cached.write_text(
        json.dumps({"accessToken": "x", "expiresAt": "2026-12-24T09:59:59Z"}), encoding="utf-8"
    )
    cloud = Cloud()
    with pytest.raises(IdentityError, match="sso_login_missing_or_expired"):
        cloud.sign_in(bedrock("sso", aws_profile="review"), aws_home).credential()
    assert cloud.asked == [] and cloud.written == []


def test_the_role_of_an_aws_machine_needs_a_session_with_the_metadata_service() -> None:
    keys = {"AccessKeyId": "ASIA3", "SecretAccessKey": "s", "Token": TOKEN}
    cloud = Cloud(
        **{
            "/latest/api/token": httpx.Response(200, text="imds-session"),
            "/iam/security-credentials/": httpx.Response(200, text="review-role"),
            "/iam/security-credentials/review-role": httpx.Response(
                200, json={**keys, "Expiration": "2026-12-24T11:00:00Z"}
            ),
        }
    )
    assert cloud.sign_in(bedrock("instance_role")).credential().access_key is not None
    assert [request.method for request in cloud.asked] == ["PUT", "GET", "GET"]
    assert {request.url.host for request in cloud.asked} == {"169.254.169.254"}
    assert all(r.headers["x-aws-ec2-metadata-token"] == "imds-session" for r in cloud.asked[1:])
    assert cloud.written == [("instance_role", "169.254.169.254")]  # one sign-in, one entry


def test_a_key_file_cannot_send_the_assertion_elsewhere() -> None:
    cloud = Cloud()
    moved = key_file(token_uri="https://evil.example.org/token")
    with pytest.raises(IdentityError, match="sign_in_host_not_allowed"):
        cloud.sign_in(vertex("service_account", api_key="env:SA"), {"SA": moved}).credential()
    assert cloud.asked == []


@pytest.mark.parametrize("text", ["", "{", "[]", '{"client_email": 1}', key_file(private_key="x")])
def test_what_is_no_key_file_is_said_without_showing_it(text: str) -> None:
    with pytest.raises(IdentityError) as caught:
        service_account_assertion(text, NOW)
    assert str(caught.value) == "service_account_file_not_usable"
    assert caught.value.__cause__ is None


def test_a_credential_is_kept_until_shortly_before_it_runs_out() -> None:
    cloud = Cloud()
    sign_in = cloud.sign_in(azure("client_secret"))
    first = sign_in.credential()
    cloud.now = NOW + timedelta(seconds=3600 - RENEW_SECONDS - 1)
    assert sign_in.credential() is first and len(cloud.written) == 1
    cloud.now += timedelta(seconds=2)
    assert sign_in.credential() is not first
    assert len(cloud.asked) == len(cloud.written) == 2


def test_a_failed_renewal_uses_what_still_holds_and_then_nothing() -> None:
    cloud = Cloud()
    sign_in = cloud.sign_in(azure("client_secret"))
    first = sign_in.credential()
    cloud.routes = {"": httpx.Response(503)}
    cloud.now = NOW + timedelta(seconds=3590)
    assert sign_in.credential() is first
    cloud.now = NOW + timedelta(seconds=3601)
    with pytest.raises(IdentityError, match="sign_in_refused"):
        sign_in.credential()


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (httpx.Response(401, json={"error": SECRET}), "sign_in_refused"),
        (httpx.Response(302, headers={"location": "https://evil.example.org"}), "sign_in_refused"),
        (httpx.Response(200, text="<html>"), "sign_in_answer_not_readable"),
        (httpx.Response(200, json={"access_token": TOKEN}), "sign_in_answer_not_readable"),
        (httpx.Response(200, content=b" " * 70_000), "sign_in_answer_not_readable"),
        (bearer(expires_in=0), "sign_in_answer_already_expired"),
        (bearer(access_token="tok\r\nx-other: 1"), "sign_in_answer_not_readable"),
        (bearer(access_token="töken"), "sign_in_answer_not_readable"),
    ],
)
def test_an_answer_that_cannot_be_used_is_a_reason_and_no_text(
    answer: httpx.Response, reason: str
) -> None:
    cloud = Cloud(**{"": answer})
    with pytest.raises(IdentityError) as caught:
        cloud.sign_in(azure("client_secret")).credential()
    assert str(caught.value) == reason
    assert len(cloud.asked) == 1  # a redirect is not followed


def test_without_an_entry_in_the_record_there_is_no_connection() -> None:
    cloud = Cloud()
    sign_in = cloud.sign_in(azure("client_secret"))

    def full(method: IdentityMethod, host: str) -> None:
        raise OSError("disk full")

    sign_in._record = full
    with pytest.raises(IdentityError, match="sign_in_not_recorded"):
        sign_in.credential()
    assert cloud.asked == []


def test_no_secret_is_in_a_log_line_or_a_repr() -> None:
    cloud = Cloud()
    with capture_logs() as logs:
        sign_in = cloud.sign_in(azure("client_secret"))
        found = sign_in.credential()
        cloud.routes = {"": httpx.Response(400, json={"error": TOKEN})}
        cloud.now = NOW + timedelta(hours=2)
        with pytest.raises(IdentityError) as caught:
            sign_in.credential()
    shown = f"{logs!r} {sign_in!r} {found!r} {caught.value!r}"
    assert logs and TOKEN not in shown and SECRET not in shown


@pytest.mark.parametrize(
    ("entry", "name"),
    [
        (vertex("client_secret"), "identity.method"),
        (vertex("service_account"), "api_key"),
        (vertex("metadata_server", api_key="env:S"), "api_key"),
        ({**azure("client_secret"), "identity": {"method": "client_secret"}}, "tenant_id"),
        ({**bedrock("assume_role"), "identity": {"method": "assume_role"}}, "role_arn"),
        (bedrock("sso"), "aws_profile"),
        (bedrock("instance_role", aws_profile="x"), "aws_profile"),
    ],
)
def test_an_identity_that_cannot_work_is_a_configuration_error(
    entry: dict[str, Any], name: str
) -> None:
    make: Callable[[], ProviderSettings] = lambda: ProviderSettings.model_validate(  # noqa: E731
        {"model": "m", **entry}
    )
    with pytest.raises(ValueError, match=name):
        make().check("p")


class Endless(httpx.SyncByteStream):
    """An answer without an end."""

    read = 0

    def __iter__(self) -> Iterator[bytes]:
        while True:
            self.read += 1024
            yield b" " * 1024


def test_an_answer_without_an_end_is_given_up() -> None:
    body = Endless()
    cloud = Cloud(**{"": httpx.Response(200, stream=body)})
    with pytest.raises(IdentityError, match="sign_in_answer_not_readable"):
        cloud.sign_in(azure("client_secret")).credential()
    assert body.read <= 128 * 1024


def test_a_stored_login_that_no_header_can_hold_is_a_reason_and_no_text(
    aws_home: dict[str, str],
) -> None:
    (stored,) = (Path(aws_home["HOME"]) / ".aws" / "sso" / "cache").iterdir()
    login = {"accessToken": "sso-SYNTHETIC-é", "expiresAt": "2099-01-01T00:00:00Z"}
    stored.write_text(json.dumps(login), encoding="utf-8")
    cloud = Cloud()
    with pytest.raises(IdentityError) as caught:
        cloud.sign_in(bedrock("sso", aws_profile="review"), aws_home).credential()
    assert str(caught.value) == "sign_in_secret_not_usable"
    assert cloud.asked == []
