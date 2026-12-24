"""The AWS Bedrock adapter: the Converse API, signed with Signature Version 4 (E22-02).

Owning epic: E22.

``POST https://bedrock-runtime.<region>.amazonaws.com/model/<model-id>/converse``. The verdict
schema goes into ``outputConfig.textFormat`` (as a JSON string, which is what Converse takes) and
the answer is the text of the reply. ``options.structured_mode`` can pin a tool route instead:
``tool`` offers a strict ``record_verdict`` tool, ``forced_tool`` also names it in
``toolChoice``, for models without structured output. When a model refuses the schema the lifecycle
steps down as for the Anthropic API. An answer that could not be held to the schema is a 400 here;
it is treated as the stop reason of the Anthropic API is: discarded and asked for again.

**Signing.** No AWS SDK: it would bring its own HTTP client, and ADR-0003 allows one. The request
is signed here with SigV4 (HMAC-SHA256 from the standard library); the transport sends the headers
unchanged. Credentials come from the access keys of ``aws_profile`` when the
provider names one, otherwise from ``AWS_ACCESS_KEY_ID``, ``AWS_SECRET_ACCESS_KEY`` and, if set,
``AWS_SESSION_TOKEN``. SSO, assumed roles and instance roles are not resolved: export the
variables, for example with ``aws configure export-credentials``.
A signature is valid for about five minutes, so the lifecycle signs again right before every
attempt (``PreparedRequest.renew``): a wait for budget or a retry cannot outlive one.

``sign_v4`` is tested against the published AWS example request, so the algorithm is checked
offline; a live Bedrock call has not been verified from this repository.
"""

import datetime
import hashlib
import hmac
import os
from collections.abc import Callable, Mapping
from typing import Any, ClassVar, Final
from urllib.parse import quote, urlsplit

from pydantic import SecretStr

from codekavach.config.aws import aws_credentials
from codekavach.config.models.llm import ProviderKind, ProviderSettings
from codekavach.llm.providers.anthropic_api import (
    CLAUDE_EFFORTS,
    CLAUDE_MODES,
    CLAUDE_WEAKER_MODES,
)
from codekavach.llm.providers.base import ProviderCapabilities, ProviderError, StructuredMode
from codekavach.llm.providers.http import (
    TOOL_DESCRIPTION,
    TOOL_NAME,
    HttpProvider,
    account_of,
    schema_name,
)
from codekavach.llm.providers.request import RequestSettings
from codekavach.llm.schema.dialect import SchemaDialect
from codekavach.llm.schema.portable import canonical_text
from codekavach.llm.tasks.base import ReviewTask

SERVICE: Final = "bedrock"
ALGORITHM: Final = "AWS4-HMAC-SHA256"


def _hmac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).digest()


def _canonical_query(query: str) -> str:
    if not query:
        return ""
    pairs = []
    for part in query.split("&"):
        name, _, value = part.partition("=")
        pairs.append((quote(name, safe="-_.~"), quote(value, safe="-_.~")))
    return "&".join(f"{name}={value}" for name, value in sorted(pairs))


def sign_v4(
    *,
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes,
    region: str,
    service: str,
    access_key: str,
    secret_key: str,
    session_token: str | None = None,
    now: datetime.datetime,
) -> dict[str, str]:
    """The SigV4 headers for a request: ``authorization``, ``x-amz-date`` and the body hash.

    ``headers`` are the headers that will be sent besides ``host``; all of them are signed.
    The canonical URI encodes each path segment once more, as AWS requires for every service
    except S3.
    """
    parts = urlsplit(url)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(body).hexdigest()
    signed: dict[str, str] = {name.lower(): value.strip() for name, value in headers.items()}
    signed["host"] = parts.netloc
    signed["x-amz-date"] = amz_date
    if session_token:
        signed["x-amz-security-token"] = session_token
    names = sorted(signed)
    canonical_headers = "".join(f"{name}:{signed[name]}\n" for name in names)
    signed_names = ";".join(names)
    path = parts.path or "/"
    canonical_uri = "/".join(quote(segment, safe="-_.~") for segment in path.split("/"))
    canonical = "\n".join(
        (
            method.upper(),
            canonical_uri,
            _canonical_query(parts.query),
            canonical_headers,
            signed_names,
            payload_hash,
        )
    )
    scope = f"{date}/{region}/{service}/aws4_request"
    to_sign = "\n".join(
        (ALGORITHM, amz_date, scope, hashlib.sha256(canonical.encode("utf-8")).hexdigest())
    )
    key = _hmac(
        _hmac(_hmac(_hmac(f"AWS4{secret_key}".encode(), date), region), service), "aws4_request"
    )
    signature = hmac.new(key, to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    result = {
        "authorization": (
            f"{ALGORITHM} Credential={access_key}/{scope}, "
            f"SignedHeaders={signed_names}, Signature={signature}"
        ),
        "x-amz-date": amz_date,
    }
    if session_token:
        result["x-amz-security-token"] = session_token
    return result


class BedrockProvider(HttpProvider):
    """Bedrock Converse with the verdict schema as the output format."""

    kind: ClassVar[ProviderKind] = ProviderKind.BEDROCK
    capabilities = ProviderCapabilities(
        structured_output=True,
        context_window=200_000,
        tool_calling=True,
        structured_modes=CLAUDE_MODES,
    )
    efforts: ClassVar[frozenset[str]] = CLAUDE_EFFORTS
    weaker_modes: ClassVar[Mapping[str, str]] = CLAUDE_WEAKER_MODES
    dialect: ClassVar[SchemaDialect] = SchemaDialect.BEDROCK
    needs_key: ClassVar[bool] = False
    signs_requests: ClassVar[bool] = True

    def __init__(
        self,
        provider_id: str,
        settings: ProviderSettings,
        *,
        api_key: SecretStr | None = None,
        model: str | None = None,
        request: RequestSettings | None = None,
        env: Mapping[str, str] | None = None,
        clock: Callable[[], datetime.datetime] | None = None,
    ) -> None:
        if not settings.region:
            raise ProviderError("bedrock_needs_region")
        self._region = settings.region
        super().__init__(provider_id, settings, api_key=api_key, model=model, request=request)
        found = aws_credentials(settings.aws_profile, os.environ if env is None else env)
        if found is None:
            raise ProviderError("aws_credentials_not_available")
        self._access, self._secret, self._token = found
        self._clock = clock or (lambda: datetime.datetime.now(datetime.UTC))

    def account(self) -> str:
        """The named profile, or the access key that the variables hold."""
        profile = self._settings.aws_profile
        return account_of(f"profile {profile}" if profile else self._access.get_secret_value())

    def url(self) -> str:
        """``<base>/model/<model-id>/converse``; the model id is percent-encoded."""
        return f"{self._base}/model/{quote(self._model, safe='')}/converse"

    def body(
        self, task: ReviewTask, system: str, prompt: str, request: RequestSettings
    ) -> dict[str, Any]:
        """One user message, the system text and the schema; ``converse`` does not stream."""
        mode = request.structured_mode
        inference: dict[str, Any] = {"maxTokens": request.max_output_tokens}
        if request.temperature is not None:
            inference["temperature"] = request.temperature
        document: dict[str, Any] = {
            "system": [{"text": self.system_text(task, system, request)}],
            "messages": [{"role": "user", "content": [{"text": prompt}]}],
            "inferenceConfig": inference,
        }
        output: dict[str, Any] = {}
        if mode == StructuredMode.JSON_SCHEMA:
            named = {"name": schema_name(task), "schema": canonical_text(self.schema(task))}
            output["textFormat"] = {"type": "json_schema", "structure": {"jsonSchema": named}}
        elif mode in {StructuredMode.TOOL, StructuredMode.FORCED_TOOL}:
            forced = mode == StructuredMode.FORCED_TOOL
            spec: dict[str, Any] = {
                "name": TOOL_NAME,
                "description": TOOL_DESCRIPTION,
                "inputSchema": {"json": self.schema(task)},
            }
            if not forced:
                spec["strict"] = True
            document["toolConfig"] = {
                "tools": [{"toolSpec": spec}],
                "toolChoice": {"tool": {"name": TOOL_NAME}} if forced else {"auto": {}},
            }
        if request.reasoning_effort is not None:
            output["effort"] = request.reasoning_effort
        if output:
            document["outputConfig"] = output
        return document

    def auth_headers(self, method: str, url: str, body: bytes) -> dict[str, str]:
        """SigV4 headers over the content type, the accept header and the body."""
        base = {
            "content-type": "application/json",
            "accept": "application/json",
            "x-amz-content-sha256": hashlib.sha256(body).hexdigest(),
        }
        signed = sign_v4(
            method=method,
            url=url,
            headers=base,
            body=body,
            region=self._region,
            service=SERVICE,
            access_key=self._access.get_secret_value(),
            secret_key=self._secret.get_secret_value(),
            session_token=self._token.get_secret_value() if self._token else None,
            now=self._clock(),
        )
        return {"x-amz-content-sha256": base["x-amz-content-sha256"], **signed}
