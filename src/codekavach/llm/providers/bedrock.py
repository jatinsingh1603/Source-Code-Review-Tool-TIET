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
is signed with SigV4 (``codekavach.privacy.egress.sigv4``); the transport sends the headers
unchanged. Credentials come from the access keys of ``aws_profile`` when the
provider names one, otherwise from ``AWS_ACCESS_KEY_ID``, ``AWS_SECRET_ACCESS_KEY`` and, if set,
``AWS_SESSION_TOKEN``. An assumed role, single sign-on or the role of the machine is chosen in the
``identity`` table of the provider; the egress session then gets temporary keys for each request.
A signature is valid for about five minutes, so the lifecycle signs again right before every
attempt (``PreparedRequest.renew`` or ``sign``): a wait for budget or a retry cannot outlive one.

``sign_v4`` is tested against the published AWS example request, so the algorithm is checked
offline; a live Bedrock call has not been verified from this repository.
"""

import datetime
import hashlib
import os
from collections.abc import Callable, Mapping
from typing import Any, ClassVar, Final
from urllib.parse import quote

from pydantic import SecretStr

from codekavach.config.aws import AwsCredentials, aws_credentials, sso_role
from codekavach.config.identity import Credential, IdentityMethod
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
from codekavach.privacy.egress.sigv4 import sign_v4

SERVICE: Final = "bedrock"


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
        self._keys: AwsCredentials | None = None
        environment = os.environ if env is None else env
        self._role: tuple[str, str, str] | None = None
        if settings.identity is None:
            self._keys = aws_credentials(settings.aws_profile, environment)
            if self._keys is None:
                raise ProviderError("aws_credentials_not_available")
        elif settings.identity.method is IdentityMethod.SSO:
            self._role = sso_role(settings.aws_profile or "", environment)
        self._clock = clock or (lambda: datetime.datetime.now(datetime.UTC))

    def account(self) -> str:
        """The access key itself, or who the entry signs in as.

        The name of a profile is not enough: the shared files can give it another key, account or
        role from one scan to the next.
        """
        if self._keys is not None:
            return account_of(self._keys[0].get_secret_value())
        signed_in = super().account()
        return (
            signed_in if self._role is None else account_of("\x00".join((signed_in, *self._role)))
        )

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
        return {} if self._keys is None else self._signature(self._keys, method, url, body)

    def signed_in_headers(
        self, credential: Credential, method: str, url: str, body: bytes
    ) -> dict[str, str]:
        """The same headers with the temporary keys of a sign-in."""
        if credential.access_key is None or credential.secret_key is None:
            raise ProviderError("aws_credentials_not_available")
        keys = (credential.access_key, credential.secret_key, credential.token)
        return self._signature(keys, method, url, body)

    def _signature(
        self, keys: AwsCredentials, method: str, url: str, body: bytes
    ) -> dict[str, str]:
        access, secret, token = keys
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
            access_key=access.get_secret_value(),
            secret_key=secret.get_secret_value(),
            session_token=token.get_secret_value() if token else None,
            now=self._clock(),
        )
        return {"x-amz-content-sha256": base["x-amz-content-sha256"], **signed}
