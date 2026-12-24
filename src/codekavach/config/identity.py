"""How CodeKavach signs in to a cloud when a provider entry names an identity and no key.

Owning epic: E22. Governed by ``docs/adr/ADR-0003-exception-cloud-sign-in.md``.

A provider's ``identity`` table replaces a long-lived or hand-exported key by a short-lived one
that CodeKavach asks the cloud for during a scan. This module holds the settings and the shape of
the result; the one module that contacts a cloud for it is
``codekavach.privacy.egress.identity``.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from types import MappingProxyType
from typing import Final

from pydantic import Field, SecretStr

from codekavach.config.models.base import SectionModel


class IdentityMethod(StrEnum):
    """The sign-in flows, each of one cloud."""

    SERVICE_ACCOUNT = "service_account"  # Vertex: a service-account key file
    METADATA_SERVER = "metadata_server"  # Vertex: the account of the machine
    # Azure: an application and its secret
    CLIENT_SECRET = "client_secret"  # noqa: S105 - a name  # pragma: allowlist secret
    WORKLOAD_IDENTITY = "workload_identity"  # Azure: an application and a federated token
    ASSUME_ROLE = "assume_role"  # Bedrock: a role, with the keys of the profile or the variables
    SSO = "sso"  # Bedrock: the login of ``aws sso login``
    INSTANCE_ROLE = "instance_role"  # Bedrock: the role of the machine


class ProviderIdentity(SectionModel):
    """``[llm.providers.<id>.identity]``: sign in to the cloud instead of using a fixed key."""

    method: IdentityMethod = Field(
        description=(
            "How to sign in: service_account or metadata_server (vertex), client_secret or "
            "workload_identity (azure-openai), assume_role, sso or instance_role (bedrock)."
        )
    )
    tenant_id: str | None = Field(
        default=None,
        pattern=r"^[A-Za-z0-9.-]{1,64}$",
        description="Entra tenant (client_secret, workload_identity).",
    )
    client_id: str | None = Field(
        default=None,
        pattern=r"^[A-Za-z0-9-]{1,64}$",
        description="Application id (client_secret, workload_identity).",
    )
    role_arn: str | None = Field(
        default=None,
        pattern=r"^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+$",
        max_length=600,
        description="Role to assume (assume_role).",
    )


@dataclass(frozen=True, slots=True)
class _Rule:
    kind: str
    secret: bool  # ``api_key`` names a secret that the sign-in itself needs
    fields: tuple[str, ...] = ()


_AZURE: Final = ("tenant_id", "client_id")
RULES: Final[Mapping[IdentityMethod, _Rule]] = MappingProxyType(
    {
        IdentityMethod.SERVICE_ACCOUNT: _Rule("vertex", secret=True),
        IdentityMethod.METADATA_SERVER: _Rule("vertex", secret=False),
        IdentityMethod.CLIENT_SECRET: _Rule("azure-openai", secret=True, fields=_AZURE),
        IdentityMethod.WORKLOAD_IDENTITY: _Rule("azure-openai", secret=True, fields=_AZURE),
        IdentityMethod.ASSUME_ROLE: _Rule("bedrock", secret=False, fields=("role_arn",)),
        IdentityMethod.SSO: _Rule("bedrock", secret=False),
        IdentityMethod.INSTANCE_ROLE: _Rule("bedrock", secret=False),
    }
)


def problem_with(
    identity: ProviderIdentity, kind: str, *, has_key: bool, has_profile: bool
) -> tuple[str, str] | None:
    """The field and the reason why ``identity`` cannot work for a provider, or ``None``."""
    method, rule = identity.method, RULES[identity.method]
    if rule.kind != kind:
        return "identity.method", f"{method} is for kind {rule.kind}"
    wrong: list[tuple[str, str]] = []

    def expect(name: str, *, given: bool, needed: bool) -> None:
        if given != needed:
            wrong.append((name, f"is {'needed' if needed else 'not used'} with method {method}"))

    expect("api_key", given=has_key, needed=rule.secret)
    for name in ("tenant_id", "client_id", "role_arn"):
        given = getattr(identity, name) is not None
        expect(f"identity.{name}", given=given, needed=name in rule.fields)
    if method is not IdentityMethod.ASSUME_ROLE:  # which takes the variables without a profile
        expect("aws_profile", given=has_profile, needed=method is IdentityMethod.SSO)
    return wrong[0] if wrong else None


class IdentityError(Exception):
    """Signing in failed; the message is a reason code and holds nothing of a secret."""


@dataclass(frozen=True, slots=True, repr=False)
class Credential:
    """What a sign-in gave: a bearer token, or the three parts of temporary AWS keys."""

    token: SecretStr  # the bearer token, or the AWS session token
    expires_at: datetime
    access_key: SecretStr | None = None
    secret_key: SecretStr | None = None

    def __repr__(self) -> str:
        return "Credential(<redacted>)"


__all__ = [
    "RULES",
    "Credential",
    "IdentityError",
    "IdentityMethod",
    "ProviderIdentity",
    "problem_with",
]
