"""Request bodies of the REST API (Pydantic v2).

Owning epic: E32.

Responses are plain JSON objects documented in ``docs/api.md``; request bodies are validated here
so a malformed request is refused with 422 and a ``validation_error`` code before a handler runs.
"""

from datetime import date
from typing import Annotated, Final, Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints

RoleName = Literal["admin", "auditor", "developer", "viewer"]
LevelName = Literal["L0", "L1", "L2", "L3", "L4"]
WireName = Literal[
    "openai-chat",
    "openai-responses",
    "anthropic-messages",
    "gemini-generate-content",
    "ollama-chat",
    "azure-openai",
]
StatusName = Literal["open", "confirmed", "false_positive", "accepted_risk", "fixed"]
ReasonName = Literal[
    "test_code", "framework_protects", "trusted_input", "accepted_risk", "wrong_rule"
]
"""Why a finding needs no fix; the values of ``DismissalReason``."""


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginBody(_Body):
    """``POST /auth/login``."""

    username: str = Field(min_length=1, max_length=256)  # or the account's e-mail address
    password: str = Field(min_length=1, max_length=256)
    remember: bool = False  # keep the cookies when the browser closes, until the token expires
    # "cookie": the answer leaves the token out, so that no script in a browser ever holds it.
    session: Literal["token", "cookie"] = "token"


class SourceBody(_Body):
    """Where a project's code comes from."""

    type: Literal["path", "git", "github", "upload", "sample"]
    path: str | None = Field(default=None, max_length=4096)
    url: str | None = Field(default=None, max_length=2048)
    ref: str | None = Field(default=None, max_length=256)


class ProjectCreate(_Body):
    """``POST /projects``."""

    name: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=4000)
    source: SourceBody
    restricted: bool = False  # shown to its members, administrators and auditors only


class ProjectAccessBody(_Body):
    """``PUT /projects/{id}/access``."""

    restricted: bool


class ProjectUpdate(_Body):
    """``PATCH /projects/{id}``."""

    name: str | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=4000)
    source: SourceBody | None = None


class ProtectCodeBody(_Body):
    """``POST /projects/{id}/protected/code``."""

    path: str = Field(min_length=1, max_length=1024)
    label: str = Field(default="protected code", min_length=1, max_length=64)
    action: Literal["block", "l4"] = "block"


class ProtectValuesBody(_Body):
    """``POST /projects/{id}/protected/values``: one value per line."""

    values: SecretStr = Field(min_length=1, max_length=4_000_000)
    label: str = Field(default="protected values", min_length=1, max_length=64)


class ScanCreate(_Body):
    """``POST /projects/{id}/scans``."""

    privacy_level: LevelName | None = None
    provider: str | None = Field(default=None, max_length=64)
    model: str | None = Field(default=None, max_length=128)
    send: bool | None = None
    rules: list[str] | None = None
    # Quick review: the model reviews only the N most severe candidates (0 = all; unset = the
    # provider's default, 8 for agentrouter). The rest keep their deterministic evidence.
    review_limit: int | None = Field(default=None, ge=0, le=100_000)
    # Discovery: the model also looks at up to N functions where no rule fired, and says what it
    # sees there (0 = off; unset = as configured in llm.tasks). It discloses more code.
    discovery_limit: int | None = Field(default=None, ge=0, le=500)
    # "diff" compares the code with a base: ``diff_ref`` (a branch, tag or commit of the project's
    # repository), else the latest completed scan of everything. Everything is analysed; only what
    # the change introduced or exposed is reviewed by the model.
    mode: Literal["full", "diff"] = "full"
    diff_ref: str | None = Field(default=None, min_length=1, max_length=255)


class FindingPatch(_Body):
    """``PATCH /findings/{id}``."""

    status: StatusName | None = None
    # With false_positive or accepted_risk: why. A comment says it in words, one of them is needed.
    reason: ReasonName | None = None
    comment: str | None = Field(default=None, max_length=4000)
    assignee: str | None = Field(default=None, max_length=64)
    # Required with a change to accepted_risk: the last day it holds (the finding opens after it).
    risk_expires_on: date | None = None


class BulkTriage(_Body):
    """``POST /findings/bulk``: one status, one assignee or both for up to 200 findings."""

    ids: list[str] = Field(min_length=1, max_length=200)
    status: StatusName | None = None
    reason: ReasonName | None = None
    # A user name of the organisation; empty takes the assignment away.
    assignee: str | None = Field(default=None, max_length=64)
    # Needed with a status: empty is then refused with reason_required.
    comment: str = Field(default="", max_length=4000)
    risk_expires_on: date | None = None


class DecisionBody(_Body):
    """``POST /findings/{id}/decisions``: a proposal, about this finding or about more like it."""

    kind: Literal["finding", "rule", "sanitiser", "guard"]
    reason: ReasonName
    note: str = Field(default="", max_length=4000)
    expires_on: date
    cwe: int | None = Field(default=None, ge=1, le=100_000)  # else the finding's first
    path: str | None = Field(default=None, min_length=1, max_length=512)  # kind rule
    function: str | None = Field(default=None, min_length=1, max_length=256)  # the other two
    function_file: str | None = Field(default=None, min_length=1, max_length=1024)


class DecisionAnswer(_Body):
    """``POST /decisions/{id}/approve``, ``reject`` or ``withdraw``."""

    comment: str = Field(default="", max_length=4000)


class VaultDestroyBody(_Body):
    """``POST /vault/{scan_id}/destroy``: the vault's own confirmation token."""

    confirm: str = Field(min_length=1, max_length=128)


PrintedText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class SettingsBody(BaseModel):
    """``PUT /settings`` (unknown keys are ignored)."""

    model_config = ConfigDict(extra="ignore")

    default_provider: str | None = None
    default_model: str | None = None
    default_privacy_level: LevelName | None = None
    # The model on the client's own network that reviews what may not leave; null for none.
    local_provider: str | None = Field(default=None, max_length=64)
    local_routing: Literal["by_level", "local_first"] | None = None
    # Trimmed. Empty means not set: the reports then name nobody under "Prepared by".
    org_name: Annotated[str, StringConstraints(strip_whitespace=True, max_length=200)] | None = None
    report_title: str | None = Field(default=None, max_length=200)
    classification: str | None = Field(default=None, max_length=64)
    send_by_default: bool | None = None
    provider_key_refs: dict[str, str] | None = None


class ReportTextBody(_Body):
    """``PUT /settings/report``: what the reports of the acting organisation print."""

    # Empty means nobody: the reports then have no "Prepared by" line.
    org_name: Annotated[str, StringConstraints(strip_whitespace=True, max_length=200)] | None = None
    report_title: PrintedText | None = Field(default=None, max_length=200)
    classification: PrintedText | None = Field(default=None, max_length=64)


class ProviderTestBody(BaseModel):
    """``POST /providers/{id}/test`` (optional)."""

    model_config = ConfigDict(extra="ignore")

    model: str | None = Field(default=None, max_length=128)


class ProviderTermsBody(_Body):
    """What the operator read about a provider's handling of payloads."""

    operator: str = Field(min_length=1, max_length=120)
    hosting: Literal["self", "vendor", "aggregator"] = "vendor"
    retention_days: int | None = Field(default=None, ge=0, le=36_500)  # None: not known
    training: Literal["no", "depends", "unknown"] = "unknown"
    note: str | None = Field(default=None, max_length=600)
    docs_url: str | None = Field(default=None, max_length=500, pattern=r"^https://[!-~]+$")
    checked: date | None = None


class ProviderDefinitionBody(_Body):
    """``POST /providers/definitions`` and ``PUT /providers/definitions/{id}``.

    Either ``preset`` (a hosted service at its own address) or ``wire`` and ``endpoint``.
    """

    preset: str | None = Field(default=None, max_length=32)
    wire: WireName | None = None
    endpoint: str | None = Field(default=None, max_length=500, pattern=r"^https?://")
    allow_insecure_http: bool = False
    azure_deployment: str | None = Field(default=None, max_length=128, pattern=r"^[\w.-]+$")
    api_version: str | None = Field(default=None, max_length=32, pattern=r"^[\w.-]+$")
    model: str = Field(max_length=128, pattern=r"^[A-Za-z0-9][\w.:/@-]*$")
    enabled: bool = True
    # A reference, ``none``, or unset for the variable that belongs to this provider.
    key: str | None = Field(default=None, max_length=512)
    trust_tier: Literal["local", "private", "public"] = "public"
    zero_retention: bool = False
    terms: ProviderTermsBody | None = None
    price_input_per_mtok: float | None = Field(default=None, ge=0, le=100_000)
    price_output_per_mtok: float | None = Field(default=None, ge=0, le=100_000)
    max_output_tokens: int | None = Field(default=None, ge=64, le=65_536)


class NewProviderBody(ProviderDefinitionBody):
    """``POST /providers/definitions``."""

    id: str = Field(min_length=1, max_length=32)


class PolicyBody(_Body):
    """``PUT /policy``."""

    toml: str = Field(max_length=200_000)


# Empty (not set) or one plausible address; the server sends no mail, so this only catches typos.
EMAIL_PATTERN: Final = r"^$|^[^@\s]+@[^@\s]+\.[^@\s]+$"


class UserCreate(_Body):
    """``POST /users``."""

    username: str = Field(min_length=2, max_length=64, pattern=r"^[A-Za-z0-9_.@-]+$")
    password: str = Field(min_length=10, max_length=256)
    role: RoleName = "viewer"
    full_name: str = Field(default="", max_length=128)
    display_name: str | None = Field(default=None, max_length=128)
    email: str = Field(default="", max_length=256, pattern=EMAIL_PATTERN)
    # The administrator chose the password, so it is temporary unless they say otherwise.
    must_change_password: bool = True


class UserUpdate(_Body):
    """``PATCH /users/{id}``."""

    password: str | None = Field(default=None, min_length=10, max_length=256)
    role: RoleName | None = None
    full_name: str | None = Field(default=None, max_length=128)
    display_name: str | None = Field(default=None, max_length=128)
    email: str | None = Field(default=None, max_length=256, pattern=EMAIL_PATTERN)
    active: bool | None = None
    # With a new password: whether it is temporary (default: yes, for anybody but yourself).
    must_change_password: bool | None = None


class GithubSyncBody(_Body):
    """``POST /scans/{id}/sync/github``."""

    # Neither part is "." or "..": the name becomes part of the path that the token is sent to.
    repo: str = Field(
        pattern=r"^[A-Za-z0-9_-]+/\.{0,2}[A-Za-z0-9_-][A-Za-z0-9_.-]*$", max_length=200
    )
    token_ref: str | None = Field(default=None, max_length=256)
    dry_run: bool = True
    finding_ids: list[str] | None = Field(default=None, max_length=500)


class ViewCreate(_Body):
    """``POST /views``: a named set of findings filters."""

    name: str = Field(min_length=1, max_length=128)
    filters: dict[str, str | None] = Field(default_factory=dict)


class TokenCreate(_Body):
    """``POST /me/tokens``: a personal API token."""

    name: str = Field(min_length=1, max_length=128)
    expires_in_days: int | None = Field(default=90, ge=1, le=730)


class ProfileUpdate(_Body):
    """``PATCH /me``: the caller's own name and e-mail address."""

    display_name: str | None = Field(default=None, max_length=128)
    email: str | None = Field(default=None, max_length=256, pattern=EMAIL_PATTERN)


class PasswordChange(_Body):
    """``POST /me/password``: the caller's own password, confirmed with the current one."""

    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=10, max_length=256)


class PreferencesBody(BaseModel):
    """``PATCH /me/preferences``: display preferences (unknown keys are refused)."""

    model_config = ConfigDict(extra="forbid")

    density: Literal["comfortable", "compact"] | None = None
    reduce_motion: bool | None = None
    time_zone: str | None = Field(default=None, max_length=64)
    date_format: Literal["long", "iso"] | None = None


class NotificationsBody(BaseModel):
    """``PATCH /me/notifications``: event to ``{in_app: bool}``, what the bell shows."""

    model_config = ConfigDict(extra="forbid")

    events: dict[str, dict[str, bool]] = Field(default_factory=dict)


class PolicyValidateBody(_Body):
    """``POST /policy/validate``."""

    toml: str = Field(max_length=200_000)
    project_id: str | None = Field(default=None, max_length=64)


class RoleBody(_Body):
    """``PUT /users/{id}/role``."""

    role: RoleName


class VaultKeyBody(_Body):
    """``PUT /orgs/{id}/vault-key``: who holds the key of the organisation's vaults."""

    vault_key_custody: Literal["operator", "tenant_passphrase", "external_kms"] = "operator"
    vault_key_ref: str | None = Field(default=None, max_length=256)
    vault_key_id: str | None = Field(default=None, pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class TenantCreate(VaultKeyBody):
    """``POST /orgs``."""

    name: str = Field(min_length=1, max_length=128)
    slug: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")


class MemberBody(_Body):
    """``PUT /orgs/{id}/members/{user_id}``."""

    role: RoleName


class ProviderKeyBody(_Body):
    """``PUT /providers/{id}/key``: the key is sealed at once and never returned."""

    api_key: str = Field(min_length=8, max_length=512)
    # The model to ask for when a scan names none; needed for a provider without a default model.
    model: str | None = Field(default=None, max_length=128, pattern=r"^[A-Za-z0-9][\w.:/@-]*$")


class EvaluationRunBody(_Body):
    """``POST /evaluation/run``."""

    levels: list[LevelName] | None = Field(default=None, max_length=5)
    limit: int | None = Field(default=None, ge=1, le=10_000)
