"""The ``[integrations]`` section: GitHub sync and the MCP server (E34 and E35 implement).

Owning epic: E03.

Every integration writes vulnerability details to a remote system, so the defaults are inert:
nothing is enabled and ``dry_run`` starts as true. The whole section is restricted in untrusted
project configuration (E03-25), because whoever controls the target repository, API host or token
receives the client's findings. Tokens are secret references only (ADR decision D4). There is no
auto-fix or pull-request vocabulary: the project never modifies client code.
"""

import re
from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import AnyHttpUrl, Field, field_validator, model_validator

from codekavach.config.cron import Cron
from codekavach.config.keys import SecretRef
from codekavach.config.models.base import INVALID, SectionModel, bounds, in_range
from codekavach.core.models import Severity

PREREQUISITE = "[CK-CFG-036]"
BAD_URL = "[CK-CFG-034]"
_REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]{1,39}/[A-Za-z0-9_.-]{1,100}$")
_LABELS_PREFIX = re.compile(r"^[a-z0-9-]{1,30}$")


class GitHubSettings(SectionModel):
    """Issue sync, Projects v2 sync, SARIF upload and check runs on GitHub."""

    enabled: bool = Field(
        default=False,
        description=(
            "Master switch of the GitHub integration; while it is false nothing connects to GitHub."
        ),
    )
    repository: str | None = Field(
        default=None, description="Target repository written as owner/name."
    )
    api_url: AnyHttpUrl = Field(
        default=AnyHttpUrl("https://api.github.com"),
        description="API base URL; GitHub Enterprise Server is allowed, https only.",
    )
    token: SecretRef | None = Field(
        default=None,
        description="Secret reference to the token; env:GITHUB_TOKEN or env:GH_TOKEN when unset.",
    )
    dry_run: bool = Field(
        default=True,
        description=(
            "Show the intended writes without performing them; --apply overrides it for one run."
        ),
    )
    issue_sync: bool = Field(
        default=False, description="Raise one issue per finding when --issues is not given."
    )
    close_resolved: bool = Field(
        default=True, description="Close issues whose finding no longer appears."
    )
    min_severity_for_issues: Severity = Field(
        default=Severity.MEDIUM, description="Lowest severity for which an issue is raised."
    )
    max_issues_per_run: Annotated[
        int, in_range(1, 500, "integrations.github.max_issues_per_run")
    ] = Field(
        default=50,
        description="Largest number of issues created or updated in one run.",
        json_schema_extra=bounds(1, 500),
    )
    labels_prefix: str = Field(
        default="codekavach", description="Prefix of the labels the integration applies."
    )
    project_owner: str | None = Field(
        default=None, description="Organisation or user that owns the Projects v2 board."
    )
    project_number: int | None = Field(
        default=None, ge=1, description="Number of the Projects v2 board."
    )
    public_repo_ack: bool = Field(
        default=False,
        description=(
            "Allow finding issues in a public repository; without it a public repository gets "
            "nothing."
        ),
    )
    detail_level: Literal["full", "minimal"] = Field(
        default="full",
        description=(
            "full writes the evidence, impact and remediation; minimal writes title, severity, "
            "CWE, path and a pointer to the internal report."
        ),
    )
    group_below: Severity = Field(
        default=Severity.LOW,
        description="Findings below this severity share one issue per CWE instead of one each.",
    )
    parent_issue: bool = Field(
        default=False,
        description="Raise one parent issue per audit and attach each finding issue to it.",
    )
    advisory_mode: bool = Field(
        default=False,
        description=(
            "Raise critical and high findings as draft repository security advisories, which "
            "only maintainers can read; needs the repository security advisories permission."
        ),
    )
    sarif_upload: bool = Field(
        default=False, description="Upload SARIF to code scanning when --sarif is not given."
    )
    checks: bool = Field(
        default=False, description="Create a check run with annotations when --checks is not given."
    )
    max_review_comments: Annotated[
        int, in_range(0, 100, "integrations.github.max_review_comments")
    ] = Field(
        default=20,
        description=(
            "Largest number of open comments on the lines of one pull request, the most severe "
            "findings first; the summary comment lists the others."
        ),
        json_schema_extra=bounds(0, 100),
    )
    review_detail: Literal["auto", "full", "minimal"] = Field(
        default="auto",
        description=(
            "Detail of the comments on a pull request: auto is minimal in a public repository and "
            "in an exported report, and detail_level elsewhere."
        ),
    )

    app_id: int | None = Field(
        default=None,
        ge=1,
        description=(
            "Id of your GitHub App. Setting it makes codekavach serve answer the App's webhooks."
        ),
    )
    app_private_key: SecretRef | None = Field(
        default=None,
        description=(
            "Secret reference to the App's private key in PEM form. The server reads it at its "
            "start and takes a variable that holds it out of its environment."
        ),
    )
    webhook_secret: SecretRef | None = Field(
        default=None,
        description="Secret reference to the secret that signs the App's webhooks.",
    )
    installation_id: int | None = Field(
        default=None,
        ge=1,
        description="The installation of the App this server works for; events of others are "
        "ignored.",
    )
    schedule_cron: str | None = Field(
        default=None,
        description=(
            "When the App scans the default branch of every repository of the installation: five "
            "cron fields in UTC, such as 0 3 * * 1. Unset: never."
        ),
    )
    allow_repo_config: bool = Field(
        default=True,
        description=(
            "Let .github/codekavach.yml on a repository's default branch choose include, exclude, "
            "profile and fail_on of the App's scans. It can set nothing else."
        ),
    )
    app_model_review: bool = Field(
        default=False,
        description=(
            "Let the server's default provider review what the App scans, at the server's default "
            "privacy level. A change from a fork is never sent to a model."
        ),
    )
    app_comments: bool = Field(
        default=True,
        description="Comment on the change besides the check run that the App always creates.",
    )
    app_max_concurrent_scans: Annotated[
        int, in_range(1, 16, "integrations.github.app_max_concurrent_scans")
    ] = Field(
        default=2,
        description="Largest number of scans the App runs at a time; the others wait.",
        json_schema_extra=bounds(1, 16),
    )

    @field_validator("schedule_cron")
    @classmethod
    def _check_schedule(cls, value: str | None) -> str | None:
        if value is not None:
            try:
                Cron.parse(value)
            except ValueError as error:
                raise ValueError(f"{INVALID} integrations.github.schedule_cron: {error}") from None
        return value

    @field_validator("repository")
    @classmethod
    def _check_repository(cls, value: str | None) -> str | None:
        if value is not None and not _REPOSITORY.match(value):
            raise ValueError(f"{INVALID} integrations.github.repository must be owner/name")
        return value

    @field_validator("labels_prefix")
    @classmethod
    def _check_labels_prefix(cls, value: str) -> str:
        if not _LABELS_PREFIX.match(value):
            raise ValueError(
                f"{INVALID} integrations.github.labels_prefix must be 1 to 30 of a-z, 0-9 and -"
            )
        return value

    @field_validator("api_url")
    @classmethod
    def _check_api_url(cls, value: AnyHttpUrl) -> AnyHttpUrl:
        host = value.host or "unknown host"
        if value.username is not None or value.password is not None:
            raise ValueError(f"{BAD_URL} integrations.github.api_url for {host} holds credentials")
        if value.scheme != "https":
            raise ValueError(f"{BAD_URL} integrations.github.api_url for {host} must use https")
        return value

    @model_validator(mode="after")
    def _check_prerequisites(self) -> Self:
        writes = self.issue_sync or self.sarif_upload or self.checks
        if (writes or self.project_number is not None) and not (self.enabled and self.repository):
            raise ValueError(
                f"{PREREQUISITE} integrations.github features need enabled = true and a repository"
            )
        if self.app_id is not None and None in (
            self.app_private_key, self.webhook_secret, self.installation_id
        ):  # fmt: skip
            raise ValueError(
                f"{PREREQUISITE} integrations.github.app_id needs app_private_key, webhook_secret "
                "and installation_id"
            )
        if self.project_number is not None and not self.project_owner:
            raise ValueError(
                f"{PREREQUISITE} integrations.github.project_number needs project_owner"
            )
        return self


class AssistantTier(StrEnum):
    """Where the model behind a coding assistant runs, and so how much it may read."""

    PUBLIC = "public"
    PRIVATE = "private"
    LOCAL = "local"


class McpSettings(SectionModel):
    """The local MCP server (``codekavach-mcp``) that coding assistants start.

    It speaks over standard input and output only, so there is no address to configure.
    """

    enabled: bool = Field(
        default=False,
        description=(
            "Let the MCP server answer about this project: scan it, and hand its findings to "
            "the coding assistant that started the server."
        ),
    )
    assistant_tier: AssistantTier = Field(
        default=AssistantTier.PUBLIC,
        description=(
            "How much an assistant may read, by where its model runs. public: ids, severity, "
            "weakness class, shipped rule text and lines, with a token for the file. private: "
            "also title, description and advice, after secrets, personal data and domain terms are "
            "replaced; names from the code stay. local: everything but the vault."
        ),
    )
    share_paths: bool = Field(
        default=False,
        description="Name the file of a finding at tiers public and private; local always does.",
    )
    share_code: bool = Field(
        default=False,
        description=(
            "Add the evidence lines of a finding, after the same replacements as its text. Needs "
            "assistant_tier private or local."
        ),
    )

    @model_validator(mode="after")
    def _code_needs_a_tier(self) -> Self:
        if self.share_code and self.assistant_tier is AssistantTier.PUBLIC:
            raise ValueError("share_code needs assistant_tier private or local")
        return self


class IntegrationsSettings(SectionModel):
    """External systems that receive findings."""

    github: GitHubSettings = Field(
        default_factory=GitHubSettings, description="GitHub issue, board, SARIF and check sync."
    )
    mcp: McpSettings = Field(default_factory=McpSettings, description="The MCP server.")
