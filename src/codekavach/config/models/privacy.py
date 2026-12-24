"""The ``[privacy]`` section: how much may leave the machine.

Owning epic: E03.

Defaults give level L3 (requirement R2). The policy engine (E25) resolves levels per path and per
provider tier; this section only states the configuration it reads.

Deliberate omissions (ADR decision D8): there is no key that disables redaction, the egress
guard, the ledger or fail-closed behaviour, and none may be added without a new ADR. The least
strict configuration expressible is ``level = "L1"``. Consent for remote egress is not a setting
either (a scanned repository's own configuration could set it); it is per-user state, a flag or a
process variable owned by E05-13.
"""

import re
from pathlib import Path
from typing import Annotated, Any, Final, Literal, Self
from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator

from codekavach.config.keys import SecretRef
from codekavach.config.models.base import (
    INVALID,
    PrivacyLevelField,
    SectionModel,
    StrList,
    bounds,
    float_in_range,
    in_range,
    restricted,
    sensitive,
    union_merge,
)
from codekavach.core.models import Confidence, PrivacyLevel, TrustTier

FLOOR_VIOLATION = "[CK-CFG-037]"
BAD_RULE = "[CK-CFG-039]"
MISSING_FIELD = "[CK-CFG-033]"
BAD_URL = "[CK-CFG-034]"
MAX_PATH_RULES = 500
MAX_PATTERN_LENGTH = 256
DEFAULT_TIER_LEVELS: dict[TrustTier, PrivacyLevel] = {
    TrustTier.LOCAL: PrivacyLevel.L1,
    TrustTier.PRIVATE: PrivacyLevel.L2,
    TrustTier.PUBLIC: PrivacyLevel.L3,
}
DEFAULT_NEVER_SEND = [
    "**/.env",
    "**/.env.*",
    "**/*.pem",
    "**/*.key",
    "**/*.p12",
    "**/*.pfx",
    "**/*.jks",
    "**/id_rsa*",
    "**/id_ed25519*",
]
_IDENTIFIER = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]{1,63}$")
_LOCALE = re.compile(r"^[a-z][a-z0-9_]{0,15}$")
# The personal-data locales (E08-03): each enables a format set; ``passport`` is the passport number
# alone, which ``in`` includes. An entry outside this list is a load-time error.
PII_LOCALES: Final = ("intl", "in", "passport", "us", "uk", "sg", "au", "ca", "br")
_DRIVE = re.compile(r"^[A-Za-z]:")
# A host name or address, or ``*.`` and a domain of at least two labels: ``*`` and ``*.com`` would
# turn the allow-list into a formality.
_ALLOWED_HOST = re.compile(
    r"^(?:\*\.[A-Za-z0-9-]+\.[A-Za-z0-9.-]+|[A-Za-z0-9:][A-Za-z0-9.:-]{0,252})$"
)


def check_pattern(key: str, pattern: str) -> str:
    """Validate a path glob: relative, ``/`` separators, no ``..`` segment, 1 to 256 chars."""
    if not pattern or len(pattern) > MAX_PATTERN_LENGTH:
        raise ValueError(f"{BAD_RULE} {key} patterns must be 1 to {MAX_PATTERN_LENGTH} characters")
    if "\\" in pattern or "\x00" in pattern:
        raise ValueError(f"{BAD_RULE} {key} patterns use / separators and contain no NUL")
    if pattern.startswith("/") or _DRIVE.match(pattern):
        raise ValueError(f"{BAD_RULE} {key} patterns must be relative to the project root")
    if ".." in pattern.split("/"):
        raise ValueError(f"{BAD_RULE} {key} patterns must not contain a .. segment")
    return pattern


class PathRule(SectionModel):
    """A per-path privacy rule; later rules win on overlap (evaluated by E25)."""

    pattern: str = Field(description="Glob relative to the project root.")
    level: PrivacyLevelField | None = Field(
        default=None, description="Privacy level for matching files."
    )
    never_send: bool = Field(
        default=False, description="Never prepare matching files for egress at any level."
    )

    @field_validator("pattern")
    @classmethod
    def _check_pattern(cls, value: str) -> str:
        return check_pattern("privacy.paths", value)

    @model_validator(mode="after")
    def _one_action(self) -> Self:
        if (self.level is not None) == self.never_send:
            raise ValueError(f"{BAD_RULE} a path rule sets exactly one of level or never_send")
        return self


class KmsSettings(SectionModel):
    """The external key-management source of the vault (E10-03, ADR-0003 exception).

    Used only when ``privacy.vault.key_source`` is ``kms``. The only thing that crosses the
    connection is the vault's wrapped 32-byte data key. The client refuses any host that is not in
    ``host_allowlist`` (an empty list refuses every host), plain HTTP and redirects.
    """

    endpoint: str | None = Field(
        default=None,
        description="HTTPS base URL of the key-management service; required for key_source kms.",
        json_schema_extra=restricted(),
    )
    key_id: str | None = Field(
        default=None,
        description="Name of the key in the service that wraps the vault data key.",
        json_schema_extra=restricted(),
    )
    token: SecretRef | None = Field(
        default=None,
        description="Secret reference to the service credential; required for key_source kms.",
        json_schema_extra=restricted(),
    )
    host_allowlist: StrList = Field(
        default_factory=list,
        description=(
            "Host names the key-management client may contact. Empty refuses every host, so "
            "the source stays unusable until the endpoint's host is listed on purpose."
        ),
        json_schema_extra=restricted(),
    )
    timeout_seconds: Annotated[
        float, float_in_range(0.5, 30.0, "privacy.vault.kms.timeout_seconds")
    ] = Field(
        default=5.0,
        description="Seconds the key-management client waits for the service.",
        json_schema_extra={"minimum": 0.5, "maximum": 30.0} | restricted(),
    )

    @field_validator("endpoint")
    @classmethod
    def _https_endpoint(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parts = urlsplit(value)
        if parts.scheme != "https" or not parts.hostname:
            raise ValueError(f"{BAD_URL} privacy.vault.kms.endpoint must be an https URL")
        if parts.username or parts.password:
            raise ValueError(f"{BAD_URL} privacy.vault.kms.endpoint must not hold credentials")
        return value


class VaultSettings(SectionModel):
    """Where the mapping vault's key comes from (E10 implements)."""

    key_source: Literal["keyring", "passphrase", "kms"] = Field(
        default="keyring",
        description="Source of the vault key: OS keyring, passphrase or key-management service.",
        json_schema_extra=restricted(),
    )
    passphrase: SecretRef | None = Field(
        default=None,
        description="Secret reference to the passphrase; required when key_source is passphrase.",
        json_schema_extra=restricted(),
    )
    retention_days: Annotated[int, in_range(1, 36_500, "privacy.vault.retention_days")] | None = (
        Field(
            default=None,
            description=(
                "Days after which a scan's mappings are removed from the vault at the start of a "
                "scan; unset keeps them. Removed mappings cannot be restored, and their payloads "
                "can no longer be checked against the vault by the egress guard."
            ),
            json_schema_extra=bounds(1, 36_500) | restricted(),
        )
    )

    kms: KmsSettings = Field(
        default_factory=KmsSettings,
        description="The key-management service, used when key_source is kms.",
    )

    @model_validator(mode="after")
    def _passphrase_present(self) -> Self:
        if self.key_source == "passphrase" and self.passphrase is None:
            raise ValueError(f"{MISSING_FIELD} privacy.vault.passphrase is required")
        return self


class DetectSettings(SectionModel):
    """How the secret, PII and domain-term detectors run (E08)."""

    min_confidence: Confidence = Field(
        default=Confidence.LOW,
        description=(
            "Lowest detector confidence that is redacted. Low by default: a false positive "
            "costs a placeholder, a false negative leaks a credential."
        ),
        json_schema_extra=restricted(),
    )
    ner: Literal["off", "on", "required"] = Field(
        default="off",
        description=(
            "Find names of people, organisations and places with a locally installed model "
            "(codekavach[pii]). 'on' warns and goes on when the model is missing; 'required' "
            "then sends nothing."
        ),
        json_schema_extra=restricted(),
    )
    external: tuple[Literal["gitleaks", "detect-secrets"], ...] = Field(
        default=(),
        description=(
            "Secret scanners installed on this host to run once per scan, locally and without "
            "live validation; what they find is redacted as well."
        ),
        json_schema_extra=restricted(),
    )
    external_required: bool = Field(
        default=False,
        description=(
            "Send nothing when an engine of privacy.detect.external is missing or fails, "
            "instead of warning and going on without it."
        ),
        json_schema_extra=restricted(),
    )


class RedactSettings(SectionModel):
    """What a redaction placeholder says about the value it replaces (E08)."""

    label_detail: Literal["auto", "exact", "coarse"] = Field(
        default="auto",
        description=(
            "Type named in a placeholder: 'exact' (razorpay_key_secret, gstin) or 'coarse' (key, "
            "identifier), which names no vendor, country or sector. 'auto' is coarse for a "
            "provider of the public tier and exact for the others. Reports show the exact type "
            "in both."
        ),
        json_schema_extra=restricted(),
    )

    def coarse_for(self, tier: TrustTier) -> bool:
        """Whether a request to a provider of ``tier`` may carry coarse labels only."""
        if self.label_detail == "auto":
            return tier is TrustTier.PUBLIC
        return self.label_detail == "coarse"


class EgressSettings(SectionModel):
    """Limits the egress guard applies to every request (E12).

    Every key bounds a check; none switches one off. The numeric keys have a lower bound above
    zero so that no value can mean "unlimited", and the guard's scanners are registered in code
    with no key that names them. The whole section is restricted: a scanned repository must not
    be able to add a host or relax a budget for itself.
    """

    max_payload_bytes: Annotated[
        int, in_range(1_024, 16_777_216, "privacy.egress.max_payload_bytes")
    ] = Field(
        default=262_144,
        description="Largest serialised request body the guard lets out, in bytes.",
        json_schema_extra=bounds(1_024, 16_777_216) | restricted(),
    )
    aggregation_budget_pct: Annotated[
        float, float_in_range(0.1, 100.0, "privacy.egress.aggregation_budget_pct")
    ] = Field(
        default=100.0,
        description="Share of a repository that may be disclosed across one scan, in percent.",
        json_schema_extra={"minimum": 0.1, "maximum": 100.0} | restricted(),
    )
    lifetime_budget_pct: (
        Annotated[float, float_in_range(0.1, 100.0, "privacy.egress.lifetime_budget_pct")] | None
    ) = Field(
        default=None,
        description=(
            "Share of a repository that may be disclosed to one provider across every scan of the "
            "engagement (the union kept in the local exposure account), in percent. Unset applies "
            "aggregation_budget_pct to the engagement as well."
        ),
        json_schema_extra={"minimum": 0.1, "maximum": 100.0} | restricted(),
    )
    aggregation_scope: Literal["scan", "engagement"] = Field(
        default="scan",
        description=(
            "Window aggregation_budget_pct and provider_budget_pct are measured over: this scan, "
            "or every scan kept in the local exposure account."
        ),
        json_schema_extra=restricted(),
    )
    aggregation_unit: Literal["file", "symbol", "line"] = Field(
        default="symbol",
        description=(
            "What the exposure budgets count: distinct files, functions and methods, or lines. "
            "Vendored, generated and minified files count in neither numerator nor denominator."
        ),
        json_schema_extra=restricted(),
    )
    provider_budget_pct: dict[
        str,
        Annotated[float, float_in_range(0.1, 100.0, "privacy.egress.provider_budget_pct")],
    ] = Field(
        default_factory=dict,
        description=(
            "A further ceiling per provider name, in percent of the aggregation unit, over the "
            "aggregation_scope window."
        ),
        json_schema_extra=restricted(),
    )
    exposure_retention_days: (
        Annotated[int, in_range(1, 3_650, "privacy.egress.exposure_retention_days")] | None
    ) = Field(
        default=None,
        description=(
            "Days a scan's record is kept in the local exposure account; older records are pruned "
            "when the account is opened. Unset keeps every record."
        ),
        json_schema_extra={"minimum": 1, "maximum": 3_650} | restricted(),
    )
    rate_per_minute: Annotated[int, in_range(1, 100_000, "privacy.egress.rate_per_minute")] = Field(
        default=60,
        description="Most requests the guard lets out in any one minute.",
        json_schema_extra=bounds(1, 100_000) | restricted(),
    )
    provider_host_allowlist: StrList = Field(
        default_factory=list,
        description=(
            "Hosts a remote provider may be reached on (exact, or *.example.com for subdomains). "
            "Empty allows no remote host."
        ),
        json_schema_extra=restricted(),
    )
    encrypt_at_rest: bool = Field(
        default=True,
        description="Encrypt the stored payloads of the egress ledger.",
        json_schema_extra=restricted(),
    )
    ticket_ttl_seconds: Annotated[int, in_range(1, 3_600, "privacy.egress.ticket_ttl_seconds")] = (
        Field(
            default=60,
            description="How long an egress ticket stays valid, in seconds.",
            json_schema_extra=bounds(1, 3_600) | restricted(),
        )
    )
    scanner_timeout_seconds: Annotated[
        float, float_in_range(0.05, 60.0, "privacy.egress.scanner_timeout_seconds")
    ] = Field(
        default=5.0,
        description="Time limit of one leak scanner; a scanner over it blocks the request.",
        json_schema_extra={"minimum": 0.05, "maximum": 60.0} | restricted(),
    )

    proxy_url: str | None = Field(
        default=None,
        description=(
            "An explicit proxy for remote providers: an http or https address with host and "
            "port. Ambient proxy environment variables are never read. A proxy is a party in "
            "the path: name what it may do in proxy_trust. Credentials are not accepted."
        ),
        json_schema_extra=restricted(),
    )
    proxy_trust: Literal["none", "inspect", "terminate"] = Field(
        default="none",
        description=(
            "What the proxy may do: none tunnels the TLS connection and sees only the host; "
            "inspect and terminate declare that it can see requests, which the privacy "
            "attestation records."
        ),
        json_schema_extra=restricted(),
    )

    @field_validator("proxy_url")
    @classmethod
    def _check_proxy(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parts = urlsplit(value)
        if (
            parts.scheme not in ("http", "https")
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.path not in ("", "/")
            or parts.query
            or parts.fragment
        ):
            raise ValueError(
                f"{INVALID} privacy.egress.proxy_url is an http or https address with a host "
                "and no credentials, path or query"
            )
        return value

    @field_validator("provider_host_allowlist")
    @classmethod
    def _check_hosts(cls, value: list[str]) -> list[str]:
        for host in value:
            if not _ALLOWED_HOST.match(host):
                raise ValueError(
                    f"{INVALID} privacy.egress.provider_host_allowlist entries are host names "
                    "or *.example.com"
                )
        return value


class PseudonymSettings(SectionModel):
    """How identifiers are renamed (E09)."""

    link_mode: Literal["per_scan", "per_request", "per_engagement"] = Field(
        default="per_scan",
        description=(
            "per_scan keeps one name for an identifier across a scan; per_request renames it "
            "afresh in every request, which defeats the verdict cache and cross-slice reasoning; "
            "per_engagement keeps one name across every scan of the project (the vault's project "
            "salt), so the provider can link scans too."
        ),
    )
    role_hints: bool = Field(
        default=False,
        description=(
            "Append an analysis-derived role (cred, authz, sanitised, tainted, sink_arg) to a "
            "pseudonym, which tells the provider what the local analysis concluded. Leave off in "
            "a client engagement until the leakage arm has measured it."
        ),
        json_schema_extra=restricted(),
    )


class SliceSettings(SectionModel):
    """How much code is cut out around a candidate (E11).

    Both keys are restricted: a larger budget or a wider strategy discloses more code, so a
    project file may not loosen them unless it is trusted.
    """

    default_strategy: Literal[
        "enclosing_function", "taint_path", "backward_slice", "sink_window"
    ] = Field(
        default="taint_path",
        description=(
            "The richest slice a candidate may get. taint_path shows every function on the path "
            "from the source to the sink; a candidate without a recorded path falls back to its "
            "def-use slice, then to the enclosing function, then to a window around the sink."
        ),
        json_schema_extra=restricted(),
    )
    max_tokens: Annotated[int, in_range(64, 200_000, "privacy.slice.max_tokens")] = Field(
        default=2048,
        description=(
            "Token budget of one slice, estimated locally (about 3.5 characters per token). "
            "A slice that cannot fit is shrunk in a fixed order and, failing that, refused."
        ),
        json_schema_extra=bounds(64, 200_000) | restricted(),
    )
    defuse_depth: Annotated[int, in_range(1, 100, "privacy.slice.defuse_depth")] = Field(
        default=20,
        description=(
            "How many def-use steps the backward and forward strategies follow from the sink or "
            "the source. A longer chain is cut at the cap, and the slice records that it was."
        ),
        json_schema_extra=bounds(1, 100) | restricted(),
    )
    callee_depth: Annotated[int, in_range(0, 3, "privacy.slice.callee_depth")] = Field(
        default=1,
        description=(
            "How many function hops of a taint path beyond the candidate's own function are cut "
            "as code. Each extra function is a disclosure decision; beyond the cap the function "
            "is a signature stub. 0 sends only the candidate's function."
        ),
        json_schema_extra=bounds(0, 3) | restricted(),
    )
    max_needs_context_rounds: Annotated[
        int, in_range(0, 10, "privacy.slice.max_needs_context_rounds")
    ] = Field(
        default=2,
        description=(
            "How many times the model may ask for one more definition for a single candidate. "
            "Each round discloses more code, is counted against the aggregation budget and is "
            "recorded in the ledger. 0 turns the loop off."
        ),
        json_schema_extra=bounds(0, 10) | restricted(),
    )


class IrSettings(SectionModel):
    """What the L4 abstract facts may say about a candidate (E27-01).

    Restricted: more facts describe more of the code, so a project file may not widen them unless
    it is trusted.
    """

    max_facts: Annotated[int, in_range(16, 256, "privacy.ir.max_facts")] = Field(
        default=64,
        description=(
            "Most facts in one L4 bundle. Beyond it, type facts, then guard facts, then string "
            "shapes are dropped, and the bundle records that it was truncated."
        ),
        json_schema_extra=bounds(16, 256) | restricted(),
    )
    include_guard_facts: bool = Field(
        default=True,
        description="Describe the checks and branches between source and sink at L4.",
        json_schema_extra=restricted(),
    )
    include_type_facts: bool = Field(
        default=True,
        description="Describe the coarse types of values on the path at L4.",
        json_schema_extra=restricted(),
    )
    question_set_version: Annotated[int, in_range(1, 1, "privacy.ir.question_set_version")] = Field(
        default=1,
        description=(
            "Version of the closed L4 question set, rendered into every L4 payload so an "
            "answer recorded under one set is never replayed against another (E27-02)."
        ),
        json_schema_extra=bounds(1, 1) | restricted(),
    )


class LiteralSettings(SectionModel):
    """``[privacy.literals]``: how numbers and enumeration strings are shown (E26-02).

    The section is restricted: every key can only show more than the default, and a project that is
    not trusted may tighten privacy but not loosen it (ADR-0006, D6).
    """

    numeric_mode: Literal["keep", "bucket"] = Field(
        default="bucket",
        description=(
            "bucket replaces a number that is not security evidence by a stand-in of the same "
            "size written with ones (50000 as 11111); keep sends numbers as written. A finding "
            "whose evidence is a business threshold cannot be judged by the model in bucket mode."
        ),
        json_schema_extra=restricted(),
    )
    keep_numbers: list[int] = Field(
        default_factory=list,
        description=(
            "Numbers always kept as written, beside the built-in list of public security values."
        ),
        json_schema_extra=union_merge() | restricted(),
    )
    enum_mode: Literal["keep", "pseudonymise"] = Field(
        default="pseudonymise",
        description=(
            "pseudonymise turns an enumeration-like string (SUPER_ADMIN) into a const token, so "
            "comparisons survive and the vocabulary does not; keep sends it as written."
        ),
        json_schema_extra=restricted(),
    )
    security_vocabulary_keeplist: bool = Field(
        default=False,
        description=(
            "Keep the generic security words admin, owner, tenant, role, user, guest, read, write "
            "and delete in clear inside enumeration strings. A deliberate, logged disclosure that "
            "the attestation states."
        ),
        json_schema_extra=restricted(),
    )


class PerturbSettings(SectionModel):
    """``[privacy.perturb]``: structure perturbations after pseudonymisation, all off (E26-02).

    None of them is recommended before the technique report has measured it; no control-flow
    transformation exists at any setting. A payload in a language that a perturbation does not
    know is sent without it, and the scan and its attestation say how many there were. None of them
    changes a configuration file or SQL, whose text has no syntax tree.
    """

    normalise_layout: bool = Field(
        default=False,
        description="Re-indent and strip trailing space. Blank lines and the style of quotes "
        "stay, because line numbers and the syntax depend on them.",
    )
    reorder_independent_statements: bool = Field(
        default=False,
        description="Swap adjacent independent simple stores off the finding's path (Python, "
        "JavaScript, TypeScript, Java, C#, Go, C, C++).",
    )
    elide_dead_context: bool = Field(
        default=False,
        description="Take out stores that nothing reads, off the finding's path (Python, "
        "JavaScript, TypeScript, Java, C#, Go, C, C++).",
    )
    inline_neutral_helpers: bool = Field(
        default=False,
        description="Inline small pure helpers that are called once (Python, JavaScript, "
        "TypeScript, Java, C#, Go).",
    )
    outline_neutral_blocks: bool = Field(
        default=False,
        description="Move a neutral run of statements into a generated helper (Python, JavaScript, "
        "TypeScript, Java, C#, Go).",
    )


class DomainMinerSettings(SectionModel):
    """``[privacy.domain_miner]``: find the business vocabulary of the code (E26-02, ADR-0026)."""

    enabled: bool = Field(
        default=True,
        description=(
            "Find the words that are common in this code and rare in general code. When false, "
            "nothing is suggested or applied."
        ),
        json_schema_extra=restricted(),
    )
    apply: Literal["off", "guard", "redact"] = Field(
        default="redact",
        description=(
            "What a scan does with the words it finds: redact replaces them before anything is "
            "sent, guard refuses a request that contains one, off leaves them to your review."
        ),
        json_schema_extra=restricted(),
    )
    min_score: float = Field(
        default=0.35,
        ge=0.0,
        le=1.0,
        description="Lowest normalised score a mined term needs to be used.",
        json_schema_extra=restricted(),
    )
    max_terms: int = Field(
        default=500,
        ge=1,
        le=10_000,
        description="Most mined terms used.",
        json_schema_extra=restricted(),
    )


class StructuredSettings(SectionModel):
    """``[privacy.structured]``: configuration files and SQL for the model (E26-02, ADR-0036)."""

    enabled: bool = Field(
        default=True,
        description=(
            "Show the model findings in YAML, JSON, TOML, XML and properties files, Dockerfiles, "
            "Terraform and SQL. At L2 and L3 only the public words of the format stay; every key, "
            "name and value of yours is replaced. Off: no such file is sent at any level."
        ),
    )


class PrivacySettings(SectionModel):
    """What may leave the machine, at which privacy level."""

    level: PrivacyLevelField = Field(
        default=PrivacyLevel.L3, description="Default privacy level for every path."
    )
    min_level: PrivacyLevelField = Field(
        default=PrivacyLevel.L1,
        description="Floor that no configured level may be weaker than.",
    )
    provider_tier_levels: dict[TrustTier, PrivacyLevelField] = Field(
        default_factory=lambda: dict(DEFAULT_TIER_LEVELS),
        description="Minimum privacy level per provider trust tier.",
    )
    paths: list[PathRule] = Field(
        default_factory=list,
        max_length=MAX_PATH_RULES,
        description="Per-path rules; later rules win on overlap.",
    )
    never_send: StrList = Field(
        default_factory=lambda: list(DEFAULT_NEVER_SEND),
        description="Globs whose content is never prepared for egress at any level.",
        json_schema_extra=union_merge(),
    )
    domain_terms: StrList = Field(
        default_factory=list,
        description="Business words that must not appear verbatim in any payload.",
        json_schema_extra=union_merge() | sensitive(),
    )
    domain_terms_file: Path | None = Field(
        default=None,
        description="File with one domain term per line; lines starting with # are comments.",
    )
    public_allowlist_extra: StrList = Field(
        default_factory=list,
        description="Extra identifiers kept un-pseudonymised; every entry weakens privacy.",
        json_schema_extra=restricted(),
    )
    pii_locales: StrList = Field(
        default_factory=lambda: ["intl", "in"],
        description=(
            "Personal-data formats to detect: intl (cards, addresses, IBAN, dates of birth), in "
            "(India, with passport numbers), us, uk, sg, au, ca and br (their national "
            "identifiers), and passport on its own."
        ),
        json_schema_extra=restricted(),
    )
    detect: DetectSettings = Field(
        default_factory=DetectSettings, description="How the redaction detectors run."
    )
    redact: RedactSettings = Field(
        default_factory=RedactSettings, description="What a redaction placeholder says."
    )
    vault: VaultSettings = Field(
        default_factory=VaultSettings, description="Where the vault key comes from."
    )
    egress: EgressSettings = Field(
        default_factory=EgressSettings, description="Limits the egress guard applies."
    )
    pseudonym: PseudonymSettings = Field(
        default_factory=PseudonymSettings, description="How identifiers are renamed."
    )
    slice: SliceSettings = Field(
        default_factory=SliceSettings, description="How much code is cut out around a candidate."
    )
    ir: IrSettings = Field(
        default_factory=IrSettings, description="What the L4 abstract facts may say."
    )
    literals: LiteralSettings = Field(
        default_factory=LiteralSettings, description="How numbers and enumeration strings show."
    )
    perturb: PerturbSettings = Field(
        default_factory=PerturbSettings, description="Structure perturbations, all off."
    )
    domain_miner: DomainMinerSettings = Field(
        default_factory=DomainMinerSettings, description="Business-vocabulary suggestions."
    )
    structured: StructuredSettings = Field(
        default_factory=StructuredSettings, description="Configuration files and SQL."
    )

    @field_validator("provider_tier_levels", mode="before")
    @classmethod
    def _complete_tiers(cls, value: Any) -> Any:
        if isinstance(value, dict):
            return {**{tier.value: level for tier, level in DEFAULT_TIER_LEVELS.items()}, **value}
        return value

    @field_validator("never_send")
    @classmethod
    def _check_never_send(cls, value: list[str]) -> list[str]:
        return [check_pattern("privacy.never_send", pattern) for pattern in value]

    @field_validator("public_allowlist_extra")
    @classmethod
    def _check_identifiers(cls, value: list[str]) -> list[str]:
        for name in value:
            if not _IDENTIFIER.match(name):
                raise ValueError(
                    f"{INVALID} privacy.public_allowlist_extra entries must be identifiers"
                )
        return value

    @field_validator("pii_locales")
    @classmethod
    def _check_locales(cls, value: list[str]) -> list[str]:
        for locale in value:
            if not _LOCALE.match(locale):
                raise ValueError(f"{INVALID} privacy.pii_locales entries must be locale names")
            if locale not in PII_LOCALES:
                raise ValueError(
                    f"{INVALID} privacy.pii_locales has an unknown locale; "
                    f"the known locales are {', '.join(PII_LOCALES)}"
                )
        return value

    @model_validator(mode="after")
    def _check_floor(self) -> Self:
        if not self.level.at_least(self.min_level):
            raise ValueError(f"{FLOOR_VIOLATION} privacy.level is weaker than privacy.min_level")
        for index, rule in enumerate(self.paths):
            if rule.level is not None and not rule.level.at_least(self.min_level):
                raise ValueError(
                    f"{FLOOR_VIOLATION} privacy.paths[{index}].level is weaker than "
                    "privacy.min_level"
                )
        return self

    def floor_for_tier(self, tier: TrustTier) -> PrivacyLevel:
        """The stricter of ``min_level`` and the configured level for ``tier``."""
        return PrivacyLevel.strictest(self.min_level, self.provider_tier_levels[tier])

    def floor_on_site(self) -> PrivacyLevel:
        """The least a payload for ``llm.local_provider`` is prepared at, L1 or stricter.

        A ``min_level`` of L0 says that nothing leaves; a payload that stays on the client's own
        network keeps that promise, so it is the only ``min_level`` that does not apply here.
        """
        tier = self.provider_tier_levels[TrustTier.LOCAL]
        floor = PrivacyLevel.L1 if self.min_level is PrivacyLevel.L0 else self.min_level
        return PrivacyLevel.strictest(PrivacyLevel.L1, floor, tier)
