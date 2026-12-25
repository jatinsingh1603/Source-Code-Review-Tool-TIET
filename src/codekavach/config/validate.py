"""Cross-section semantic rules, run after merging and after the organisation policy (E03-23).

Owning epic: E03.

Section models validate themselves; these rules catch configurations that claim one thing and do
another when sections are read together (L0 with a remote provider, the privacy stage skipped
while an LLM is in use, reports written into the vault's directory). Every rule runs, so one
invocation lists every problem. Each issue carries the origin of the key it is about; messages
name keys, levels, stage names and provider ids (a closed, validated pattern), never free text.
"""

from collections.abc import Mapping
from pathlib import Path
from urllib.parse import urlsplit

from codekavach.config.aws import cross_region
from codekavach.config.endpoints import endpoint_hint, endpoint_problem
from codekavach.config.errors import (
    DEFAULT_SEVERITY,
    ConfigError,
    ConfigErrorCode,
    ConfigIssue,
)
from codekavach.config.introspect import flatten_leaves
from codekavach.config.models.llm import (
    AUTO,
    GUIDED_DECODING,
    ProviderKind,
    ProviderSettings,
    StructuredOutput,
    efforts_of,
    supported_modes,
)
from codekavach.config.models.root import Settings
from codekavach.config.paths import holds_other_files
from codekavach.config.provenance import Origin
from codekavach.core.models import PrivacyLevel, TrustTier

# Verbatim copy of ``codekavach.core.pipeline.keys.DEFAULT_STAGE_ORDER`` (E04-03): the config
# package is a leaf and may not import the pipeline; a unit test keeps the two identical.
STAGE_NAMES: tuple[str, ...] = (
    "ingest",
    "parse",
    "analyse",
    "aggregate",
    "privacy-prepare",
    "llm-review",
    "restore",
    "verify",
    "rate",
    "report",
    "sync",
)
UNSKIPPABLE_WITH_LLM: tuple[str, ...] = ("privacy-prepare", "restore")
LLM_STAGE = "llm-review"
PUBLIC_TIER_FLOOR = PrivacyLevel.L3
AIRGAPPED = "airgapped"
OFFLINE_KINDS = frozenset({ProviderKind.MOCK, ProviderKind.REPLAY})
COST_HINT = (
    "set price_input_per_mtok and price_output_per_mtok of llm.providers.{name} to what you pay "
    "per million tokens, or limit max_requests or the token totals instead."
)
COMMAND_HINT = (
    "CodeKavach cannot see what the command sends. If the terms of its vendor permit this use, set "
    "llm.allow_command_providers = true in your user configuration."
)
L0_HINT = (
    "choose a local provider, name one as llm.local_provider, set llm.enabled = false, or use a "
    "level from L1 to L4."
)


def _origin(origins: Mapping[str, Origin], key: str) -> Origin:
    """The origin of ``key`` or of its nearest recorded parent (lists are leaves)."""
    parts = key.split("[", maxsplit=1)[0].split(".")
    for length in range(len(parts), 0, -1):
        found = origins.get(".".join(parts[:length]))
        if found is not None:
            return found
    return Origin(layer="default")


class _Collector:
    def __init__(self, origins: Mapping[str, Origin]) -> None:
        self.origins = origins
        self.issues: list[ConfigIssue] = []

    def add(
        self, code: ConfigErrorCode, key: str, message: str, *, hint: str | None = None
    ) -> None:
        origin = _origin(self.origins, key)
        self.issues.append(
            ConfigIssue(
                code=code,
                severity=DEFAULT_SEVERITY[code],
                message=message,
                key=key,
                source=origin.source,
                line=origin.line,
                hint=hint,
            )
        )


def _default_provider(settings: Settings) -> tuple[str, ProviderSettings] | None:
    name = settings.llm.default_provider
    if name == AUTO:
        return None
    provider = settings.llm.providers.get(name)
    return (name, provider) if provider is not None else None


def _llm_rules(settings: Settings, out: _Collector) -> None:
    if not settings.llm.enabled:
        return  # no provider is asked, so none can be a contradiction (scan --no-llm --offline)
    before = len(out.issues)
    chosen = _default_provider(settings)
    if chosen is None:
        return
    name, provider = chosen
    if not provider.enabled:
        out.add(
            ConfigErrorCode.CK_CFG_030,
            "llm.default_provider",
            f"llm.default_provider '{name}' names a disabled provider",
        )
    if not settings.llm.permits_command(provider):
        out.add(
            ConfigErrorCode.CK_CFG_031,
            "llm.allow_command_providers",
            f"llm.allow_command_providers is false but llm.default_provider '{name}' runs a "
            "command on this machine",
            hint=COMMAND_HINT,
        )
    if not settings.llm.allow_remote and provider.is_remote:
        out.add(
            ConfigErrorCode.CK_CFG_031,
            "llm.allow_remote",
            f"llm.allow_remote is false but llm.default_provider '{name}' is a remote provider",
        )
    if settings.llm.require_zero_retention and not provider.retains_nothing:
        out.add(
            ConfigErrorCode.CK_CFG_031,
            "llm.require_zero_retention",
            f"llm.require_zero_retention is true but llm.default_provider '{name}' is a hosted "
            "provider not declared zero_retention",
        )
    if (
        settings.privacy.level is PrivacyLevel.L0
        and provider.is_remote
        and settings.llm.local_review() is None  # else it reviews every finding, and this one none
    ):
        out.add(
            ConfigErrorCode.CK_CFG_032,
            "privacy.level",
            f"privacy.level is L0 (nothing leaves) but llm.default_provider '{name}' is a "
            "remote provider",
            hint=L0_HINT,
        )
    if len(out.issues) > before:
        return  # no request would be made, whatever the host
    problem = endpoint_problem(provider, settings.privacy.egress.provider_host_allowlist)
    if provider.host and problem is not None:
        out.add(
            ConfigErrorCode.CK_CFG_034,
            f"llm.providers.{name}.base_url",
            f"llm.default_provider '{name}' cannot be reached at host {provider.host}: "
            f"{problem.value}, so every request would be blocked",
            hint=endpoint_hint(problem, name, provider),
        )


def _local_provider_rules(settings: Settings, out: _Collector) -> None:
    """``llm.local_provider`` has an address that a request may be sent to."""
    chosen = settings.llm.local_review()
    if chosen is None:
        return
    name, provider = chosen
    problem = endpoint_problem(provider, settings.privacy.egress.provider_host_allowlist)
    if provider.host and problem is not None:
        out.add(
            ConfigErrorCode.CK_CFG_034,
            f"llm.providers.{name}.base_url",
            f"llm.local_provider '{name}' cannot be reached at host {provider.host}: "
            f"{problem.value}, so every request would be blocked",
            hint=endpoint_hint(problem, name, provider),
        )


def _consensus_rules(settings: Settings, out: _Collector) -> None:
    """Each of ``llm.consensus_models`` may be asked, and has an address that can be reached."""
    llm = settings.llm
    for name, provider in llm.panel():
        said = f"llm.consensus_models names '{name}'"
        forbidden = (
            (
                "allow_command_providers",
                not llm.permits_command(provider),
                "runs a command on this machine, but llm.allow_command_providers is false",
            ),
            (
                "allow_remote",
                provider.is_remote and not llm.allow_remote,
                "is a remote provider, but llm.allow_remote is false",
            ),
            (
                "require_zero_retention",
                llm.require_zero_retention and not provider.retains_nothing,
                "is a hosted provider not declared zero_retention, but "
                "llm.require_zero_retention is true",
            ),
        )
        refused = next(((key, why) for key, applies, why in forbidden if applies), None)
        if refused is not None:
            out.add(
                ConfigErrorCode.CK_CFG_031,
                f"llm.{refused[0]}",
                f"{said}, which {refused[1]}",
                hint="take it off the list; the other models still review the findings.",
            )
            continue
        if (
            settings.privacy.level is PrivacyLevel.L0
            and provider.is_remote
            and llm.local_review() is None
        ):
            out.add(
                ConfigErrorCode.CK_CFG_032,
                "privacy.level",
                f"privacy.level is L0 (nothing leaves) but {said}, a remote provider",
                hint="take it off the list, or choose a level at which it may be asked.",
            )
            continue
        problem = endpoint_problem(provider, settings.privacy.egress.provider_host_allowlist)
        if provider.host and problem is not None:
            out.add(
                ConfigErrorCode.CK_CFG_034,
                f"llm.providers.{name}.base_url",
                f"{said}, which cannot be reached at host {provider.host}: {problem.value}, so "
                "every request would be blocked",
                hint=endpoint_hint(problem, name, provider),
            )


def _terms_rules(settings: Settings, out: _Collector) -> None:
    """The operator's provider terms can be used, and name no local-looking intermediary."""
    if settings.llm.provider_terms_file is None:
        return
    # Imported at call time: YAML is not needed to load a configuration without such a file.
    from codekavach.config.provider_terms import (  # noqa: PLC0415
        TERMS_FILE_KEY,
        intermediary_without_tier,
    )

    try:
        names = intermediary_without_tier(settings)
    except ConfigError as error:
        for issue in error.issues:
            out.add(issue.code, TERMS_FILE_KEY, issue.message, hint=issue.hint)
        return
    for name in names:
        out.add(
            ConfigErrorCode.CK_CFG_033,
            f"llm.providers.{name}.trust_tier",
            f"provider '{name}' is an intermediary according to {TERMS_FILE_KEY}, so its address "
            "does not make it local",
            hint="set trust_tier; use local only when every model behind it runs on this machine",
        )


def _adapter_rules(settings: Settings, out: _Collector) -> None:
    """The provider a scan would use needs an adapter that the ``[plugins]`` settings let load."""
    if not settings.llm.enabled:
        return
    for selected, provider in (settings.llm.selected_provider(), *settings.llm.panel()):
        _adapter_rule(settings, selected, provider, out)


def _adapter_rule(
    settings: Settings, selected: str, provider: ProviderSettings, out: _Collector
) -> None:
    name, plugins = provider.adapter_name, settings.plugins
    if f"provider:{name}" in plugins.disable:
        out.add(
            ConfigErrorCode.CK_CFG_003,
            "plugins.disable",
            f"plugins.disable keeps the adapter '{name}' of provider '{selected}' from loading",
            hint="take provider:" + name + " off the list, or select another provider",
        )
    elif provider.kind is ProviderKind.CUSTOM and not plugins.allow_distributions:
        out.add(
            ConfigErrorCode.CK_CFG_003,
            f"llm.providers.{selected}.adapter",
            f"provider '{selected}' uses the adapter plugin '{name}', which is given the API key: "
            "its distribution must be listed by name",
            hint='set plugins.allow_distributions = ["<distribution>"]',
        )


def _request_rules(settings: Settings, out: _Collector) -> None:
    """A structured mode or a reasoning effort the provider does not have."""
    llm = settings.llm
    if not llm.enabled:
        return
    selected, _ = llm.selected_provider()
    for name, provider in llm.providers.items():
        if not provider.enabled or provider.kind in OFFLINE_KINDS:
            continue
        key = f"llm.providers.{name}.options"
        checks = [
            (
                f"{key}.structured_mode",
                provider.options.get("structured_mode"),
                supported_modes(provider.kind),
            ),
            (
                f"{key}.reasoning_effort",
                provider.options.get("reasoning_effort"),
                efforts_of(provider),
            ),
        ]
        wanted = llm.structured_output
        if (
            name == selected
            and wanted is not StructuredOutput.AUTO
            and "structured_mode" not in provider.options
        ):
            modes = supported_modes(provider.kind)
            checks.append(("llm.structured_output", wanted.value, modes))
            guided = GUIDED_DECODING in provider.options
            if guided and wanted is not StructuredOutput.JSON_SCHEMA:
                out.add(
                    ConfigErrorCode.CK_CFG_003,
                    f"{key}.{GUIDED_DECODING}",
                    f"{key}.{GUIDED_DECODING} needs llm.structured_output json_schema or auto",
                )
        if name == selected and "reasoning_effort" not in provider.options:
            checks.append(("llm.reasoning_effort", llm.reasoning_effort, efforts_of(provider)))
        if (
            name == selected
            and provider.kind is ProviderKind.CLI_BRIDGE
            and llm.temperature is not None
        ):
            out.add(
                ConfigErrorCode.CK_CFG_003,
                "llm.temperature",
                f"llm.temperature does nothing for provider '{name}' of kind {provider.kind}",
            )
        for where, value, known in checks:
            if value is not None and not known:
                out.add(
                    ConfigErrorCode.CK_CFG_003,
                    where,
                    f"{where} does nothing for provider '{name}' of kind {provider.kind}",
                )
            elif value is not None and str(value) not in known:
                out.add(
                    ConfigErrorCode.CK_CFG_003,
                    where,
                    f"{where} '{value}' does not exist for provider '{name}' of kind "
                    f"{provider.kind}; use one of {', '.join(known)}",
                )


def secret_variables(settings: Settings) -> frozenset[str]:
    """The variables that hold a secret of the vault, a code host, KMS or the report signature.

    A provider's key is not among them: an operator may want a command to use the same one.
    """
    return frozenset(
        value.removeprefix("env:").upper()
        for key, value in flatten_leaves(settings.model_dump(mode="python")).items()
        if isinstance(value, str) and value.startswith("env:") and not key.startswith("llm.")
    )


def _command_rules(settings: Settings, out: _Collector) -> None:
    """No command is given a variable that holds a secret of CodeKavach, whatever its name."""
    held: frozenset[str] | None = None
    for name, provider in settings.llm.providers.items():
        if not provider.command_allow_env:
            continue
        held = secret_variables(settings) if held is None else held
        for variable in provider.command_allow_env:
            if variable.upper() in held:
                out.add(
                    ConfigErrorCode.CK_CFG_003,
                    f"llm.providers.{name}.command_allow_env",
                    f"llm.providers.{name}.command_allow_env: {variable[:64]} holds a secret of "
                    "CodeKavach and is never passed to a command",
                )


def _cost_rules(settings: Settings, out: _Collector) -> None:
    """A cost limit needs prices: without them nothing would ever reach it."""
    llm = settings.llm
    limits = [
        name
        for name in ("max_cost_usd", "max_cost_usd_per_day")
        if getattr(llm.budget, name) is not None
    ]
    if not llm.enabled or not limits:
        return
    name, provider = llm.selected_provider()
    if provider.kind in OFFLINE_KINDS or provider.prices is not None:
        return
    for limit in limits:
        out.add(
            ConfigErrorCode.CK_CFG_080,
            f"llm.budget.{limit}",
            f"llm.budget.{limit} cannot be applied: provider '{name}' has no prices",
            hint=COST_HINT.format(name=name),
        )


def _cloud_rules(settings: Settings, out: _Collector) -> None:
    """Signing in needs a network, and some Bedrock model ids leave the chosen region."""
    if not settings.llm.enabled:
        return
    for name, provider in settings.llm.providers.items():
        if not provider.enabled:
            continue
        if provider.identity is not None and settings.profile == AIRGAPPED:
            out.add(
                ConfigErrorCode.CK_CFG_036,
                f"llm.providers.{name}.identity",
                f"llm.providers.{name}.identity signs in over the network, which nothing in the "
                "airgapped profile may do",
                hint="remove the identity table; a key named by api_key contacts nothing.",
            )
        model, key = provider.model, f"llm.providers.{name}.model"
        if settings.llm.model and name == settings.llm.selected_provider()[0]:
            model, key = settings.llm.model, "llm.model"  # also what --model names
        area = cross_region(model) if provider.kind is ProviderKind.BEDROCK else None
        if area is not None:
            out.add(
                ConfigErrorCode.CK_CFG_081,
                key,
                f"{key} is an inference profile: Bedrock may run a request "
                f"in any region of {area}, not only in llm.providers.{name}.region",
                hint="use the model id without its prefix where your contract names one region.",
            )


def _privacy_rules(settings: Settings, out: _Collector) -> None:
    privacy = settings.privacy
    floor = privacy.min_level
    if not privacy.level.at_least(floor):
        out.add(
            ConfigErrorCode.CK_CFG_037,
            "privacy.level",
            f"privacy.level {privacy.level} is weaker than privacy.min_level {floor}",
        )
    for index, rule in enumerate(privacy.paths):
        if rule.level is not None and not rule.level.at_least(floor):
            out.add(
                ConfigErrorCode.CK_CFG_037,
                f"privacy.paths[{index}].level",
                f"privacy.paths[{index}].level {rule.level} is weaker than privacy.min_level "
                f"{floor}",
            )
    public = privacy.provider_tier_levels.get(TrustTier.PUBLIC)
    if public is not None and not public.at_least(PUBLIC_TIER_FLOOR):
        out.add(
            ConfigErrorCode.CK_CFG_038,
            "privacy.provider_tier_levels.public",
            f"public providers are configured below {PUBLIC_TIER_FLOOR} ({public})",
        )


def _vault_rules(settings: Settings, out: _Collector) -> None:
    """The key-management source needs the network, which the air-gapped profile never has."""
    vault = settings.privacy.vault
    if vault.key_source == "kms" and settings.profile == AIRGAPPED:
        out.add(
            ConfigErrorCode.CK_CFG_036,
            "privacy.vault.key_source",
            "privacy.vault.key_source is kms under the airgapped profile: the key-management "
            "client contacts a network host, which nothing in this profile may do",
            hint="use the keyring or a passphrase for the vault key.",
        )
    elif vault.key_source == "kms":
        for name in ("endpoint", "key_id", "token"):
            if getattr(vault.kms, name) is None:
                out.add(
                    ConfigErrorCode.CK_CFG_033,
                    f"privacy.vault.kms.{name}",
                    f"privacy.vault.kms.{name} is required when privacy.vault.key_source is kms",
                )
    if vault.key_source == "kms" and settings.profile != AIRGAPPED and vault.kms.endpoint:
        host = (urlsplit(vault.kms.endpoint).hostname or "").lower()
        if host not in {entry.lower() for entry in vault.kms.host_allowlist}:
            out.add(
                ConfigErrorCode.CK_CFG_034,
                "privacy.vault.kms.endpoint",
                f"the host {host} of privacy.vault.kms.endpoint is not in "
                "privacy.vault.kms.host_allowlist",
                hint="list the host on purpose; an empty allow-list refuses every host.",
            )


def _egress_rules(settings: Settings, out: _Collector) -> None:
    """No value may switch off a scanner (E12-01); a limit of zero is what would read as "none".

    The section model already refuses these values. This rule stands behind it, because it runs
    on the merged result, after the organisation policy has had its turn.
    """
    egress = settings.privacy.egress
    limits = {
        "max_payload_bytes": egress.max_payload_bytes,
        "aggregation_budget_pct": egress.aggregation_budget_pct,
        "rate_per_minute": egress.rate_per_minute,
        "scanner_timeout_seconds": egress.scanner_timeout_seconds,
    }
    for name, value in limits.items():
        if value <= 0:
            out.add(
                ConfigErrorCode.CK_CFG_003,
                f"privacy.egress.{name}",
                f"privacy.egress.{name} must be above zero: no setting may disable a leak scanner",
            )


def _resolve(path: Path, project_root: Path) -> Path:
    expanded = path.expanduser()
    return (expanded if expanded.is_absolute() else project_root / expanded).resolve(strict=False)


def _path_rules(settings: Settings, project_root: Path, out: _Collector) -> None:
    root = project_root.resolve(strict=False)
    state = _resolve(settings.project.state_dir, project_root)
    output = _resolve(settings.reporting.output_dir, project_root)
    if output == root:
        out.add(
            ConfigErrorCode.CK_CFG_070,
            "reporting.output_dir",
            "reporting.output_dir resolves to the project root",
        )
    if output.is_relative_to(state):
        out.add(
            ConfigErrorCode.CK_CFG_070,
            "reporting.output_dir",
            "reporting.output_dir resolves inside project.state_dir, which holds the vault",
        )
    if state == root:
        out.add(
            ConfigErrorCode.CK_CFG_070,
            "project.state_dir",
            "project.state_dir resolves to the project root",
        )
    elif holds_other_files(state):
        out.add(
            ConfigErrorCode.CK_CFG_070,
            "project.state_dir",
            "project.state_dir already holds files CodeKavach did not write; a scan leaves the "
            "state directory out, so name a new or empty one",
        )


def _stage_rules(settings: Settings, out: _Collector) -> None:
    skipped = settings.scan.skip_stages
    unknown = [name for name in skipped if name not in STAGE_NAMES]
    if unknown:
        out.add(
            ConfigErrorCode.CK_CFG_003,
            "scan.skip_stages",
            f"scan.skip_stages names {len(unknown)} unknown stage(s)",
            hint="valid stage names: " + ", ".join(STAGE_NAMES),
        )
    protected = [name for name in UNSKIPPABLE_WITH_LLM if name in skipped]
    if protected and settings.llm.enabled and LLM_STAGE not in skipped:
        out.add(
            ConfigErrorCode.CK_CFG_003,
            "scan.skip_stages",
            f"scan.skip_stages skips {', '.join(protected)} while the LLM is enabled",
            hint=f"also skip {LLM_STAGE}, or set llm.enabled = false.",
        )


def semantic_checks(
    settings: Settings, origins: Mapping[str, Origin], *, project_root: Path
) -> list[ConfigIssue]:
    """Every cross-section problem of ``settings``: errors and warnings, in rule order."""
    out = _Collector(origins)
    _llm_rules(settings, out)
    _local_provider_rules(settings, out)
    _consensus_rules(settings, out)
    _terms_rules(settings, out)
    _adapter_rules(settings, out)
    _request_rules(settings, out)
    _command_rules(settings, out)
    _cost_rules(settings, out)
    _cloud_rules(settings, out)
    _privacy_rules(settings, out)
    _vault_rules(settings, out)
    _egress_rules(settings, out)
    _path_rules(settings, project_root, out)
    _stage_rules(settings, out)
    return out.issues
