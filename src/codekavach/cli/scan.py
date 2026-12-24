"""``codekavach scan``: turn flags into overrides, call ``run_scan()`` and render a summary.

Owning epic: E05.

The command does no analysis. It validates the target, lets the E03 loader apply the flags (which
enforces privacy floors), passes the consent gate before a remote provider is used (E05-13), calls
``run_scan()`` of E04-16, the one function that builds the context, store and plan, and renders a
summary. It has no route to a provider of its own: it imports neither ``codekavach.llm`` nor
``codekavach.privacy.egress`` (I1, I2), and pipeline modules are imported only when a scan runs.
The JSON result carries counts and paths but no findings or snippets, because CI logs often live
outside the client's environment; findings belong in report files.

The exit code is decided once, after the result is rendered, by ``final_exit_code`` (E05-10): 4
over 3 over 1 over 0. The severity gate counts findings whose status is ``open`` or ``confirmed``
and compares their final severity with ``scan.fail_on``. It reads status and severity only, never
an LLM verdict: a deterministic finding is not waved through because a model disagreed
(ARCHITECTURE section 7). In a change scan (``--diff-since``) it also reads what the change did,
and leaves out what the base has too (``--gate new``, ADR-0030). ``--strict-privacy`` turns a guard
refusal into exit 3; the refusal itself is fail-closed with or without the flag (I4).
"""

import contextlib
import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Final, Literal

import typer
from rich.console import Console
from rich.table import Table

from codekavach.cli.backends import load_backend
from codekavach.cli.completion import complete_report_format
from codekavach.cli.errors import (
    CliError,
    InternalError,
    PrivacyBlockError,
    ThresholdExceeded,
    UsageError,
)
from codekavach.cli.exit_codes import ExitCode
from codekavach.cli.output import TABLE_BOX, Output, get_output, severity_style
from codekavach.cli.progress import ProgressMode, progress_listener
from codekavach.cli.signals import SaltOfScan, report_cancelled, resume_refusal

if TYPE_CHECKING:
    # Imported for annotations only: the context and consent modules load the configuration
    # models (Pydantic), which ``scan --help`` must not import (start-up budget, E05-31).
    from codekavach.cli.consent import EgressConsent
    from codekavach.cli.context import CliContext
    from codekavach.config.models.root import Settings
    from codekavach.core.models.disclosure import DisclosureRows
    from codekavach.core.models.enums import Severity
    from codekavach.core.models.finding import Finding
    from codekavach.core.models.summary import ScanSummary
    from codekavach.core.pipeline.items import ItemFailure

REMOTE_TARGET = re.compile(r"^(https://|git@|ssh://|file://)")
STDIN_TARGET = "-"
ARCHIVE_SUFFIXES = (".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")
SEVERITIES = ("critical", "high", "medium", "low", "info")
LOCAL_KINDS = frozenset({"mock", "replay"})
# Values of FindingStatus counted by the severity gate (compared by value, no model import).
COUNTED_STATUSES = frozenset({"open", "confirmed"})


class GateMode(StrEnum):
    """Accepted values of ``--gate``."""

    new = "new"
    all = "all"


def maybe_show_first_run_notice(ctx: typer.Context) -> None:
    """Show the first-run notice when due (``codekavach.cli.onboarding``, imported on use)."""
    from codekavach.cli.onboarding import maybe_show_first_run_notice as show  # noqa: PLC0415

    show(ctx)


class FailOn(StrEnum):
    """Accepted values of ``--fail-on``."""

    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"
    none = "none"


FALLBACK_HINTS: Final[Mapping[str, str]] = {
    "no_provider_configured": (
        "configure one under [llm.providers] in your user configuration, or name a built-in one "
        "with --provider; codekavach providers list shows them"
    ),
    "command_providers_not_allowed": (
        "set llm.allow_command_providers = true in your user configuration when the terms of the "
        "vendor permit this use, or configure another provider"
    ),
    "remote_not_allowed": "set llm.allow_remote = true, or configure a local provider",
    "zero_retention_required": (
        "set zero_retention = true on a provider whose contract says so, or use a local one"
    ),
    "no_key_available": "codekavach providers list --check-secrets shows which key is missing",
}


@dataclass(frozen=True)
class ProviderChoice:
    """The provider this scan would use (``None`` id when the LLM is disabled)."""

    id: str | None
    kind: str | None
    remote: bool
    model: str | None
    fallback_reason: str | None = None  # why ``auto`` chose ``mock``
    passed_over: tuple[tuple[str, str], ...] = ()  # the providers it could not use, with why
    on_site: "OnSiteChoice | None" = None  # the client's own model (``llm.local_provider``)
    judges: "tuple[JudgeChoice, ...]" = ()  # who judges too (``llm.consensus_models``)


@dataclass(frozen=True)
class JudgeChoice:
    """One more provider that judges every finding, and so receives the same payloads."""

    id: str
    model: str | None
    remote: bool


@dataclass(frozen=True)
class OnSiteChoice:
    """The model on the client's network, and which findings it is asked about."""

    id: str
    model: str | None
    routing: str


@dataclass(frozen=True)
class CliScanResult:
    """What the command renders, built from ``run_scan()``'s outcome."""

    scan_id: str
    status: str
    summary: "ScanSummary | None"
    report_files: tuple[Path, ...]
    degraded_stages: tuple[str, ...]
    egress_sent: int
    egress_blocked: int
    state_dir: Path
    stages_run: int
    findings: "tuple[Finding, ...]" = ()
    llm_usage: "dict[str, Any] | None" = None
    # Code -> how many candidates have code to review and could not be made safe to send.
    not_prepared: "dict[str, int]" = field(default_factory=dict)
    # Optional detectors that were asked for and not used: (name, why), from the disclosure record.
    detector_gaps: tuple[tuple[str, str], ...] = ()
    perturbation_gaps: tuple[tuple[str, str], ...] = ()
    # What a change scan was compared with, as it was asked for; ``None`` for any other scan.
    change_base: str | None = None
    # The conditions of [gate] about the egress ledger that the scan does not meet: (code, words).
    failed_checks: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class ThresholdResult:
    """The severity gate applied to the findings of one scan."""

    exceeded: bool
    threshold: "Severity | Literal['none']"
    counted_at_or_above: int
    worst: "Severity | None"
    not_counted: int = 0  # by its status: suppressed, accepted, false positive or fixed
    gate: Literal["new", "all"] = "all"
    existing: int = 0  # not counted because the base has them too
    by_rule: int = 0  # of those that fail the gate, the ones a gate rule decided on
    commented: int = 0  # a gate rule or a team decision keeps them from failing the gate
    monitored: int = 0  # listed in the reports only
    lowered: int = 0  # one step milder because of a team decision
    unread: int = 0  # source files of the change that nothing was looked for in
    fail_on_unread: bool | None = None  # the setting; None when nobody set it

    @property
    def unread_exceeded(self) -> bool:
        """Whether a file nobody could read fails the gate, whatever ``fail_on`` says."""
        return self.fail_on_unread is True and self.unread > 0

    @property
    def fail_on(self) -> str:
        """The threshold as text (``high``, ``none``)."""
        return "none" if self.threshold == "none" else self.threshold.value


def evaluate_threshold(
    findings: "Iterable[Finding]",
    fail_on: "Severity | Literal['none']",
    gate: Literal["new", "all"] = "all",
) -> ThresholdResult:
    """Whether the counted findings reach ``fail_on``.

    Counted findings have status ``open`` or ``confirmed``; ``false_positive``, ``accepted_risk``,
    ``suppressed`` and ``fixed`` never trigger the gate. ``worst`` is the highest severity among
    the counted findings. With the gate ``new`` a finding that the base of the change has too is
    left out; one whose state is unknown counts.

    A finding that a gate rule or a team decision is about does what its ``gate`` says, whatever
    its severity. ``none`` disables the threshold for the others and no rule.
    """
    items = list(findings)
    live = [f for f in items if str(f.status.value) in COUNTED_STATUSES]
    counted = [f for f in live if gate == "all" or f.change is None or f.change.counts]
    modes = Counter(str(f.gate.mode.value) for f in counted if f.gate is not None)
    by_severity = sum(
        1 for f in counted if f.gate is None and fail_on != "none" and f.severity >= fail_on
    )
    blocking = by_severity + modes["block"]
    return ThresholdResult(
        exceeded=blocking > 0,
        threshold=fail_on,
        counted_at_or_above=blocking,
        worst=max((f.severity for f in counted), default=None),
        not_counted=len(items) - len(live),
        gate=gate,
        existing=len(live) - len(counted),
        by_rule=modes["block"],
        commented=modes["comment"],
        monitored=modes["monitor"],
        lowered=sum(1 for f in counted if f.gate is not None and f.gate.before is not None),
    )


def gate_of(gate: GateMode | None, diff_since: str | None) -> Literal["new", "all"]:
    """The findings that count: those of the change in a change scan, else all of them."""
    if gate is None:
        return "all" if diff_since is None else "new"
    if gate is GateMode.new and diff_since is None:
        raise UsageError(
            "--gate new needs the base of the change: --diff-since", code="gate_without_base"
        )
    return "new" if gate is GateMode.new else "all"


def final_exit_code(
    outcome: CliScanResult, threshold: ThresholdResult, *, strict: bool, strict_privacy: bool
) -> ExitCode:
    """The exit code of a rendered scan; the single decision point (4 over 3 over 1 over 0)."""
    if strict and (outcome.degraded_stages or review_failed(outcome.llm_usage)):
        return ExitCode.INTERNAL
    if (strict_privacy and outcome.egress_blocked > 0) or outcome.failed_checks:
        return ExitCode.PRIVACY_BLOCK
    if threshold.exceeded or threshold.unread_exceeded:
        return ExitCode.FINDINGS
    return ExitCode.OK


def check_target(target: str) -> Path | None:
    """The local path of ``target`` (``None`` for a remote URL); ``UsageError`` otherwise."""
    if target == STDIN_TARGET:
        return None
    if target and (REMOTE_TARGET.match(target) or target.endswith(".git")):
        return None
    path = Path(target) if target else None
    if path is not None and (path.is_dir() or path.is_file()):
        return path
    if path is not None and path.exists():
        raise UsageError(
            f"scan target is neither a directory nor a file: {target}", code="target_not_found"
        )
    raise UsageError(f"scan target does not exist: {target}", code="target_not_found")


def ingest_options_from_flags(
    *,
    target: str,
    ref: str | None,
    depth: int,
    git_credential: str | None,
    stdin_filename: str | None,
    diff_since: str | None,
    diff_files_only: bool,
    include_deleted: bool,
    subprojects: tuple[str, ...],
) -> dict[str, object]:
    """The per-run ingest mapping for the flags given, validated; empty when none were given.

    The ingest package is imported here, not at module level, so ``scan --help`` stays light.
    """
    from codekavach.ingest.options import IngestOptions, OptionsError  # noqa: PLC0415
    from codekavach.ingest.sources.base import UnsupportedSource  # noqa: PLC0415
    from codekavach.ingest.sources.git import check_ref  # noqa: PLC0415
    from codekavach.ingest.sources.stdin import check_stdin_filename  # noqa: PLC0415
    from codekavach.ingest.subprojects import (  # noqa: PLC0415
        SubprojectSelectionError,
        normalise_selection,
    )

    try:
        if target == STDIN_TARGET:
            check_stdin_filename(stdin_filename)
        elif stdin_filename is not None:
            raise UsageError("--stdin-filename applies to the target '-'", code="stdin_misuse")
        if ref is not None:
            check_ref(ref)
        if diff_files_only and diff_since is None:
            raise UsageError("--diff-files-only needs --diff-since", code="diff_misuse")
        for item in subprojects:
            normalise_selection(item)
        return IngestOptions(
            ref=ref,
            depth=depth,
            git_credential=git_credential,
            stdin_filename=stdin_filename,
            diff_since=diff_since,
            diff_files_only=diff_files_only,
            include_deleted=include_deleted,
            subprojects=subprojects,
        ).to_mapping()
    except (UnsupportedSource, SubprojectSelectionError, OptionsError) as error:
        raise UsageError(str(error), code="ingest_option_invalid") from None


def split_formats(values: Sequence[str]) -> tuple[str, ...]:
    """``--format html,pdf --format sarif`` gives ``("html", "pdf", "sarif")``."""
    return tuple(part.strip() for value in values for part in value.split(",") if part.strip())


def _check_provider_key(
    out: Output, cli_ctx: "CliContext", provider_id: str, *, judge: bool = False
) -> None:
    """Warn, before any work, that a hosted provider's key reference does not resolve (E22).

    The scan still runs: the deterministic engines need no key, and the LLM stage then fails
    closed with ``api_key_not_available``; the warning says why before the run starts.
    """
    from codekavach.config.models.llm import key_available  # noqa: PLC0415

    provider = cli_ctx.settings.llm.providers[provider_id]
    if not provider.is_remote or key_available(provider):
        return
    where = provider.api_key or "the provider's default key variable"
    out.warn(
        "provider_key_missing",
        f"provider '{provider_id}' has no API key ({where} is not set); "
        + (
            "the other models judge the findings without it"
            if judge
            else "the scan continues without LLM review"
        ),
    )


def _check_vault_key(out: Output, cli_ctx: "CliContext") -> None:
    """Warn, before any work, that the vault has no key, so no finding will be reviewed (E22).

    Without a vault key the ``privacy-prepare`` stage fails closed (I4): nothing is prepared, for a
    local provider either, and the findings are reported from the analysis alone. The check asks
    which keyring backend is active and whether the passphrase reference resolves; it reads no key.
    """
    from codekavach.config.errors import ConfigError  # noqa: PLC0415
    from codekavach.config.keys import (  # noqa: PLC0415
        KeyringUnavailableError,
        open_keyring,
        secret_status,
    )
    from codekavach.core.notices import vault_remedy  # noqa: PLC0415

    vault = cli_ctx.settings.privacy.vault
    if vault.key_source == "keyring":
        try:
            open_keyring("keyring")
        except (KeyringUnavailableError, ConfigError):
            usable = False
        else:
            usable = True
    elif vault.key_source == "passphrase":
        usable = vault.passphrase is not None and secret_status(vault.passphrase).state == "set"
    else:
        return  # only the scan itself asks the key-management service
    if not usable:
        remedy = vault_remedy(vault.key_source, vault.passphrase)
        out.warn(
            "vault_key_unavailable",
            f"no finding will be reviewed by the model: the vault that keeps the pseudonyms does "
            f"not open ({remedy.why}), so nothing can be sent",
            hint=f"stop the scan, {remedy.fix} and scan again",
        )


def resolve_provider(cli_ctx: "CliContext") -> ProviderChoice:
    """The provider of this run, by the rule the ``llm-review`` stage applies (E22-01)."""
    llm = cli_ctx.settings.llm
    if not llm.enabled:
        return ProviderChoice(id=None, kind=None, remote=False, model=None)
    provider_id, provider, reason = llm.select_provider()
    own = llm.local_review()
    return ProviderChoice(
        id=provider_id,
        kind=provider.kind.value,
        remote=provider.is_remote,
        model=llm.model or provider.model,
        # at L0 nothing is prepared for a model, so it does not matter which one was chosen
        fallback_reason=reason if str(cli_ctx.privacy_level.value) != "L0" else None,
        passed_over=llm.passed_over(),
        on_site=None if own is None else OnSiteChoice(own[0], own[1].model, llm.routing.value),
        judges=tuple(JudgeChoice(name, each.model, each.is_remote) for name, each in llm.panel()),
    )


def _check_rule_packs(cli_ctx: "CliContext") -> None:
    """Refuse to scan when a configured rule pack is missing or broken.

    The rule and data-flow stages would fail and the result would look too clean. The packs are
    loaded here only when the settings name extra ones; the shipped pack is tested with the build.
    """
    from codekavach.analysis.rules.errors import (  # noqa: PLC0415
        RuleLoadError,
        RulePackNotFoundError,
    )
    from codekavach.analysis.rules.loader import load_packs, named_packs  # noqa: PLC0415

    try:
        named_packs(cli_ctx.settings)
        if cli_ctx.settings.engines.rule_paths:
            load_packs(cli_ctx.settings)
    except RulePackNotFoundError as error:
        raise UsageError(
            str(error),
            code="rule_pack_not_found",
            hint="reinstall CodeKavach, or correct engines.rule_packs",
        ) from None
    except RuleLoadError as error:
        raise UsageError(
            f"a rule pack cannot be used: {error}",
            code="rule_pack_invalid",
            hint="check it with 'codekavach rules validate', or correct engines.rule_paths",
        ) from None


def _check_data_files(out: Output) -> None:
    """Refuse to scan without the tables that rate a finding; warn when provider terms are missing.

    Without the tables a critical finding is rated medium, so a severity gate would pass.
    """
    from codekavach.config.release_data import (  # noqa: PLC0415
        PROVIDER_TERMS,
        missing_files,
        missing_message,
    )

    missing = missing_files()
    if not missing:
        return
    message, hint = missing_message(missing)
    if missing != (PROVIDER_TERMS,):
        raise UsageError(f"{message}; the severities need it", code="data_files_missing", hint=hint)
    out.warn(
        "data_files_missing",
        f"{message}; the report cannot state what the provider keeps",
        hint=hint,
    )


def _announce_fallback(out: Output, provider: ProviderChoice) -> None:
    """Say before the scan that no model will review it, and what to do about that."""
    from codekavach.core.notices import fallback_notice  # noqa: PLC0415

    if provider.fallback_reason is not None:
        notice = fallback_notice(provider.passed_over)
        out.warn(notice.code, notice.message, hint=FALLBACK_HINTS.get(provider.fallback_reason))


def _report_files(outcome: Any) -> tuple[Path, ...]:
    """The files the report stage wrote, from its ``report.outputs`` record."""
    try:
        from codekavach.core.pipeline.keys import REPORT_OUTPUTS  # noqa: PLC0415
        from codekavach.core.store.artefacts import OnDiskArtefactStore  # noqa: PLC0415
        from codekavach.core.store.layout import StateLayout  # noqa: PLC0415

        store = OnDiskArtefactStore.open_existing(StateLayout(outcome.state_dir), outcome.scan.id)
        if not store.has(REPORT_OUTPUTS):
            return ()
        value = store.get_json(REPORT_OUTPUTS)
    except Exception:  # noqa: BLE001 - report files are optional information
        return ()
    items = value if isinstance(value, list) else []
    return tuple(Path(str(item["path"])) for item in items if isinstance(item, dict))


def _findings(outcome: Any) -> "tuple[Finding, ...]":
    """The findings of the scan, or none when no stage produced a ``findings`` list.

    Raises:
        InternalError: the scan counted findings that cannot be read. The gate must not pass
            because it has nothing to count.
    """
    summary = outcome.scan.summary
    expected = summary.findings_total if summary is not None else 0
    try:
        from codekavach.core.models.finding import Finding  # noqa: PLC0415
        from codekavach.core.pipeline.keys import FINDINGS  # noqa: PLC0415
        from codekavach.core.store.artefacts import OnDiskArtefactStore  # noqa: PLC0415
        from codekavach.core.store.layout import StateLayout  # noqa: PLC0415

        store = OnDiskArtefactStore.open_existing(StateLayout(outcome.state_dir), outcome.scan.id)
        found = tuple(store.get_list(FINDINGS, Finding)) if store.has(FINDINGS) else ()
    except Exception:  # noqa: BLE001 - decided below: only a scan without findings may have none
        found = ()
    if len(found) < expected:
        raise InternalError(
            f"the scan has {expected} finding(s) and its records hold {len(found)}, so the "
            "severity gate cannot be applied",
            code="findings_unreadable",
        )
    return found


def _change_base(outcome: Any) -> str | None:
    """What a change scan was compared with, from its records."""
    try:
        from codekavach.core.models import ChangeSet  # noqa: PLC0415
        from codekavach.core.pipeline.keys import CHANGE_SET  # noqa: PLC0415
        from codekavach.core.store.artefacts import OnDiskArtefactStore  # noqa: PLC0415
        from codekavach.core.store.layout import StateLayout  # noqa: PLC0415

        store = OnDiskArtefactStore.open_existing(StateLayout(outcome.state_dir), outcome.scan.id)
        return store.get(CHANGE_SET, ChangeSet).base if store.has(CHANGE_SET) else None
    except Exception:  # noqa: BLE001 - the findings carry the states that matter
        return None


def to_cli_result(outcome: Any) -> CliScanResult:
    """Build the rendered result from a ``ScanOutcome``."""
    result, scan = outcome.result, outcome.scan
    summary = scan.summary
    egress = summary.egress if summary is not None else None
    disclosed = _disclosed(outcome)
    return CliScanResult(
        scan_id=str(scan.id),
        status=str(result.status.value),
        summary=summary,
        report_files=_report_files(outcome),
        degraded_stages=result.gaps(),
        egress_sent=egress.requests_sent if egress else 0,
        egress_blocked=egress.requests_blocked if egress else 0,
        state_dir=Path(outcome.state_dir),
        stages_run=len(result.order),
        findings=_findings(outcome),
        llm_usage=_llm_usage(Path(outcome.state_dir), str(scan.id)),
        not_prepared=_not_prepared(getattr(result, "item_failures", ())),
        detector_gaps=disclosed.detector_gaps(),
        perturbation_gaps=disclosed.perturbation_gaps(),
        change_base=_change_base(outcome),
    )


def with_failed_checks(result: CliScanResult, settings: "Settings") -> CliScanResult:
    """``result`` with the conditions of ``[gate]`` about the ledger that it does not meet."""
    from codekavach.risk.egress_gate import failed_checks  # noqa: PLC0415 - opens the ledger

    usage = result.llm_usage or {}
    own = usage.get("on_site")
    asked = int(usage.get("requests") or 0)
    if isinstance(own, dict) and own.get("provider") != usage.get("provider"):
        asked += int(own.get("requests") or 0)
    found = failed_checks(settings, result.state_dir, result.scan_id, asked=asked)
    return replace(result, failed_checks=tuple((item.code, item.message) for item in found))


def _not_prepared(failures: "Iterable[ItemFailure]") -> dict[str, int]:
    """Why candidates were left out before the review, without those that have no code to send."""
    codes = Counter(
        failure.error_code
        for failure in failures
        if failure.stage == "privacy-prepare"
        and failure.error_code.startswith("privacy_")
        and failure.error_code != "privacy_slice_failed"
    )
    return dict(sorted(codes.items()))


def _disclosed(outcome: Any) -> "DisclosureRows":
    """The scan's disclosure record: also what the settings asked for and the scan did without."""
    from codekavach.core.models.disclosure import DisclosureRows  # noqa: PLC0415

    try:
        from codekavach.core.pipeline.keys import DISCLOSURE  # noqa: PLC0415
        from codekavach.core.store.artefacts import OnDiskArtefactStore  # noqa: PLC0415
        from codekavach.core.store.layout import StateLayout  # noqa: PLC0415

        store = OnDiskArtefactStore.open_existing(StateLayout(outcome.state_dir), outcome.scan.id)
        if not store.has(DISCLOSURE):
            return DisclosureRows()
        return store.get(DISCLOSURE, DisclosureRows)
    except Exception:  # noqa: BLE001 - the attestation states the same rows
        return DisclosureRows()


def _llm_usage(state_dir: Path, scan_id: str) -> "dict[str, Any] | None":
    """The LLM request, token and cache-hit counts the review stage kept, if any (E22-03)."""
    import json  # noqa: PLC0415

    try:
        text = (state_dir / "scans" / scan_id / "llm-usage.json").read_text(encoding="utf-8")
        document = json.loads(text)
    except (OSError, ValueError):
        return None
    return document if isinstance(document, dict) else None


def usage_line(usage: "Mapping[str, Any] | None") -> str | None:
    """One summary line about LLM usage, or ``None`` when the review did not run."""
    if not usage or not (usage.get("requests") or usage.get("cache_hits")):
        return None  # the review did not run, or a local double answered in-process
    parts = [
        f"LLM requests: {usage.get('requests', 0)}",
        f"cache hits: {usage.get('cache_hits', 0)}",
        f"tokens: {usage.get('input_tokens', 0)} in / {usage.get('output_tokens', 0)} out",
    ]
    if usage.get("retries"):
        parts.append(f"retries: {usage['retries']}")
    cost = usage.get("cost_usd")
    parts.append("cost unknown" if cost is None else f"cost about ${cost:.4f}")
    if usage.get("over_budget"):
        parts.append(f"left unreviewed by the budget: {usage['over_budget']}")
    return ", ".join(parts)


def usage_lines(usage: "Mapping[str, Any] | None") -> list[str]:
    """The usage of the default provider and, on its own line, of the client's own model."""
    own = (usage or {}).get("on_site")
    lines = [usage_line(usage)]
    if isinstance(own, dict):
        if own.get("provider") == (usage or {}).get("provider"):
            lines = []  # only the local model was asked: its figures are the scan's
        text = usage_line(own)
        lines.append(None if text is None else f"{own.get('provider')} (your network): {text}")
    for judge in (usage or {}).get("judges") or ():
        text = usage_line(judge)
        lines.append(None if text is None else f"{judge.get('provider')} (judges too): {text}")
    return [line for line in lines if line is not None]


def _without_review(usage: "Mapping[str, Any] | None") -> dict[str, Any] | None:
    """The usage without what the JSON says beside it; ``None`` when no model was asked."""
    left = {key: value for key, value in (usage or {}).items() if key != "review"}
    return left or None


def review_line(usage: "Mapping[str, Any] | None") -> str | None:
    """How many code findings the model reviewed; ``None`` when there was no model to ask.

    The mock and replay providers are no model: only what they did not answer is said of them.
    """
    review = (usage or {}).get("review")
    if not isinstance(review, dict) or not review.get("code_findings"):
        return None
    if not review.get("by_model") and not review["not_reviewed"]:
        return None
    total = review["code_findings"]
    return f"reviewed by the model: {total - review['not_reviewed']} of {total} code findings"


def review_failed(usage: "Mapping[str, Any] | None") -> bool:
    """Whether a review was asked for, did not work, and so left out every code finding."""
    from codekavach.core.notices import REVIEW_BROKEN  # noqa: PLC0415

    review = (usage or {}).get("review")
    return (
        isinstance(review, dict)
        and review.get("status") == "none"
        and not REVIEW_BROKEN.isdisjoint(review.get("reasons") or ())
    )


def execute_scan(
    cli_ctx: "CliContext",
    target: str,
    *,
    runner: Callable[..., Any] | None = None,
    listen: Callable[[Any], contextlib.AbstractContextManager[None]] | None = None,
    consent: "EgressConsent | None" = None,
    resume: str | None = None,
    use_cache: bool | None = None,
    refresh: Sequence[str] = (),
    out: Output | None = None,
    ingest_options: Mapping[str, object] | None = None,
    keep_work: bool = False,
) -> CliScanResult:
    """Run the pipeline through ``run_scan()`` and convert its outcome.

    ``listen`` receives the event bus of the scan and returns a context manager that is active
    while the pipeline runs (the progress display, E05-11). ``consent`` is the outcome of the
    consent gate; it reaches the core only as ``run_scan(consent=...)``.

    The pipeline handles SIGINT and SIGTERM itself (``handle_sigint=True``, E04-29). ``resume``
    continues an interrupted scan with its stored salt; a refusal of the pipeline becomes a
    usage error with a ``resume_*`` code. A cancelled scan ends through ``report_cancelled``.
    """
    from codekavach.core.pipeline.cancel import (  # noqa: PLC0415
        CancellationToken,
        ScanCancelledError,
    )
    from codekavach.core.pipeline.errors import GraphError  # noqa: PLC0415
    from codekavach.core.pipeline.events import InMemoryEventBus  # noqa: PLC0415
    from codekavach.core.pipeline.plan import PlanError  # noqa: PLC0415
    from codekavach.core.pipeline.resume import ResumeMismatchError  # noqa: PLC0415

    run_scan = runner or load_backend(
        "codekavach.core.pipeline.runner", "run_scan", feature="the scan pipeline"
    )
    salt = SaltOfScan(cli_ctx.loaded, resumed=resume is not None)
    bus = InMemoryEventBus()
    # Passed only when given, so a runner written before E06-03 keeps working.
    extra: dict[str, Any] = {}
    if ingest_options:
        extra["ingest_options"] = dict(ingest_options)
    if keep_work:
        extra["keep_work"] = True
    try:
        with listen(bus) if listen is not None else contextlib.nullcontext():
            outcome = run_scan(
                cli_ctx.loaded,
                target,
                salt=salt,
                bus=bus,
                cancellation=CancellationToken(),
                consent=consent.decision() if consent is not None else None,
                handle_sigint=True,
                resume=resume,
                use_cache=use_cache,
                refresh=tuple(refresh),
                **extra,
            )
    except ResumeMismatchError as error:
        raise resume_refusal(error) from None
    except (PlanError, GraphError) as error:
        raise InternalError(
            f"the installed pipeline is invalid: {error}", code="pipeline_invalid"
        ) from None
    status = str(outcome.result.status.value)
    if status == "cancelled":
        if out is None:
            raise ScanCancelledError("cancelled")
        report_cancelled(out, target, outcome, resumable=salt.kept)
    if status == "failed":
        failed = ", ".join(outcome.result.failed_stages()) or "unknown"
        cause = outcome.result.failure_cause()
        raise InternalError(
            f"the scan failed in stage {failed}{f': {cause}' if cause else ''}",
            code="scan_failed",
            hint="raise the lower of the limits, or leave directories out with scan.exclude"
            if cause
            else None,
        )
    return to_cli_result(outcome)


def _counts(summary: "ScanSummary | None") -> dict[str, int]:
    counts = dict.fromkeys(SEVERITIES, 0)
    if summary is not None:
        for severity, count in summary.by_severity:
            counts[str(severity.value)] = count
    return counts


def change_counts(findings: "Iterable[Finding]") -> dict[str, int]:
    """How many findings of a change scan are introduced, exposed, existing or unknown."""
    from codekavach.core.models.enums import ChangeState  # noqa: PLC0415

    counted = Counter(f.change for f in findings if f.change is not None)
    return {state.value: counted[state] for state in ChangeState}


def decision_counts(findings: "Iterable[Finding]") -> dict[str, int]:
    """How many findings a suppression or the baseline names, by what came of it."""
    counted = Counter(f.decision.state for f in findings if f.decision is not None)
    return {state: counted[state] for state in ("suppressed", "known", "proposed", "refused")}


def scan_data(
    result: CliScanResult,
    *,
    target: str,
    provider: ProviderChoice,
    privacy_level: str,
    threshold: ThresholdResult,
    consent_source: str = "not-required",
) -> dict[str, Any]:
    """The ``data`` object of the JSON envelope (counts and paths only)."""
    return {
        "threshold": {
            "fail_on": threshold.fail_on,
            "exceeded": threshold.exceeded,
            "counted": threshold.counted_at_or_above,
            "gate": threshold.gate,
            "by_rule": threshold.by_rule,
            "commented": threshold.commented,
            "monitored": threshold.monitored,
            "lowered_by_decision": threshold.lowered,
            "unread": {
                "files": threshold.unread,
                "fail": threshold.fail_on_unread,
                "exceeded": threshold.unread_exceeded,
            },
        },
        "failed_checks": [
            {"code": code, "message": message} for code, message in result.failed_checks
        ],
        "change": (
            None
            if result.change_base is None
            else {"base": result.change_base, **change_counts(result.findings)}
        ),
        "decisions": decision_counts(result.findings),
        "scan_id": result.scan_id,
        "target": target,
        "privacy_level": privacy_level,
        "provider": {
            "id": provider.id,
            "kind": provider.kind,
            "remote": provider.remote,
            "model": provider.model,
            "fallback_reason": provider.fallback_reason,
            "on_site": None if provider.on_site is None else asdict(provider.on_site),
            "judges": [asdict(judge) for judge in provider.judges],
        },
        "notices": (result.llm_usage or {}).get("notices", []),
        "summary": {
            "findings_total": result.summary.findings_total if result.summary else 0,
            "by_severity": _counts(result.summary),
        },
        "egress": {"recorded": result.egress_sent, "blocked": result.egress_blocked},
        "review": (result.llm_usage or {}).get("review"),
        "llm_usage": _without_review(result.llm_usage),
        "consent": {"source": consent_source},
        "degraded_stages": list(result.degraded_stages),
        "report_files": [str(path) for path in result.report_files],
        "state_dir": str(result.state_dir),
    }


def threshold_lines(threshold: ThresholdResult) -> list[str]:
    """The lines of the human summary that explain the gate."""
    if threshold.threshold == "none" and not threshold.by_rule:
        lines = ["threshold: none; the severity gate is disabled"]
    elif threshold.by_rule:
        rest = threshold.counted_at_or_above - threshold.by_rule
        lines = [
            f"gate: {threshold.by_rule} finding(s) blocked by a gate rule"
            + (f" and {rest} at or above {threshold.fail_on}" if rest else "")
            + ": failing (exit 1)"
        ]
    else:
        verdict = "failing (exit 1)" if threshold.exceeded else "passing"
        lines = [
            f"threshold: {threshold.fail_on}; {threshold.counted_at_or_above} "
            f"finding{'' if threshold.counted_at_or_above == 1 else 's'} at or above it: {verdict}"
        ]
    if threshold.commented or threshold.monitored:
        lines.append(
            f"gate rules and team decisions: {threshold.commented} finding(s) commented on and "
            f"{threshold.monitored} monitored, none of which fail the gate"
        )
    if threshold.lowered:
        lines.append(
            f"{threshold.lowered} finding(s) one step milder because of a team decision; the "
            "report names it"
        )
    if threshold.not_counted:
        lines.append(
            f"{threshold.not_counted} finding(s) not counted (suppressed, accepted or false "
            "positive)"
        )
    if threshold.unread:
        files = "source file" if threshold.unread == 1 else "source files"
        verdict = (
            "failing (exit 1) because of scan.fail_on_unread"
            if threshold.unread_exceeded
            else "not counted by the gate; scan.fail_on_unread = true makes it fail"
        )
        lines.append(
            f"{threshold.unread} {files} of the change could not be read or parsed: {verdict}"
        )
    return lines


def change_lines(result: CliScanResult, threshold: ThresholdResult) -> list[str]:
    """The lines of the human summary about the change and about suppressions."""
    lines: list[str] = []
    counts, decided = change_counts(result.findings), decision_counts(result.findings)
    if result.change_base is not None and any(counts.values()):
        old = "" if threshold.gate == "all" else " (not counted)"
        lines.append(
            f"change since {result.change_base}: {counts['introduced']} introduced, "
            f"{counts['exposed']} exposed elsewhere, {counts['existing']} existed before{old}"
        )
        if counts["unknown"]:
            lines.append(
                f"{counts['unknown']} finding(s) could not be compared with the base and count as "
                "part of the change"
            )
    if decided["suppressed"] or decided["known"]:
        lines.append(
            f"{decided['suppressed']} finding(s) suppressed and {decided['known']} known from the "
            "baseline; the report lists them with the reason"
        )
    if decided["proposed"]:
        lines.append(
            f"this change tries to suppress {decided['proposed']} finding(s); they still count "
            "until the suppression is part of the base"
        )
    if decided["refused"]:
        lines.append(
            f"{decided['refused']} finding(s) have a suppression that the organisation policy does "
            "not allow; they still count"
        )
    return lines


def _renderer(
    result: CliScanResult, provider: ProviderChoice, privacy_level: str, threshold: ThresholdResult
) -> Callable[[Console], None]:
    def render(console: Console) -> None:
        counts = _counts(result.summary)
        table = Table(
            title=f"Scan {result.scan_id}", show_header=True, header_style="bold", box=TABLE_BOX
        )
        table.add_column("Severity")
        table.add_column("Findings", justify="right")
        for severity in SEVERITIES:
            table.add_row(severity, str(counts[severity]), style=severity_style(severity))
        console.print(table)
        console.print(f"findings: {sum(counts.values())}", markup=False)
        for line in threshold_lines(threshold):
            console.print(line, markup=False, soft_wrap=True)
        for line in change_lines(result, threshold):
            console.print(line, markup=False, soft_wrap=True)
        where = "remote" if provider.remote else "local"
        name = f"{provider.id} ({where})" if provider.id else "none (LLM disabled)"
        console.print(
            f"LLM provider: {name}, level {privacy_level}, payloads recorded: "
            f"{result.egress_sent}, blocked by guard: {result.egress_blocked}",
            markup=False,
        )
        if (own := provider.on_site) is not None:
            asked = "first" if own.routing == "local_first" else "about L0 findings"
            console.print(f"model on your network: {own.id}, asked {asked}", markup=False)
        for judge in provider.judges:
            where = "remote" if judge.remote else "local"
            console.print(f"judged too by: {judge.id} ({where})", markup=False)
        for usage in usage_lines(result.llm_usage):
            console.print(usage, markup=False, soft_wrap=True)
        if (reviewed := review_line(result.llm_usage)) is not None:
            console.print(reviewed, markup=False, soft_wrap=True)
        to_others = any(judge.remote for judge in provider.judges)
        if provider.kind in LOCAL_KINDS and result.egress_sent and not to_others:
            console.print(
                "provider is local/mock: payloads were recorded but not transmitted", markup=False
            )
        for path in result.report_files:
            console.print(f"report: {path}", markup=False, soft_wrap=True)
        console.print(f"next: codekavach privacy inspect --scan {result.scan_id}", markup=False)
        console.print(f"next: codekavach report --scan {result.scan_id}", markup=False)

    return render


def _check_provider_settings(out: Output, cli_ctx: "CliContext") -> None:
    """Say before anything is sent that a cost limit cannot hold, or a region may not."""
    from codekavach.config.errors import ConfigErrorCode  # noqa: PLC0415

    names = {
        ConfigErrorCode.CK_CFG_080: "cost_limit_without_prices",
        ConfigErrorCode.CK_CFG_081: "model_outside_region",
    }
    for issue in cli_ctx.loaded.warnings:
        if issue.code in names:
            message = f"{issue.message} [{issue.code.value}]"
            out.warn(names[issue.code], message, hint=issue.hint)


def _warnings(out: Output, result: CliScanResult, settings: "Settings") -> None:
    from codekavach.core.coverage import warning_notes  # noqa: PLC0415
    from codekavach.core.notices import MOCK_FALLBACK  # noqa: PLC0415
    from codekavach.core.store.usage import notices_of  # noqa: PLC0415

    if result.stages_run == 0:
        out.warn("no_stages", "no stages are installed; nothing was analysed")
    for stage in result.degraded_stages:
        name, _, engine = stage.partition(":")
        what = f"engine {engine} did not finish" if engine else f"stage {name} failed"
        out.warn("stage_degraded", f"{what}; the scan continued without it")
    if result.summary is not None and result.summary.files_scanned == 0:
        out.warn("nothing_scanned", "the target holds no text file to scan; nothing was analysed")
    for note in warning_notes(result.summary, settings):
        out.warn("not_analysed", note)
    if result.egress_blocked:
        out.warn(
            "egress_blocked",
            f"the egress guard blocked {result.egress_blocked} payload(s); "
            "those candidates are reported from deterministic evidence",
        )
    for name, state in result.detector_gaps:
        out.warn(
            "detector_unavailable",
            f"the optional detector {name} was asked for (privacy.detect) and not used: {state}",
            hint="codekavach doctor --category privacy",
        )
    for name, payloads in result.perturbation_gaps:
        out.warn(
            "perturbation_not_applied",
            f"privacy.perturb.{name} is on and does not know the language of {payloads} "
            "payload(s); they keep the structure of the code",
        )
    if result.not_prepared:
        reasons = ", ".join(f"{code}: {count}" for code, count in result.not_prepared.items())
        out.warn(
            "not_prepared",
            f"{sum(result.not_prepared.values())} candidate(s) could not be made safe to send, so "
            f"the model did not review them ({reasons}); they are reported from deterministic "
            "evidence",
        )
    usage = result.llm_usage or {}
    for notice in notices_of(usage):
        if notice.code != MOCK_FALLBACK:  # said before the scan
            out.warn(notice.code, notice.message)
    if usage.get("stopped_by"):
        left = usage.get("over_budget") or 0
        after = (
            f"{left} candidate(s) were not reviewed by the model and are reported from "
            "deterministic evidence"
            if left
            else "every candidate was reviewed, and what came after was left out"
        )
        out.warn("llm_budget_exhausted", f"llm.budget.{usage['stopped_by']} was reached; {after}")
    if usage.get("adjusted"):
        out.warn(
            "llm_request_adjusted",
            f"{usage['adjusted']} request(s) were sent again in another form because the model "
            "refused a setting or cut its answer off; see the troubleshooting section of the "
            "provider guide",
        )


def scan_command(  # noqa: PLR0917 - Typer maps each parameter to one option
    ctx: typer.Context,
    target: Annotated[
        str, typer.Argument(help="Directory, file, archive or git URL to scan.")
    ] = ".",
    fail_on: Annotated[
        FailOn | None,
        typer.Option("--fail-on", case_sensitive=False, help="Severity that fails the scan."),
    ] = None,
    no_llm: Annotated[
        bool, typer.Option("--no-llm", help="Run deterministic engines only.")
    ] = False,
    formats: Annotated[
        list[str] | None,
        typer.Option(
            "--format",
            autocompletion=complete_report_format,
            help="Report format(s); repeatable or comma-separated.",
        ),
    ] = None,
    output_dir: Annotated[
        Path | None, typer.Option("--output-dir", help="Directory for report files.")
    ] = None,
    jobs: Annotated[int | None, typer.Option("--jobs", help="Worker processes.")] = None,
    include: Annotated[
        list[str] | None, typer.Option("--include", help="Glob to include; repeatable.")
    ] = None,
    exclude: Annotated[
        list[str] | None,
        typer.Option("--exclude", help="Glob to exclude; repeatable; replaces configured ones."),
    ] = None,
    rules: Annotated[
        list[Path] | None, typer.Option("--rules", help="Extra rule path; repeatable.")
    ] = None,
    engine: Annotated[
        list[str] | None, typer.Option("--engine", help="Engine to enable; repeatable.")
    ] = None,
    skip_engine: Annotated[
        list[str] | None, typer.Option("--skip-engine", help="Engine to disable; repeatable.")
    ] = None,
    strict: Annotated[
        bool,
        typer.Option(
            "--strict",
            help="Exit 4 when a stage failed and the scan continued, or when the model review did "
            "not work and no code finding got one.",
        ),
    ] = False,
    strict_privacy: Annotated[
        bool,
        typer.Option("--strict-privacy", help="Exit 3 when the egress guard blocked a payload."),
    ] = False,
    resume: Annotated[
        str | None,
        typer.Option(
            "--resume",
            metavar="[SCAN_ID|latest]",
            help="Continue an interrupted scan (latest when no id is given). A scan with a model "
            "needs the vault it started with: its key gives the same pseudonyms again.",
        ),
    ] = None,
    no_cache: Annotated[
        bool, typer.Option("--no-cache", help="Run every stage again; use no cached result.")
    ] = False,
    refresh_stage: Annotated[
        list[str] | None,
        typer.Option("--refresh-stage", help="Stage or group to run again; repeatable."),
    ] = None,
    accept_egress: Annotated[
        bool,
        typer.Option(
            "--accept-egress",
            help="Approve sending sanitised payloads to the remote provider for this run.",
        ),
    ] = False,
    ref: Annotated[
        str | None,
        typer.Option("--ref", help="Branch, tag or commit to clone (git URL targets)."),
    ] = None,
    depth: Annotated[int, typer.Option("--depth", min=1, help="History depth of a git clone.")] = 1,
    git_credential: Annotated[
        str | None,
        typer.Option(
            "--git-credential",
            metavar="REF",
            help="Secret reference (env:NAME) for an https git remote; never the secret.",
        ),
    ] = None,
    stdin_filename: Annotated[
        str | None,
        typer.Option(
            "--stdin-filename",
            metavar="NAME",
            help="File name for the code read from standard input (target '-').",
        ),
    ] = None,
    diff_since: Annotated[
        str | None,
        typer.Option(
            "--diff-since",
            metavar="REF_OR_SCAN_ID",
            help="Report what changed since a git ref or an earlier scan: the whole tree is "
            "analysed, and only findings the change introduced or exposed count.",
        ),
    ] = None,
    diff_files_only: Annotated[
        bool,
        typer.Option(
            "--diff-files-only",
            help="With --diff-since, read the changed files only. Faster, but blind to what the "
            "change does to the other files.",
        ),
    ] = False,
    gate: Annotated[
        GateMode | None,
        typer.Option(
            "--gate",
            case_sensitive=False,
            help="Findings that --fail-on counts: new (introduced or exposed by the change) or "
            "all. Default: new with --diff-since, otherwise all.",
        ),
    ] = None,
    gate_rule: Annotated[
        list[str] | None,
        typer.Option(
            "--gate-rule",
            metavar="RULE",
            help="What findings do, as a mode (monitor, comment or block) and conditions: "
            "'monitor rule=taint.*' or 'block cwe=89 path=src/**'. Repeatable; the strictest of "
            "all sources wins.",
        ),
    ] = None,
    decisions: Annotated[
        Path | None,
        typer.Option(
            "--decisions",
            metavar="FILE",
            exists=True,
            dir_okay=False,
            help="Approved decisions of the team, exported from the server.",
        ),
    ] = None,
    include_deleted: Annotated[
        bool,
        typer.Option(
            "--include-deleted/--no-include-deleted",
            help="Count files deleted since the --diff-since base in the coverage record.",
        ),
    ] = False,
    subproject: Annotated[
        list[str] | None,
        typer.Option("--subproject", metavar="PATH", help="Scan only this directory; repeatable."),
    ] = None,
    keep_state: Annotated[
        bool,
        typer.Option(
            "--keep-state",
            help="Keep the working copy made for a git, archive or standard-input target.",
        ),
    ] = False,
    progress: Annotated[
        ProgressMode,
        typer.Option(
            "--progress",
            case_sensitive=False,
            help="Progress on stderr: auto picks bar on a terminal, plain when piped, off "
            "under --quiet or --json.",
        ),
    ] = ProgressMode.auto,
) -> None:
    """Scan a code base and print a severity summary."""
    from codekavach.cli.consent import EgressConsent, ensure_egress_consent  # noqa: PLC0415
    from codekavach.cli.context import with_overrides, with_target  # noqa: PLC0415
    from codekavach.config.overrides import (  # noqa: PLC0415
        overrides_from_flags,
        parse_gate_rules,
    )

    if resume is not None and no_cache:
        raise UsageError(
            "--resume relies on the stage cache and cannot be combined with --no-cache",
            code="resume_no_cache_conflict",
        )
    ingest_options = ingest_options_from_flags(
        target=target,
        ref=ref,
        depth=depth,
        git_credential=git_credential,
        stdin_filename=stdin_filename,
        diff_since=diff_since,
        diff_files_only=diff_files_only,
        include_deleted=include_deleted,
        subprojects=tuple(subproject or ()),
    )
    counted = gate_of(gate, diff_since)
    local = check_target(target)
    if local is not None:
        with_target(ctx, local if local.is_dir() else local.parent, diff_since)
    cli_ctx = with_overrides(
        ctx,
        overrides_from_flags(
            fail_on=fail_on.value if fail_on else None,
            gate_rules=parse_gate_rules(gate_rule or ()),
            decisions=str(decisions.resolve()) if decisions else None,
            no_llm=no_llm,
            formats=split_formats(formats or []),
            output_dir=str(output_dir) if output_dir else None,
            jobs=jobs,
            include=tuple(include or ()),
            exclude=tuple(exclude or ()),
            rules=tuple(str(path) for path in rules or ()),
            engine=tuple(engine or ()),
            skip_engine=tuple(skip_engine or ()),
        ),
    )
    out = get_output(ctx)
    _check_rule_packs(cli_ctx)
    _check_data_files(out)
    provider = resolve_provider(cli_ctx)
    maybe_show_first_run_notice(ctx)
    _announce_fallback(out, provider)
    consent = EgressConsent("not-required")
    if provider.id is not None:
        consent = ensure_egress_consent(
            ctx,
            provider_id=provider.id,
            provider=cli_ctx.settings.llm.providers[provider.id],
            level=cli_ctx.privacy_level,
            accept=accept_egress,
        )
    if consent.source != "not-required":
        out.info(f"remote egress to {provider.id} accepted via {consent.source}")
    for judge in provider.judges:  # each of them receives the payloads too
        agreed = ensure_egress_consent(
            ctx,
            provider_id=judge.id,
            provider=cli_ctx.settings.llm.providers[judge.id],
            level=cli_ctx.privacy_level,
            accept=accept_egress,
        )
        if agreed.source != "not-required":
            out.info(f"remote egress to {judge.id} accepted via {agreed.source}")
            consent = agreed
    if provider.id is not None and not no_llm:
        _check_provider_key(out, cli_ctx, provider.id)
        for judge in provider.judges:
            _check_provider_key(out, cli_ctx, judge.id, judge=True)
        if str(cli_ctx.privacy_level.value) != "L0" or provider.on_site is not None:
            _check_vault_key(out, cli_ctx)
        _check_provider_settings(out, cli_ctx)
    result = execute_scan(
        cli_ctx,
        target,
        listen=lambda bus: progress_listener(ctx, bus, progress),
        consent=consent,
        resume=resume,
        use_cache=False if no_cache else None,
        refresh=tuple(refresh_stage or ()),
        out=out,
        ingest_options=ingest_options,
        keep_work=keep_state,
    )
    result = with_failed_checks(result, cli_ctx.settings)
    level = str(cli_ctx.privacy_level.value)
    threshold = replace(
        evaluate_threshold(result.findings, cli_ctx.settings.scan.fail_on, counted),
        unread=result.summary.changed_files_unread if result.summary is not None else 0,
        fail_on_unread=cli_ctx.settings.scan.fail_on_unread,
    )
    _warnings(out, result, cli_ctx.settings)
    out.result(
        scan_data(
            result,
            target=target,
            provider=provider,
            privacy_level=level,
            threshold=threshold,
            consent_source=consent.source,
        ),
        human=_renderer(result, provider, level, threshold),
    )
    refusal = exit_error(
        final_exit_code(result, threshold, strict=strict, strict_privacy=strict_privacy),
        result,
        threshold,
    )
    if refusal is not None:
        raise refusal


def exit_error(
    code: ExitCode, result: CliScanResult, threshold: ThresholdResult
) -> CliError | None:
    """The error that gives a rendered scan its exit code, or ``None`` for 0."""
    if code is ExitCode.INTERNAL:
        if not result.degraded_stages:
            return InternalError(
                "the model reviewed no code finding and --strict is set", code="not_reviewed"
            )
        stages = ", ".join(result.degraded_stages)
        return InternalError(
            f"stage(s) failed and --strict is set: {stages}", code="stage_degraded"
        )
    if code is ExitCode.PRIVACY_BLOCK:
        reason = "egress_blocked"
        why = (
            f"the egress guard blocked {result.egress_blocked} payload(s) and --strict-privacy "
            "is set"
        )
        if result.failed_checks:
            reason = result.failed_checks[0][0]
            why = f"the gate is not met: {'; '.join(said for _, said in result.failed_checks)}"
        return PrivacyBlockError(why, code=reason)
    if code is ExitCode.FINDINGS and not threshold.exceeded:
        files = "source file" if threshold.unread == 1 else "source files"
        return ThresholdExceeded(
            f"the change holds {threshold.unread} {files} that could not be read or parsed, and "
            "scan.fail_on_unread is set"
        )
    if code is ExitCode.FINDINGS:
        findings = f"finding{'' if threshold.counted_at_or_above == 1 else 's'}"
        why = "blocked by the gate" if threshold.by_rule else f"at or above {threshold.fail_on}"
        return ThresholdExceeded(f"{threshold.counted_at_or_above} {findings} {why}")
    return None
