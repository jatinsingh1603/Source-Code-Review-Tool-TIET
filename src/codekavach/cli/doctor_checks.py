"""The checks of ``codekavach doctor`` that look outside the Python process (E05-21).

Owning epic: E05.

``doctor`` (``codekavach.cli.doctor``) holds the framework and the checks that need nothing but
this process. The checks here concern what the settings ask for: external analysis engines, LLM
providers and the prerequisites of the requested report formats. They are built from the loaded
settings when the command starts, one check per enabled engine, per enabled provider and per
requested format, so ``--list`` shows what ``doctor`` would examine in this project. Every check
is optional: a missing engine, key or library is a warning, because CodeKavach's native analysis
and the local test doubles work without them.

Engines. ``engine:<name>`` asks the engine adapter of the plugin registry (epic E14) for its probe,
``adapter.probe(settings)``, and maps the result. The result needs the attributes ``available``
(bool), ``version``, ``path`` or ``image`` (strings or ``None``) and ``install_hint`` (a string or
``None``). The probe starts the engine's version command; this module starts no process itself.

Providers. ``provider:<id>:configured`` reads the secret reference through ``secret_status``
(availability only; no value is read into the output). ``provider:<id>:reachable`` is the one check
that causes an outbound LLM request, and it follows the rules of a scan (I1, I2, I4):

* it runs only with ``--probe-providers``;
* the request is built and sent by the provider adapter through the egress transport (epic E22),
  reached through ``load_backend``; this module opens no connection and builds no request, and the
  probe carries a constant prompt and no client data;
* a remote provider is probed only when ``llm.allow_remote`` is true, the privacy level is not
  ``L0``, and the consent gate of ``codekavach.cli.consent`` is satisfied by a stored grant,
  ``--accept-egress`` or ``CODEKAVACH_ACCEPT_EGRESS=1``. ``doctor`` never asks the question and
  never stores a grant: without consent the check is ``SKIP consent required`` and nothing is sent;
* under ``--offline`` a remote provider is skipped by the runner before this code runs, while a
  local provider (``ollama`` or a loopback server, ``ProviderSettings.is_remote`` is false) is still
  probed, because loopback traffic leaves nothing;
* a failure shows a reason code and its hint, never the text of the transport's error.

Reports. ``report:pdf`` and ``report:fonts`` exist when ``reporting.formats`` names ``pdf``. The
first asks the PDF renderer what it lacks (``codekavach.report.render.pdf``), the second asks
fontconfig which families cover a script (``codekavach.report.render.fonts``).

Output is pasted into issue trackers. Texts that come from an adapter are limited to one short line
without control characters. The page ``docs/reference/cli-doctor.md`` lists every check.
"""

import functools
import importlib
import importlib.util
import platform
import re
import sys
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Final

from pydantic import JsonValue
from typer import _click as click  # Typer >= 0.27 ships its own copy of Click

from codekavach.cli.backends import load_backend
from codekavach.cli.consent import ensure_egress_consent
from codekavach.cli.context import CliContext
from codekavach.cli.doctor import (
    DEFAULT_TIMEOUT_SECONDS,
    OPTIONAL_GRAMMARS,
    REQUIRED_GRAMMARS,
    Check,
    CheckStatus,
    LocalCheck,
    Outcome,
)
from codekavach.cli.errors import PrivacyBlockError
from codekavach.cli.providers import (
    DISABLED_LINE,
    LOCAL_DOUBLES,
    credential_state,
    probe_data,
)
from codekavach.config.models.reporting import ReportFormat
from codekavach.core.plugins.discovery import discover
from codekavach.core.plugins.policy import apply_policy

if TYPE_CHECKING:
    from codekavach.config import Settings
    from codekavach.config.models.llm import ProviderSettings
    from codekavach.core.pipeline.context import ConsentDecision

ENGINES: Final = "engines"
PROVIDERS: Final = "providers"
REPORT: Final = "report"
RULES: Final = "rules"
RISK: Final = "risk"
CATEGORIES: Final = (RULES, RISK, ENGINES, PROVIDERS, REPORT)
TABLES_HINT: Final = "reinstall CodeKavach, or correct CODEKAVACH_DATA_DIR"
PACKS_HINT: Final = "reinstall CodeKavach, or correct engines.rule_packs"
ENGINE_GROUP: Final = "codekavach.engines"
PROBE_HINT: Final = "use --probe-providers"
UNSELECTED: Final = "not in engines.enabled"
MAX_TEXT: Final = 120
PROBE_TIMEOUT_SHARE: Final = 0.8
SCRIPT_DEVANAGARI: Final = "devanagari"
_CONTROL: Final = re.compile(r"[\x00-\x1f\x7f-\x9f]+")

PDF_HINTS: Final[Mapping[str, str]] = {
    "Linux": "install Pango, for example: apt install libpango-1.0-0 libpangoft2-1.0-0",
    "Darwin": "install the Pango library: brew install pango",
    "Windows": "WeasyPrint needs the GTK runtime on Windows; use the devcontainer or WSL 2",
}
PDF_HINT_FALLBACK: Final = "install the Pango and HarfBuzz libraries that WeasyPrint needs"
FONT_HINT: Final = (
    "install a font that covers Devanagari, for example Noto Sans Devanagari "
    "(apt install fonts-noto-core); macOS and Windows ship one"
)
ENGINE_MISSING_HINT: Final = (
    "install the plugin that provides this engine, or remove it from engines.enabled"
)
ENGINE_NOT_FOUND_HINT: Final = "install the engine itself, or remove it from engines.enabled"
KEY_HINT: Final = "set the variable or change the reference; see `codekavach config key status`"
KEYRING_HINT: Final = "install a keyring backend, or use an env: reference for this provider"
CONSENT_HINT: Final = (
    "run `codekavach privacy consent grant --provider {provider}` on a terminal, "
    "or pass --accept-egress"
)

Probe = Callable[[CliContext], Outcome]


def _text(value: object, limit: int = MAX_TEXT) -> str | None:
    """A short single line from ``value``, or ``None`` when it is not a non-empty string."""
    if not isinstance(value, str):
        return None
    line = _CONTROL.sub(" ", value).strip()
    if not line:
        return None
    return line if len(line) <= limit else line[: limit - 1] + "…"


def _check(
    name: str,
    category: str,
    probe: Probe,
    *,
    needs_network: bool = False,
    remediation: str | None = None,
) -> LocalCheck:
    return LocalCheck(
        name, category, probe, required=False, needs_network=needs_network, remediation=remediation
    )


# engines


def engine_adapters(settings: "Settings") -> Mapping[str, object]:
    """The engine adapters of the plugin registry, by name; the ``[plugins]`` policy applies."""
    registry = load_backend(
        "codekavach.core.plugins.registry",
        "registry_from_environment",
        feature="the plugin registry",
    )(settings)
    found: Mapping[str, object] = registry.engines()
    return found


def _installed_engine_names(settings: "Settings") -> set[str]:
    """The engines whose plugins may load under the policy; read from metadata, nothing imported."""
    allowed, _disabled = apply_policy(discover((ENGINE_GROUP,)), settings.plugins)
    return {spec.name for spec in allowed}


def _engine_mode(settings: "Settings", name: str) -> str:
    """How the settings treat engine ``name``.

    ``enabled`` (asked for), ``disabled`` (switched off), ``unselected`` (``engines.enabled`` lists
    other engines) or ``implicit`` (nothing names it and ``engines.enabled`` is empty, so every
    installed engine runs).
    """
    engines = settings.engines
    option = engines.options.get(name)
    if option is not None and option.enabled is not None:
        return "enabled" if option.enabled else "disabled"
    if name in engines.disabled:
        return "disabled"
    if name in engines.enabled:
        return "enabled"
    return "unselected" if engines.enabled else "implicit"


def _engine_details(result: object) -> tuple[dict[str, JsonValue], str]:
    """The fields of a probe result that may be shown, and the summary line built from them."""
    version = _text(getattr(result, "version", None))
    path = _text(getattr(result, "path", None))
    image = _text(getattr(result, "image", None))
    shown = {"version": version, "path": path, "image": image}
    details: dict[str, JsonValue] = {"adapter": True}
    details.update({key: value for key, value in shown.items() if value is not None})
    where = path or image
    parts = [part for part in (version, f"at {where}" if where else None) if part]
    return details, " ".join(parts) or "runnable"


def _not_runnable(mode: str, result: object) -> Outcome:
    """The outcome of an engine whose probe found it absent."""
    if mode == "implicit":
        return Outcome(CheckStatus.SKIP, "not installed", {"adapter": True})
    hint = _text(getattr(result, "install_hint", None))
    return Outcome(
        CheckStatus.WARN,
        "enabled, but not installed",
        {"adapter": True},
        remediation=hint or ENGINE_NOT_FOUND_HINT,
    )


def _engine_outcome(  # noqa: PLR0911 - one return per documented state of an engine
    settings: "Settings", name: str, mode: str, adapters: Callable[[], Mapping[str, object]]
) -> Outcome:
    if mode in {"disabled", "unselected"}:
        return Outcome(CheckStatus.SKIP, "disabled" if mode == "disabled" else UNSELECTED)
    adapter = adapters().get(name)
    probe = getattr(adapter, "probe", None)
    if not callable(probe):
        if mode == "implicit":
            return Outcome(CheckStatus.SKIP, "its adapter is not available")
        return Outcome(
            CheckStatus.WARN,
            "enabled, but no adapter for it is installed",
            {"adapter": False},
            remediation=ENGINE_MISSING_HINT,
        )
    gate = _attestation_gate(settings, name, adapter)
    if gate is not None and gate.status is CheckStatus.WARN:
        if mode == "enabled":
            return gate
        return Outcome(
            CheckStatus.SKIP, "left out: its licence attestation is not set", gate.details
        )
    result = probe(settings)
    if getattr(result, "available", False) is not True:
        return _not_runnable(mode, result)
    details, summary = _engine_details(result)
    if gate is not None and gate.status is CheckStatus.PASS:
        details.update(gate.details)
        summary = f"{summary}; {gate.summary}"
    return Outcome(CheckStatus.PASS, summary, details)


def _attestation_gate(settings: "Settings", name: str, adapter: object) -> Outcome | None:
    """For an engine whose licence needs the operator's attestation: its sentence, set or not.

    ``None`` for every other engine. The sentence is shown verbatim (E15-03), both when the
    attestation is missing (as the remediation) and when it is set (in the details).
    """
    spec = getattr(adapter, "spec", None)
    if spec is None or getattr(spec, "scans_proprietary_code", True) is not False:
        return None
    from codekavach.analysis.engines.errors import attestation_sentence  # noqa: PLC0415
    from codekavach.analysis.engines.registry import (  # noqa: PLC0415
        ATTESTATION_OPTION,
        is_attested,
    )

    sentence = attestation_sentence(name)
    option = settings.engines.options.get(name)
    value = None if option is None else option.options.get(ATTESTATION_OPTION)
    if is_attested(value):
        return Outcome(
            CheckStatus.PASS,
            "enabled under the client's own licence (attested)",
            {"attestation": sentence},
        )
    return Outcome(
        CheckStatus.WARN,
        "enabled, but its licence attestation is not set",
        {"adapter": True, "attestation": sentence},
        remediation=(
            f"set engines.options.{name}.options.{ATTESTATION_OPTION} to confirm: {sentence}"
        ),
    )


def _engine_check(
    settings: "Settings", name: str, adapters: Callable[[], Mapping[str, object]]
) -> Check:
    mode = _engine_mode(settings, name)

    def probe(_ctx: CliContext) -> Outcome:
        return _engine_outcome(settings, name, mode, adapters)

    return _check(f"engine:{name}", ENGINES, probe)


def engine_checks(settings: "Settings") -> list[Check]:
    """One ``engine:<name>`` check for every engine the settings name or the environment offers.

    With an empty ``engines.enabled`` every installed engine is a candidate: it passes when found
    and is skipped when not, because nothing asked for it. An engine named in ``engines.enabled``
    (or by ``engines.options.<id>.enabled``) that is absent is a warning; a disabled one is a skip.
    """
    engines = settings.engines
    names = set(engines.enabled) | set(engines.disabled) | set(engines.options)
    names |= _installed_engine_names(settings)
    adapters = functools.cache(lambda: engine_adapters(settings))  # the plugins load once
    return [_engine_check(settings, name, adapters) for name in sorted(names)]


# providers


@dataclass(frozen=True)
class ProbePlan:
    """What the command line asks of the provider probe."""

    ctx: click.Context | None = None  # the click context the consent gate needs
    enabled: bool = False  # --probe-providers
    accept: bool = False  # --accept-egress
    timeout: float = DEFAULT_TIMEOUT_SECONDS  # --timeout; the probe gets a share of it


def _configured_outcome(provider: "ProviderSettings", cli_ctx: CliContext) -> Outcome:
    kind = str(provider.kind)
    if not cli_ctx.settings.llm.enabled:
        return Outcome(CheckStatus.SKIP, DISABLED_LINE)
    details: dict[str, JsonValue] = {"kind": kind, "remote": provider.is_remote}
    if kind in LOCAL_DOUBLES:
        return Outcome(CheckStatus.PASS, f"kind {kind}", details)
    state, refs = credential_state(provider, cli_ctx, check=True)
    names: list[JsonValue] = [*refs]
    details.update({"credential": state, "references": names})
    if state == "not-required":
        return Outcome(CheckStatus.PASS, f"kind {kind}, no credential needed", details)
    if state == "set":
        return Outcome(CheckStatus.PASS, f"kind {kind}, credential available", details)
    if state == "backend-unavailable":
        summary = "the keyring backend is unavailable"
        return Outcome(CheckStatus.WARN, summary, details, remediation=KEYRING_HINT)
    summary = f"{refs[0]} is not set" if len(refs) == 1 else f"none of {', '.join(refs)} is set"
    return Outcome(CheckStatus.WARN, summary, details, remediation=KEY_HINT)


def _no_consent(provider_id: str) -> Outcome:
    hint = CONSENT_HINT.format(provider=provider_id)
    return Outcome(CheckStatus.SKIP, "consent required", remediation=hint)


def _consent_for(
    plan: ProbePlan, provider_id: str, provider: "ProviderSettings", cli_ctx: CliContext
) -> tuple[Outcome | None, "ConsentDecision | None"]:
    """``(skip, None)`` without consent, ``(None, decision)`` when the probe may be sent.

    Never asks a question and never stores a grant (``interactive=False``).
    """
    if plan.ctx is None:
        return _no_consent(provider_id), None
    try:
        consent = ensure_egress_consent(
            plan.ctx,
            provider_id=provider_id,
            provider=provider,
            level=cli_ctx.privacy_level,
            accept=plan.accept,
            interactive=False,
        )
    except PrivacyBlockError:
        return _no_consent(provider_id), None
    return None, consent.decision()


def _gate(  # noqa: PLR0911 - one return per reason
    provider: "ProviderSettings", cli_ctx: CliContext, plan: ProbePlan
) -> Outcome | None:
    """The reason not to probe before consent is even asked, or ``None``."""
    settings = cli_ctx.settings
    if not plan.enabled:
        return Outcome(CheckStatus.SKIP, PROBE_HINT)
    if not settings.llm.enabled:
        return Outcome(CheckStatus.SKIP, DISABLED_LINE)
    kind = str(provider.kind)
    if kind in LOCAL_DOUBLES:
        return Outcome(CheckStatus.PASS, f"local {kind} provider; nothing was sent", {"kind": kind})
    if not settings.llm.permits_command(provider):
        return Outcome(CheckStatus.SKIP, "command providers are not allowed")
    if provider.is_remote and not settings.llm.allow_remote:
        return Outcome(CheckStatus.SKIP, "remote providers are not allowed")
    if provider.is_remote and settings.privacy.level.sends_nothing_external:
        level = settings.privacy.level.value
        return Outcome(CheckStatus.SKIP, f"privacy level {level} sends nothing")
    return None


def _reachable_outcome(
    provider_id: str, provider: "ProviderSettings", cli_ctx: CliContext, plan: ProbePlan
) -> Outcome:
    stop = _gate(provider, cli_ctx, plan)
    if stop is not None:
        return stop
    decision = None
    if provider.is_remote:
        skip, decision = _consent_for(plan, provider_id, provider, cli_ctx)
        if skip is not None:
            return skip
    send = load_backend("codekavach.llm.providers", "probe_provider", feature="provider probe")
    kind = str(provider.kind)
    result = send(
        provider_id,
        cli_ctx.settings,
        model=None,
        structured=False,
        timeout=plan.timeout * PROBE_TIMEOUT_SHARE,
        consent=decision,
        project_root=cli_ctx.loaded.project_root,
    )
    data = probe_data(result, provider_id=provider_id, kind=kind, settings=cli_ctx.settings)
    latency = data["latency_ms"]
    details: dict[str, JsonValue] = {
        "kind": kind,
        "remote": provider.is_remote,
        "latency_ms": latency,
    }
    if data["ok"]:
        summary = f"answered in {latency} ms" if latency else "answered"
        return Outcome(CheckStatus.PASS, summary, details)
    details["reason"] = data["reason_code"]
    return Outcome(
        CheckStatus.FAIL, f"probe failed: {data['reason_code']}", details, remediation=data["hint"]
    )


def _provider_checks(
    provider_id: str, provider: "ProviderSettings", plan: ProbePlan
) -> list[Check]:
    def configured(cli_ctx: CliContext) -> Outcome:
        return _configured_outcome(provider, cli_ctx)

    def reachable(cli_ctx: CliContext) -> Outcome:
        return _reachable_outcome(provider_id, provider, cli_ctx, plan)

    return [
        _check(f"provider:{provider_id}:configured", PROVIDERS, configured),
        _check(
            f"provider:{provider_id}:reachable",
            PROVIDERS,
            reachable,
            needs_network=provider.is_remote,
        ),
    ]


def provider_checks(settings: "Settings", plan: ProbePlan | None = None) -> list[Check]:
    """``provider:<id>:configured`` and ``provider:<id>:reachable`` for every enabled provider.

    Without ``plan.enabled`` (``--probe-providers``) no ``reachable`` check ever sends anything.
    """
    plan = plan or ProbePlan()
    checks: list[Check] = []
    for provider_id in sorted(settings.llm.providers):
        provider = settings.llm.providers[provider_id]
        if provider.enabled:
            checks.extend(_provider_checks(provider_id, provider, plan))
    return checks


# reports


def _pdf_outcome(_ctx: CliContext) -> Outcome:
    missing = load_backend(
        "codekavach.report.render.pdf", "check_prerequisites", feature="the PDF report"
    )
    if not missing():
        return Outcome(CheckStatus.PASS, "WeasyPrint and its libraries load")
    hint = PDF_HINTS.get(platform.system(), PDF_HINT_FALLBACK)
    return Outcome(
        CheckStatus.WARN,
        "PDF reports cannot be produced on this machine",
        {"os": platform.system()},
        remediation=hint,
    )


def _fonts_outcome(_ctx: CliContext) -> Outcome:
    find = load_backend("codekavach.report.render.fonts", "find_fonts", feature="the font probe")
    try:
        found = find(SCRIPT_DEVANAGARI)
    except OSError:
        hint = PDF_HINTS.get(platform.system(), PDF_HINT_FALLBACK)
        return Outcome(
            CheckStatus.WARN, "the fonts cannot be read without fontconfig", remediation=hint
        )
    families = sorted({family for item in found if (family := _text(item, 60))})
    details: dict[str, JsonValue] = {"script": SCRIPT_DEVANAGARI, "fonts": [*families]}
    if families:
        return Outcome(CheckStatus.PASS, f"{len(families)} font(s) cover Devanagari", details)
    return Outcome(CheckStatus.WARN, "no font covers Devanagari", details, remediation=FONT_HINT)


HIGHLIGHT_HINT: Final = "install the reports extra: pip install 'codekavach[reports]'"


def _highlighting_outcome(_ctx: CliContext) -> Outcome:
    lexer_name = load_backend(
        "codekavach.report.render.snippets", "lexer_name", feature="the snippet renderer"
    )
    lexer_name("python")
    if importlib.util.find_spec("pygments") is None:
        return Outcome(
            CheckStatus.WARN,
            "Pygments is not installed; code snippets are shown without colour",
            remediation=HIGHLIGHT_HINT,
        )
    return Outcome(CheckStatus.PASS, "Pygments colours the code snippets")


def _templates_outcome(settings: "Settings") -> Probe:
    def probe(_ctx: CliContext) -> Outcome:
        check = load_backend(
            "codekavach.report.render.env", "check_templates", feature="the report templates"
        )
        template_dir = settings.reporting.template_dir
        problems = [text for item in check(template_dir) if (text := _text(item))]
        details: dict[str, JsonValue] = {
            "template_dir": str(template_dir) if template_dir is not None else None,
            "problems": [*problems],
        }
        if problems:
            return Outcome(
                CheckStatus.WARN,
                f"{len(problems)} report template(s) do not load",
                details,
                remediation="fix the templates named in details, or unset reporting.template_dir",
            )
        return Outcome(CheckStatus.PASS, "the report templates load", details)

    return probe


def _signing_outcome(settings: "Settings") -> Probe:
    def probe(ctx: CliContext) -> Outcome:
        check = load_backend(
            "codekavach.report.render.signing", "check_signing", feature="the signature of a PDF"
        )
        root = ctx.target_hint if ctx.target_hint is not None else Path.cwd()
        try:
            check(settings.reporting.integrity, project_root=root)
        except Exception as error:
            code = getattr(error, "reason_code", None)
            if code is None:
                raise
            return Outcome(CheckStatus.FAIL, str(error), {"reason": code})
        return Outcome(CheckStatus.PASS, "the PDF report can be signed")

    return probe


def _docx_template_outcome(settings: "Settings") -> Probe:
    def probe(ctx: CliContext) -> Outcome:
        root = ctx.target_hint if ctx.target_hint is not None else Path.cwd()
        template = root / Path(settings.reporting.docx.template or "").expanduser()
        if importlib.util.find_spec("docxtpl") is None:
            status = CheckStatus.WARN if settings.reporting.docx.template_fallback else None
            return Outcome(
                status or CheckStatus.FAIL,
                "a Word template needs the report-docx-template extra (docxtpl)",
                remediation="pip install 'codekavach[report-docx-template]'",
            )
        if not template.is_file():
            return Outcome(CheckStatus.FAIL, "reporting.docx.template names no file")
        return Outcome(CheckStatus.PASS, "the Word template can be used")

    return probe


def _theme_outcome(settings: "Settings") -> Probe:
    def probe(ctx: CliContext) -> Outcome:
        load = load_backend(
            "codekavach.report.render.theme", "load_theme", feature="the report theme"
        )
        root = ctx.target_hint if ctx.target_hint is not None else Path.cwd()
        theme, warnings = load(settings.reporting, project_root=root)
        found = [text for item in warnings if (text := _text(item))]
        details: dict[str, JsonValue] = {
            "theme": _text(getattr(theme, "name", "")),
            "warnings": [*found],
        }
        if found:
            return Outcome(
                CheckStatus.WARN,
                f"the report theme has {len(found)} problem(s); defaults are used for them",
                details,
                remediation="fix the colours or logo named in details, or use reporting.theme",
            )
        return Outcome(CheckStatus.PASS, "the report theme passes its checks", details)

    return probe


def report_checks(settings: "Settings") -> list[Check]:
    """The report checks of ``settings``.

    ``report:highlighting``, ``report:templates`` and ``report:theme`` always; ``report:pdf``
    and ``report:fonts`` when ``reporting.formats`` includes ``pdf``, ``report:signing`` when it is
    to be signed, and ``report:docx-template`` when a Word template is configured.
    """
    checks: list[Check] = [
        _check("report:highlighting", REPORT, _highlighting_outcome),
        _check("report:templates", REPORT, _templates_outcome(settings)),
        _check("report:theme", REPORT, _theme_outcome(settings)),
    ]
    if ReportFormat.pdf in settings.reporting.formats:
        checks += [
            _check("report:pdf", REPORT, _pdf_outcome),
            _check("report:fonts", REPORT, _fonts_outcome),
        ]
        if settings.reporting.integrity.sign_pdf:
            checks.append(_check("report:signing", REPORT, _signing_outcome(settings)))
    if ReportFormat.docx in settings.reporting.formats and settings.reporting.docx.template:
        checks.append(_check("report:docx-template", REPORT, _docx_template_outcome(settings)))
    return checks


def rule_checks(settings: "Settings") -> list[Check]:
    """``rules:packs``: required, because a scan without its rule packs finds less."""
    probe = _rule_packs_probe(settings)
    return [LocalCheck("rules:packs", RULES, probe, required=True, remediation=PACKS_HINT)]


def risk_checks() -> list[Check]:
    """``risk:mapping-tables``: without the tables findings carry no standard and no clause."""
    return [_check("risk:mapping-tables", RISK, _mapping_tables, remediation=TABLES_HINT)]


def external_checks(settings: "Settings", plan: ProbePlan | None = None) -> list[Check]:
    """The checks of this module: rules, risk tables, engines, providers, then report."""
    return [
        *rule_checks(settings),
        *risk_checks(),
        *engine_checks(settings),
        *provider_checks(settings, plan),
        *report_checks(settings),
    ]


def settings_unavailable(extra: Sequence[str] = ()) -> list[Check]:
    """One skipped placeholder per category, for a configuration that cannot be loaded.

    Without settings it is not known which engines, providers and formats were asked for. The
    placeholders keep ``--category`` working and point at ``config:valid``, which reports why.
    """

    def skipped(_ctx: CliContext) -> Outcome:
        return Outcome(CheckStatus.SKIP, "the configuration is invalid; see config:valid")

    return [_check(f"{category}:settings", category, skipped) for category in (*CATEGORIES, *extra)]


# air-gapped readiness (E39-02)

AIRGAPPED: Final = "airgapped"
AIRGAP_HINT: Final = "see docs/guide/deploy.md, section Air-gapped"
_LOOPBACK: Final = frozenset({"localhost", "127.0.0.1", "::1", "ip6-localhost"})
# Formats whose renderer needs an optional library, and the import names of those libraries.
REPORT_LIBRARIES: Final[Mapping[ReportFormat, tuple[str, ...]]] = {
    ReportFormat.html: ("jinja2",),
    ReportFormat.pdf: ("jinja2", "weasyprint"),
    ReportFormat.docx: ("docx",),
    ReportFormat.xlsx: ("xlsxwriter",),
    ReportFormat.annex: ("jinja2",),
    ReportFormat.delta: ("jinja2",),
}


class AirgapViolationError(ConnectionError):
    """A probe of the ``airgapped`` category tried to reach a non-loopback address."""

    def __init__(self, address: str) -> None:
        super().__init__(f"connection attempt to {address}")
        self.address = address


_GUARD_LOCK = threading.Lock()
_GUARDED: dict[int, list[str]] = {}  # thread id -> attempted addresses
_HOOK_STATE: list[bool] = []  # one entry once the audit hook is installed (it cannot be removed)


def _host_of(event: str, args: tuple[object, ...]) -> str | None:
    """The ``host:port`` an audited socket event aims at, or ``None`` for a local one."""
    if event == "socket.getaddrinfo":
        host, port = (*args, None, None)[:2]
    elif event in {"socket.connect", "socket.sendto"}:
        address = args[1] if len(args) > 1 else None
        if not isinstance(address, tuple) or not address:
            return None  # an AF_UNIX path or a socket pair: stays on this machine
        host, port = address[0], address[1] if len(address) > 1 else None
    else:
        return None
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    if not isinstance(host, str) or host in _LOOPBACK or host.startswith("127."):
        return None
    return f"{host}:{port}" if port is not None else host


def _audit(event: str, args: tuple[object, ...]) -> None:
    attempts = _GUARDED.get(threading.get_ident())
    if attempts is None or not event.startswith("socket."):
        return
    address = _host_of(event, args)
    if address is not None:
        attempts.append(address)
        raise AirgapViolationError(address)


def _install_audit_hook() -> None:
    with _GUARD_LOCK:
        if not _HOOK_STATE:
            sys.addaudithook(_audit)
            _HOOK_STATE.append(True)


def no_network(probe: Probe) -> Probe:
    """Wrap ``probe`` so that any connection beyond loopback becomes a definite failure.

    The audit hook refuses ``socket.connect``, ``socket.sendto`` and ``socket.getaddrinfo`` for
    any non-loopback address while the probe runs in its thread, and the attempt is remembered,
    so a probe that catches the error still ends as ``FAIL`` naming the address (I4 at the
    environment level: a check never times out silently on a missing route).
    """

    def guarded(ctx: CliContext) -> Outcome:
        _install_audit_hook()
        ident = threading.get_ident()
        attempts: list[str] = []
        _GUARDED[ident] = attempts
        try:
            outcome = probe(ctx)
        except AirgapViolationError:
            outcome = None
        finally:
            _GUARDED.pop(ident, None)
        if attempts:
            return Outcome(
                CheckStatus.FAIL,
                f"attempted a network connection to {attempts[0]}",
                {"attempted": [*dict.fromkeys(attempts)]},
                remediation="this step needs the network; stage its data in advance",
            )
        assert outcome is not None  # noqa: S101 - only a violation leaves it unset
        return outcome

    return guarded


def _airgapped(name: str, probe: Probe, remediation: str) -> LocalCheck:
    return LocalCheck(
        f"{AIRGAPPED}:{name}",
        AIRGAPPED,
        no_network(probe),
        required=True,
        needs_network=False,
        remediation=remediation,
    )


def _languages(settings: "Settings") -> list[str]:
    configured = [str(getattr(item, "value", item)) for item in settings.project.languages]
    return configured or [*REQUIRED_GRAMMARS, *OPTIONAL_GRAMMARS]


def _grammars_probe(settings: "Settings") -> Probe:
    def probe(_ctx: CliContext) -> Outcome:
        load = load_backend(
            "codekavach.parsing.grammars", "load_grammar", feature="tree-sitter grammars"
        )
        versions: dict[str, JsonValue] = {}
        missing: list[JsonValue] = []
        for language in _languages(settings):
            try:
                version = load(language)
            except Exception:  # noqa: BLE001 - the reason may name local paths
                missing.append(language)
                continue
            versions[language] = version if isinstance(version, str) else None
        details: dict[str, JsonValue] = {"grammars": versions, "missing": missing}
        if missing:
            names = ", ".join(str(item) for item in missing)
            return Outcome(CheckStatus.FAIL, f"grammar missing for {names}", details)
        return Outcome(CheckStatus.PASS, f"{len(versions)} grammar(s) load", details)

    return probe


def _rule_packs_probe(settings: "Settings") -> Probe:
    def probe(_ctx: CliContext) -> Outcome:
        from codekavach.analysis.rules.errors import RulePackNotFoundError  # noqa: PLC0415
        from codekavach.analysis.rules.loader import load_packs  # noqa: PLC0415

        if not settings.engines.native.rules:
            return Outcome(CheckStatus.PASS, "native rules are off; no pack is needed")
        wanted = list(settings.engines.rule_packs)
        try:
            packs = load_packs(settings)
        except RulePackNotFoundError as error:
            return Outcome(CheckStatus.FAIL, str(error), {"configured": [*wanted]})
        except Exception as error:  # noqa: BLE001 - reported by class name only
            return Outcome(CheckStatus.FAIL, f"rule packs do not load: {type(error).__name__}")
        ids: list[JsonValue] = [pack.id for pack in packs]
        if not packs and not settings.engines.rule_paths:
            return Outcome(CheckStatus.FAIL, "no rule pack is configured or found", {"loaded": ids})
        return Outcome(CheckStatus.PASS, f"{len(packs)} rule pack(s) load", {"loaded": ids})

    return probe


def _mapping_tables(_ctx: CliContext) -> Outcome:
    import yaml  # noqa: PLC0415

    from codekavach.core.cwe import default_data_dir  # noqa: PLC0415
    from codekavach.risk.taxonomy.loader import (  # noqa: PLC0415
        KnowledgeBaseError,
        parse_knowledge_base,
    )

    directory = default_data_dir()
    try:
        base = parse_knowledge_base(directory)
        sources = yaml.safe_load((directory / "SOURCES.yaml").read_text(encoding="utf-8"))
    except (KnowledgeBaseError, OSError, yaml.YAMLError):
        return Outcome(CheckStatus.FAIL, "the CWE, OWASP and compliance tables are not readable")
    retrieved = str(sources.get("retrieved", "")) if isinstance(sources, dict) else ""
    details: dict[str, JsonValue] = {
        "retrieved": retrieved or None,
        "cwe_catalogue": base.catalogue_version,
        "owasp": base.owasp_version,
        "cwe_top25": base.top25_version,
        "owasp_asvs": base.asvs_version,
        "weaknesses": len(base.weaknesses),
        "frameworks": {key: base.frameworks[key].review for key in sorted(base.frameworks)},
    }
    if not retrieved:
        return Outcome(CheckStatus.FAIL, "the tables carry no snapshot date", details)
    summary = (
        f"CWE {base.catalogue_version}, OWASP Top 10 {base.owasp_version}, CWE Top 25 "
        f"{base.top25_version}, ASVS {base.asvs_version}, retrieved {retrieved}"
    )
    if drafts := [key for key in sorted(base.frameworks) if base.frameworks[key].review == "draft"]:
        summary += f"; mapping in draft review: {', '.join(drafts)}"
    return Outcome(CheckStatus.PASS, summary, details)


def _osv_probe(settings: "Settings") -> Probe:
    def probe(_ctx: CliContext) -> Outcome:
        from codekavach.analysis.sca.advisories import default_mirror_dir  # noqa: PLC0415
        from codekavach.analysis.sca.mirror import mirror_status  # noqa: PLC0415

        if not (settings.sca.enabled and settings.engines.native.sca):
            return Outcome(CheckStatus.PASS, "dependency analysis is off; no snapshot is needed")
        rows = mirror_status(default_mirror_dir(), settings.sca.mirror_max_age_days)
        sources: dict[str, JsonValue] = {
            row.source: {"date": row.date, "age_days": row.age_days, "intact": row.intact}
            for row in rows
        }
        details: dict[str, JsonValue] = {"sources": sources}
        osv = [row for row in rows if row.source.startswith("osv")]
        if not osv:
            return Outcome(CheckStatus.FAIL, "no OSV advisory snapshot is staged", details)
        broken = [row.source for row in rows if not row.intact]
        if broken:
            return Outcome(
                CheckStatus.FAIL,
                f"snapshot file(s) fail their checksum: {', '.join(broken)}",
                details,
            )
        oldest = max((row.age_days for row in osv if row.age_days is not None), default=None)
        dates = sorted({str(row.date) for row in osv if row.date})
        summary = f"OSV snapshot of {', '.join(dates) or 'unknown date'}"
        if oldest is None or any(row.stale for row in osv):
            return Outcome(CheckStatus.WARN, f"{summary} is older than the limit", details)
        return Outcome(CheckStatus.PASS, f"{summary}, {oldest} day(s) old", details)

    return probe


def _report_dependencies_probe(settings: "Settings") -> Probe:
    def probe(_ctx: CliContext) -> Outcome:
        wanted = sorted(
            {name for fmt in settings.reporting.formats for name in REPORT_LIBRARIES.get(fmt, ())}
        )
        missing: list[JsonValue] = []
        for name in wanted:
            try:
                importlib.import_module(name)
            except Exception:  # noqa: BLE001 - OSError for a missing shared library, too
                missing.append(name)
        formats: list[JsonValue] = [str(fmt) for fmt in settings.reporting.formats]
        details: dict[str, JsonValue] = {"formats": formats, "missing": missing}
        if missing:
            names = ", ".join(str(item) for item in missing)
            return Outcome(CheckStatus.FAIL, f"report libraries not importable: {names}", details)
        return Outcome(CheckStatus.PASS, f"{len(wanted)} report library(ies) import", details)

    return probe


def _vault_key_probe(settings: "Settings") -> Probe:
    def probe(_ctx: CliContext) -> Outcome:
        from codekavach.config.errors import SecretResolutionError  # noqa: PLC0415
        from codekavach.config.keys import (  # noqa: PLC0415
            KeyringUnavailableError,
            open_keyring,
            secret_status,
        )

        vault = settings.privacy.vault
        details: dict[str, JsonValue] = {"key_source": vault.key_source}
        if vault.key_source == "kms":
            return Outcome(CheckStatus.FAIL, "a key-management service needs the network", details)
        if vault.key_source == "passphrase":
            state = secret_status(str(vault.passphrase)).state if vault.passphrase else "not-set"
            details["passphrase"] = state
            if state == "set":
                return Outcome(CheckStatus.PASS, "passphrase reference resolves", details)
            return Outcome(CheckStatus.FAIL, f"passphrase reference is {state}", details)
        try:
            open_keyring()
        except (KeyringUnavailableError, SecretResolutionError):
            return Outcome(
                CheckStatus.FAIL,
                "no usable keyring backend",
                details,
                remediation="set privacy.vault.key_source = passphrase with an env: reference",
            )
        return Outcome(CheckStatus.PASS, "the OS keyring is usable", details)

    return probe


def _local_only_probe(settings: "Settings") -> Probe:
    def probe(_ctx: CliContext) -> Outcome:
        problems: list[JsonValue] = []
        details: dict[str, JsonValue] = {}
        if settings.llm.enabled:
            provider_id, provider, reason = settings.llm.select_provider()
            details["provider"] = provider_id
            if reason is not None:  # why auto chose mock
                details["fallback_reason"] = reason
            if provider.is_remote:
                problems.append(f"llm provider {provider_id} is remote")
            if settings.llm.allow_remote:
                problems.append("llm.allow_remote is true")
            if settings.llm.allow_command_providers:
                problems.append("llm.allow_command_providers is true")
        if settings.sca.online_lookup:
            problems.append("sca.online_lookup is on")
        if not settings.sca.offline:
            problems.append("sca.offline is off")
        if settings.integrations.github.enabled:
            problems.append("integrations.github is enabled")
        details["problems"] = problems
        if problems:
            return Outcome(
                CheckStatus.FAIL,
                f"the configuration can reach a remote service ({len(problems)} setting(s))",
                details,
                remediation="use --profile airgapped, which sets each of these",
            )
        return Outcome(CheckStatus.PASS, "the effective configuration needs no remote service")

    return probe


def airgapped_checks(settings: "Settings") -> list[Check]:
    """The ``airgapped`` category: everything a scan needs is staged on this machine.

    Every check is required, declares ``needs_network = False`` (so ``--offline`` runs it) and
    fails definitely, naming the address, if anything it does tries to open a connection.
    """
    return [
        _airgapped("grammars", _grammars_probe(settings), "uv sync --all-extras on a connected "
                   "machine, or reinstall from the bundle"),
        _airgapped("rule-packs", _rule_packs_probe(settings), PACKS_HINT),
        _airgapped("mapping-tables", _mapping_tables, "copy data/ from the bundle, or set "
                   "CODEKAVACH_DATA_DIR"),
        _airgapped("osv-snapshot", _osv_probe(settings), "copy the bundle's sca/ snapshot and set "
                   "CODEKAVACH_SCA_MIRROR"),
        _airgapped("report-dependencies", _report_dependencies_probe(settings),
                   "install the reports extra from the bundle wheels"),
        _airgapped("vault-key", _vault_key_probe(settings), AIRGAP_HINT),
        _airgapped("local-only", _local_only_probe(settings), AIRGAP_HINT),
    ]  # fmt: skip
