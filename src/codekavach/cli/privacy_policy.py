"""``codekavach privacy explain`` and ``codekavach privacy score`` (E25-03, E28-03).

``explain`` shows why a file, or a candidate of a stored scan, is prepared at a given level: every
contribution of every policy axis with its source, and which one won. Patterns appear here (this is
the operator's terminal) and nowhere outside it. ``score`` prints the attestation score with each
component labelled measured, indicative or not computed.
"""

from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import typer

from codekavach.cli.context import get_context, with_target
from codekavach.cli.errors import UsageError
from codekavach.cli.output import get_output
from codekavach.cli.protect import opened, parsed_files

if TYPE_CHECKING:
    from codekavach.config import Settings
    from codekavach.privacy.policy.decision import PolicyDecision
    from codekavach.privacy.policy.engine import PolicyEngine

NOT_COMPUTED = "not computed"


def _decision_json(path: str, decision: Any) -> dict[str, Any]:
    return {
        "path": path,
        "level": decision.level.value,
        "never_send": decision.never_send,
        "classifications": list(decision.classifications),
        "rule_key": decision.rule_key,
        "policy_hash": decision.policy_hash,
        "contributions": [
            {
                "axis": c.axis,
                "key": c.key,
                "level": c.level.value if c.level else "never_send",
                "source": c.detail,
                "winner": c is decision.winner,
            }
            for c in decision.contributions
        ],
    }


def _path_inputs(
    root: Path, subject: str, rule: str | None, language: str | None
) -> tuple[str, str | None, tuple[str, ...]]:
    """The language, rule id and CWEs to resolve a path with, from the options or the file."""
    from codekavach.ingest.langdetect import detect_language  # noqa: PLC0415

    rule_id: str | None = None
    cwes: tuple[str, ...] = ()
    if rule is not None:
        if rule.upper().startswith("CWE-"):
            cwes = (rule.upper(),)
        else:
            rule_id = rule
    if language is None:
        file = root / subject
        head = file.read_bytes()[:4096] if file.is_file() else b""
        language = detect_language(subject, head).value
    return language, rule_id, cwes


def _routing(
    data: dict[str, Any],
    decision: "PolicyDecision",
    engine: "PolicyEngine",
    settings: "Settings",
    local: "Callable[[], PolicyDecision]",
) -> str | None:
    """Add to ``data`` which model reviews the finding; one line about it when it stays here."""
    from codekavach.privacy.routing import route  # noqa: PLC0415

    own = settings.llm.local_review()
    if own is None:
        return None
    routed = route(decision, engine, settings, local=local)
    data["route"], data["on_site_provider"] = routed.route, own[0]
    level = routed.decision.level.value
    return {
        "local": f"reviewed only by {own[0]} on your network, at {level}",
        "local_first": f"reviewed by {own[0]} first, at {level}; the default provider is "
        "asked only where it does not decide",
    }.get(routed.route)


def explain_command(
    ctx: typer.Context,
    subject: Annotated[str, typer.Argument(help="A project file path or a candidate id.")],
    *,
    target: Annotated[Path, typer.Option("--project", help="Project directory.")] = Path(),
    scan: Annotated[str, typer.Option("--scan", help="Scan id, or latest.")] = "latest",
    rule: Annotated[
        str | None, typer.Option("--rule", help="Rule id or CWE to resolve a path for.")
    ] = None,
    language: Annotated[
        str | None, typer.Option("--language", help="Language of the path, if not detected.")
    ] = None,
) -> None:
    """Explain the effective privacy level of a file or candidate, axis by axis.

    For a path, --rule adds the rule axis (a CWE- value is matched as a CWE) and
    --language replaces the detected language; a candidate id carries both already.
    """
    from codekavach.cli.privacy import resolve_scan  # noqa: PLC0415
    from codekavach.config.paths import resolve_state_dir  # noqa: PLC0415
    from codekavach.core.models.candidate import Candidate  # noqa: PLC0415
    from codekavach.core.models.enums import TrustTier  # noqa: PLC0415
    from codekavach.core.pipeline import keys  # noqa: PLC0415
    from codekavach.core.store.artefacts import OnDiskArtefactStore  # noqa: PLC0415
    from codekavach.core.store.layout import StateLayout  # noqa: PLC0415
    from codekavach.privacy.policy.engine import PolicyEngine  # noqa: PLC0415

    if not target.is_dir():
        raise UsageError(f"project directory does not exist: {target}", code="target_not_found")
    cli_ctx = with_target(ctx, target)
    loaded = get_context(ctx).loaded
    settings = cli_ctx.settings
    protection = opened(loaded)
    engine = PolicyEngine.for_scan(
        settings,
        project_root=loaded.project_root,
        protected=None if protection is None else protection.code_matcher(parsed_files(loaded)),
    )
    _, provider = settings.llm.selected_provider()
    tier = provider.effective_trust_tier
    rule_id: str | None = None
    cwes: tuple[str, ...] = ()
    path = subject
    if subject.startswith(("cand_", "find_")):
        if rule is not None or language is not None:
            raise UsageError(
                "--rule and --language apply to a path; a candidate carries its own",
                code="usage",
            )
        state = StateLayout(
            resolve_state_dir(loaded.project_root, loaded.settings.project.state_dir)
        )
        store = OnDiskArtefactStore.open_existing(state, resolve_scan(state, scan))
        found = [c for c in store.get_list(keys.CANDIDATES, Candidate) if str(c.id) == subject]
        if not found:
            raise UsageError(f"no candidate {subject} in the scan", code="candidate_not_found")
        cand = found[0]
        path = cand.locations[0].path
        language, rule_id, cwes = cand.language.value, cand.rule_id, tuple(str(c) for c in cand.cwe)
    else:
        language, rule_id, cwes = _path_inputs(loaded.project_root, subject, rule, language)
    decision = engine.resolve(path, tier, language=language, rule_id=rule_id, cwes=cwes)
    data = _decision_json(path, decision)
    stays = _routing(
        data,
        decision,
        engine,
        settings,
        lambda: engine.resolve(
            path, TrustTier.LOCAL, language=language, rule_id=rule_id, cwes=cwes
        ),
    )

    def human(console: Any) -> None:
        verdict = "NEVER SENT" if decision.never_send else decision.level.value
        console.print(f"{path}: effective level {verdict} (provider tier {tier.value})")
        if stays is not None:
            console.print(stays, markup=False)
        console.print(f"decided by {decision.winner.axis}: {decision.winner.detail or '-'}")
        for item in decision.contributions:
            mark = "*" if item is decision.winner else " "
            level = item.level.value if item.level else "never_send"
            console.print(f" {mark} {item.axis:<14} {level:<10} {item.detail}", markup=False)
        if decision.classifications:
            console.print("classifications: " + ", ".join(decision.classifications), markup=False)
        console.print(
            f"policy hash {decision.policy_hash[:16]}  rule key {decision.rule_key}", markup=False
        )

    get_output(ctx).result(data, human=human)


def score_command(
    ctx: typer.Context,
    target: Annotated[Path, typer.Argument(help="Project directory.")] = Path(),
    scan: Annotated[str, typer.Option("--scan", help="Scan id, or latest.")] = "latest",
) -> None:
    """Show the privacy score of a stored scan with every component and its kind."""
    from codekavach.cli.privacy import resolve_scan  # noqa: PLC0415
    from codekavach.config.paths import resolve_state_dir  # noqa: PLC0415
    from codekavach.config.snapshot import with_scanned_providers  # noqa: PLC0415
    from codekavach.core.store.layout import StateLayout  # noqa: PLC0415
    from codekavach.privacy.attestation import build_attestation  # noqa: PLC0415
    from codekavach.privacy.chain import NOT_CHECKED_TEXT  # noqa: PLC0415

    if not target.is_dir():
        raise UsageError(f"project directory does not exist: {target}", code="target_not_found")
    cli_ctx = with_target(ctx, target)
    loaded = get_context(ctx).loaded
    state = StateLayout(resolve_state_dir(loaded.project_root, loaded.settings.project.state_dir))
    scan_id = resolve_scan(state, scan)
    then = with_scanned_providers(cli_ctx.settings, state.snapshot_path(scan_id))
    attestation = build_attestation(state, scan_id, then)
    data = attestation.to_api()

    def human(console: Any) -> None:
        score = attestation.score
        if score.score is None:
            console.print(f"no privacy score for {scan_id}: {NOT_CHECKED_TEXT}", markup=False)
        else:
            console.print(f"privacy score {score.score}/100 for {scan_id}", markup=False)
        for comp in score.components:
            if comp.value is not None:
                value = f"{comp.value:g}"
            else:
                value = NOT_COMPUTED if comp.kind == "not_computed" else comp.unit
            console.print(f"  {comp.name:<18} {value:>12}  [{comp.kind}]  {comp.raw}", markup=False)
        for cap in score.caps:
            console.print(f"  cap: {cap}", markup=False)
        console.print(score.formula, markup=False)

    get_output(ctx).result(data, human=human)
