"""``codekavach eval detection|leakage|redaction|techniques``: the evaluation harnesses (E05-27).

Owning epic: E05.

The back ends are ``codekavach.eval.run_detection_eval``, ``run_leakage_eval``, ``run_redaction``
and ``run_technique_report``. The command line gives them a ``RunControls``: the global options, the
configuration inputs and the consent gate of this invocation. An evaluation therefore obeys
``--offline``, the user configuration, the organisation policy and egress consent exactly as
``codekavach scan`` does, and a refusal comes before the first scan (#279).

``eval leakage`` exits with the privacy-block code when its canary gate fails: the report is
written and shown first (#281).
"""

import os
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import typer
from rich.console import Console

from codekavach.cli.consent import ensure_egress_consent
from codekavach.cli.context import get_context
from codekavach.cli.deferred import (
    check_dataset,
    check_levels,
    check_names,
    check_scan,
    run_backend,
)
from codekavach.cli.errors import PrivacyBlockError, UsageError
from codekavach.cli.output import get_output, simple_table

if TYPE_CHECKING:
    from codekavach.core.pipeline.context import ConsentDecision
    from codekavach.eval.controls import EgressRequest, RunControls

eval_app = typer.Typer(help="Run the detection and leakage evaluations.", no_args_is_help=True)

LEVEL_HELP = "Privacy level to evaluate; repeat for several (L0 to L4)."
OUT_HELP = "Directory to write the results to."
AcceptOption = Annotated[
    bool,
    typer.Option(
        "--accept-egress",
        help="Approve sending the dataset's sanitised payloads to the remote provider.",
    ),
]


def _controls(ctx: typer.Context, *, accept: bool) -> "RunControls":
    """The loader inputs and the consent gate of this invocation."""
    from codekavach.eval.controls import RunControls  # noqa: PLC0415

    cli_ctx = get_context(ctx)

    def approve(request: "EgressRequest") -> "ConsentDecision | None":
        kind = "synthetic" if request.synthetic else "NOT marked synthetic"
        get_output(ctx).info(
            f"dataset {request.dataset} ({kind}) goes to provider {request.provider_id} "
            f"at {', '.join(level.value for level in request.levels)}"
            + (f"; {request.note}" if request.note else "")
        )
        return ensure_egress_consent(
            ctx,
            provider_id=request.provider_id,
            provider=request.provider,
            level=request.level,
            accept=accept,
            settings=request.settings,
        ).decision()

    return RunControls(
        overrides=cli_ctx.cli_overrides.data,
        config_file=cli_ctx.config_file,
        profile=cli_ctx.profile,
        use_user_config=cli_ctx.use_user_config,
        trust_project_config=cli_ctx.trust_project_config,
        approve=approve,
    )


def _run(ctx: typer.Context, **kwargs: Any) -> Any:
    """Call the back end; what it refuses is a usage error or a privacy block, not a crash."""
    try:
        return run_backend(ctx, module="codekavach.eval", **kwargs)
    except ValueError as error:
        from codekavach.eval.errors import EvaluationError, PrivacyRefusal  # noqa: PLC0415

        if isinstance(error, EvaluationError):
            refusal = PrivacyBlockError if isinstance(error, PrivacyRefusal) else UsageError
            raise refusal(str(error), code=error.code, hint=error.hint) from error
        raise


def _cell(value: object) -> str:
    if value is None:
        return "not measured"
    return f"{value:.3f}" if isinstance(value, float) else str(value)


def _table(console: Console, rows: list[dict[str, Any]], columns: dict[str, str]) -> None:
    """The ``rows`` that were run, with the fields of ``columns`` (field to header)."""
    run = [row for row in rows if not row.get("skipped_reason")]
    if run:
        table = simple_table(
            list(columns.values()), [[_cell(row.get(key)) for key in columns] for row in run]
        )
        table.columns[0].no_wrap = True  # the name of the row stays in one piece
        console.print(table)


def _skipped(console: Console, rows: list[dict[str, Any]], name: str) -> None:
    """One line for each row that was not run, with its reason."""
    for row in rows:
        if row.get("skipped_reason"):
            console.print(f"{row[name]}: not run, {row['skipped_reason']}", markup=False)


def _files(console: Console, report: dict[str, Any], out: str | None) -> None:
    if out and report.get("files"):
        console.print(f"written to {out}: {', '.join(report['files'])}", markup=False)


def _check_out(out: str | None) -> None:
    """Refuse a results directory that cannot be written now, not after the last scan."""
    if out is None:
        return
    path = Path(out).expanduser()
    nearest = next(place for place in (path, *path.absolute().parents) if place.exists())
    if not nearest.is_dir() or not os.access(nearest, os.W_OK | os.X_OK):
        raise UsageError(f"--out is not a directory that can be written: {out}", code="bad_out")


def _show_detection(console: Console, report: dict[str, Any], out: str | None) -> None:
    console.print(f"dataset {report.get('dataset')}", markup=False)
    arms = [arm for arm in report.get("arms") or [] if arm.get("f1") is not None]
    _table(
        console,
        arms,
        {
            "arm": "Arm",
            "findings": "Findings",
            "reviewed": "Reviewed",
            "tp": "TP",
            "fp": "FP",
            "fn": "FN",
            "precision": "Precision",
            "recall": "Recall",
            "f1": "F1",
        },
    )
    for arm in report.get("arms") or []:
        if arm.get("note"):
            console.print(f"{arm['arm']}: {arm['note']}", markup=False)
    _files(console, report, out)


@eval_app.command("detection")
def detection_command(  # noqa: PLR0917 - Typer maps each parameter to one option
    ctx: typer.Context,
    dataset: Annotated[
        str,
        typer.Option("--dataset", metavar="NAME_OR_PATH", help="Benchmark dataset to evaluate on."),
    ],
    level: Annotated[
        list[str] | None, typer.Option("--level", metavar="Lx", help=LEVEL_HELP)
    ] = None,
    provider: Annotated[
        list[str] | None,
        typer.Option("--provider", metavar="ID", help="Provider to evaluate; repeat for several."),
    ] = None,
    out: Annotated[str | None, typer.Option("--out", metavar="PATH", help=OUT_HELP)] = None,
    limit: Annotated[
        int | None,
        typer.Option("--limit", min=1, help="Evaluate at most this many cases."),
    ] = None,
    accept_egress: AcceptOption = False,
) -> None:
    """Measure detection quality (precision, recall) on a benchmark dataset.

    Runs the scan on a labelled dataset at each requested privacy level and with each requested
    provider, and compares the findings with the labels. Without --provider it uses the mock
    provider. Without --level it uses L1 to L4, but only the configured level when a dataset that
    is not synthetic would go to a remote provider. A remote provider needs consent, as for scan.
    """
    levels = check_levels(level or [])
    check_dataset(dataset)
    _check_out(out)
    providers = check_names(provider or [], option="--provider")
    _run(
        ctx,
        attribute="run_detection_eval",
        feature="the detection evaluation",
        arguments={
            "dataset": dataset,
            "levels": levels,
            "providers": providers,
            "out": out,
            "limit": limit,
            "controls": _controls(ctx, accept=accept_egress),
            "progress": get_output(ctx).info,
        },
        human=lambda console, data: _show_detection(console, data, out),
    )


def _show_leakage(console: Console, report: dict[str, Any], out: str | None) -> None:
    scan = report.get("scan")
    console.print(f"scan {scan}" if scan else f"dataset {report.get('dataset')}", markup=False)
    verdict = {True: "passed", False: "FAILED", None: "incomplete"}[report.get("zero_leak")]
    if report.get("arm"):
        console.print(f"arm {report['arm']}", markup=False)
    console.print(f"payloads {report.get('payloads')}, zero-leak gate {verdict}", markup=False)
    if report.get("gate_note"):
        console.print(report["gate_note"], markup=False)
    columns = {
        "level": "Level",
        "sent": "Sent",
        "canary_hits": "Canary hits",
        "identifier_recovery": "Identifiers",
        "sector_evidence": "Sector",
        "coverage": "Coverage",
        "linkability": "Linkable",
        "privacy_score": "Privacy score",
        "f1": "F1",
    }
    levels = report.get("levels") or []
    _table(console, levels, columns)
    for key, title in (
        ("leaked", "planted values that got out, of those in the code used:"),
        ("leaked_held_out", "of these, the values made up when the run started:"),
    ):
        leaked = [{"level": row["level"], **row[key]} for row in levels if row.get(key)]
        if not leaked:
            continue
        console.print(title, markup=False)
        _table(
            console,
            leaked,
            {
                "level": "Level",
                "secret": "Secrets",
                "pii": "Personal data",
                "term": "Business terms",
                "identifier": "Names",
            },
        )
    attacks = [
        {"level": row["level"], "attack": name, "measure": rate, "value": value}
        for row in levels
        for name, rates in (row.get("attacks") or {}).items()
        for rate, value in rates.items()
    ]
    if attacks:
        console.print("attacks beside the score:", markup=False)
        _table(
            console,
            attacks,
            {"level": "Level", "attack": "Attack", "measure": "Measure", "value": "Value"},
        )
    for row in levels:
        for note in row.get("attack_notes") or []:
            console.print(f"{row['level']}: {note}", markup=False)
    volume = [
        {
            "level": row["level"],
            **{unit: f"{100 * part:.1f}%" for unit, part in row["exposure"].items()},
            "tokens_sent": row["tokens_sent"],
            "tokens_per_finding": row["tokens_per_finding"],
        }
        for row in levels
        if row.get("exposure")
    ]
    if volume:
        console.print("share of the project disclosed:", markup=False)
        _table(
            console,
            volume,
            {
                "level": "Level",
                "files": "Files",
                "functions": "Functions",
                "lines": "Lines",
                "tokens_sent": "Tokens",
                "tokens_per_finding": "Per finding",
            },
        )
    for row in levels:
        if row.get("seq"):
            seqs = ", ".join(map(str, row["seq"]))
            console.print(f"{row['level']}: found in ledger entries {seqs}", markup=False)
        if row.get("note"):
            console.print(f"{row['level']}: no score, {row['note']}", markup=False)
    _table(
        console,
        report.get("ablations") or [],
        {
            "ablation": "Ablation",
            "leakage_score": "Leakage",
            "canary_passed": "Gate passed",
            "f1": "F1",
        },
    )
    _skipped(console, report.get("ablations") or [], "ablation")
    _files(console, report, out)


@eval_app.command("leakage")
def leakage_command(  # noqa: PLR0917 - Typer maps each parameter to one option
    ctx: typer.Context,
    target: Annotated[
        str,
        typer.Argument(metavar="[TARGET]", help="Project whose stored scan to attack."),
    ] = ".",
    scan: Annotated[
        str | None,
        typer.Option("--scan", metavar="[SCAN_ID|latest]", help="A stored scan to attack."),
    ] = None,
    dataset: Annotated[
        str | None,
        typer.Option("--dataset", metavar="NAME_OR_PATH", help="A dataset to prepare and attack."),
    ] = None,
    level: Annotated[
        list[str] | None,
        typer.Option("--level", metavar="Lx", help=f"{LEVEL_HELP} Only with --dataset."),
    ] = None,
    provider: Annotated[
        str | None,
        typer.Option("--provider", metavar="ID", help="Provider of the scans of a dataset."),
    ] = None,
    attacker: Annotated[
        list[str] | None,
        typer.Option(
            "--attacker",
            metavar="NAME",
            help="Attack to run: canary, identifier, inference, stitching, reidentification, "
            "model-identifier, model-domain or model-reconstruction; repeat for several.",
        ),
    ] = None,
    attacker_provider: Annotated[
        str | None,
        typer.Option(
            "--attacker-provider",
            metavar="ID",
            help="Who carries out the model attacks: a provider, or offline for a baseline "
            "without a model. Only with --dataset.",
        ),
    ] = None,
    attacker_seeds: Annotated[
        int | None,
        typer.Option(
            "--attacker-seeds",
            min=1,
            max=20,
            help="Repetitions of each model attack (3 when not given).",
        ),
    ] = None,
    ablations: Annotated[
        bool,
        typer.Option(
            "--ablations/--no-ablations",
            help="Also scan the dataset with one privacy setting changed at a time.",
        ),
    ] = True,
    dictionary: Annotated[
        str | None,
        typer.Option(
            "--dictionary",
            metavar="ARM",
            help="What the privacy layer is told of the planted business terms: none (blind, the "
            "default) or supplied. Only with --dataset.",
        ),
    ] = None,
    seed: Annotated[
        int | None,
        typer.Option(
            "--seed",
            min=0,
            help="Seed of the held-out planted values; drawn and recorded when not given. Only "
            "with --dataset.",
        ),
    ] = None,
    out: Annotated[str | None, typer.Option("--out", metavar="PATH", help=OUT_HELP)] = None,
    accept_egress: AcceptOption = False,
) -> None:
    """Measure what a curious provider could reconstruct from the prepared payloads.

    Attacks the payloads of a stored scan of TARGET, read from its egress ledger, or scans a
    labelled dataset at each requested privacy level and attacks that. Takes --scan or --dataset,
    not both; without either it uses the latest scan. A client scan has no labels, so its sector
    inference and detection quality are not applicable.

    A dataset is measured blind: the privacy layer is told none of the business terms planted in
    it, and values made up for this run are planted as well. --dictionary supplied measures the
    other arm, where the terms are listed.

    The model attacks ask --attacker-provider for the original names, for the business behind the
    code and for the code itself, over the same guarded way out as a review. A remote attacker
    needs eval.allow_remote_attacker and consent, and reads synthetic or registered public code
    only.

    Exits with code 3 when a secret, personal datum, business term or, from L2 up, an original
    identifier is found in a payload.
    """
    if scan is not None and dataset is not None:
        raise UsageError("give --scan or --dataset, not both", code="scan_dataset_conflict")
    levels = check_levels(level or [])
    attackers = check_names(attacker or [], option="--attacker")
    _check_out(out)
    if dataset is not None:
        check_dataset(dataset)
    else:
        scan = check_scan(scan or "latest")
        given = (levels, provider, not ablations, dictionary, attacker_provider, attacker_seeds)
        if any(given) or seed is not None:
            raise UsageError(
                "--level, --provider, --no-ablations, --dictionary, --seed, --attacker-provider "
                "and --attacker-seeds apply to --dataset only",
                code="level_with_scan",
            )
        if not Path(target).is_dir():
            raise UsageError(f"project directory does not exist: {target}", code="target_not_found")
    if dictionary not in {None, "none", "supplied"}:
        raise UsageError("--dictionary is none or supplied", code="unknown_dictionary")
    if provider is not None:
        check_names([provider], option="--provider")
    if attacker_provider is not None:
        check_names([attacker_provider], option="--attacker-provider")
    elif attacker_seeds is not None:
        raise UsageError(
            "--attacker-seeds repeats the model attacks, which need --attacker-provider",
            code="attacker_provider_required",
        )
    report = _run(
        ctx,
        attribute="run_leakage_eval",
        feature="the leakage evaluation",
        arguments={
            "scan": scan,
            "dataset": dataset,
            "levels": levels,
            "attackers": attackers,
            "out": out,
            "target": target,
            "provider": provider,
            "ablations": ablations,
            "dictionary": dictionary or "none",
            "seed": seed,
            "attacker_provider": attacker_provider,
            "attacker_seeds": attacker_seeds or 3,
            "controls": _controls(ctx, accept=accept_egress),
            "progress": get_output(ctx).info,
        },
        human=lambda console, data: _show_leakage(console, data, out),
    )
    if isinstance(report, dict) and report.get("zero_leak") is False:
        raise PrivacyBlockError(
            "the canary gate failed: a payload contains what must never leave",
            code="canary_gate_failed",
            hint="the report names the category and the ledger entries, never the value",
        )


def _show_redaction(console: Console, report: dict[str, Any], out: str | None) -> None:
    from codekavach.eval.intervals import rate_text  # noqa: PLC0415

    data, arm = report.get("dataset") or {}, report.get("arm") or {}
    console.print(
        f"{data.get('samples')} samples with {data.get('marks')} marked names, "
        f"arm {arm.get('label')}; nothing was sent",
        markup=False,
    )
    _table(
        console,
        [
            {
                "level": level,
                **{name: rate_text(entry[name]) for name in ("exact", "partial", "combined")},
                "blocked": rate_text(entry["blocked"]),
            }
            for level, entry in (report.get("levels") or {}).items()
        ],
        {
            "level": "Level",
            "exact": "Leaked exactly",
            "partial": "Leaked in part",
            "combined": "Either",
            "blocked": "Samples blocked",
        },
    )
    console.print("A blocked sample sent nothing and was not reviewed; it is no success.")
    _files(console, report, out)


@eval_app.command("redaction")
def redaction_command(
    ctx: typer.Context,
    level: Annotated[
        list[str] | None,
        typer.Option("--level", metavar="Lx", help="L1, L2 or L3; repeat for several."),
    ] = None,
    out: Annotated[str | None, typer.Option("--out", metavar="PATH", help=OUT_HELP)] = None,
) -> None:
    """Count the names that get out of a published benchmark of marked code.

    Runs 300 code samples, in which other people marked every name that must not leave, through
    detection, redaction, pseudonymisation and the guard. No model is asked, nothing is sent and
    no name is listed. The corpus is not part of the tool: fetch it once with python -m
    codekavach.eval.datasets ensure llm-redactor-wl4.
    """
    _check_out(out)
    _run(
        ctx,
        attribute="run_redaction",
        feature="the redaction evaluation",
        arguments={
            "levels": check_levels(level or []),
            "out": out,
            "controls": _controls(ctx, accept=False),
            "progress": get_output(ctx).info,
        },
        human=lambda console, data: _show_redaction(console, data, out),
    )


def _show_techniques(console: Console, report: dict[str, Any], out: str | None) -> None:
    console.print(
        f"dataset {report.get('dataset')} at {report.get('level')}, "
        f"provider {report.get('provider')}",
        markup=False,
    )
    _table(
        console,
        report.get("techniques") or [],
        {
            "technique": "Technique",
            "precision": "Precision",
            "recall": "Recall",
            "f1": "F1",
            "f1_off": "F1 off",
            "flip_rate": "Flips",
            "disclosure": "Disclosure",
            "characters": "Characters",
        },
    )
    _skipped(console, report.get("techniques") or [], "technique")
    for note in dict.fromkeys(row.get("note") for row in report.get("techniques") or []):
        if note:
            console.print(f"read with care: {note}", markup=False)
    if report.get("note"):
        console.print(report["note"], markup=False)
    _files(console, report, out)


@eval_app.command("techniques")
def techniques_command(  # noqa: PLR0917 - Typer maps each parameter to one option
    ctx: typer.Context,
    dataset: Annotated[
        str,
        typer.Option("--dataset", metavar="NAME_OR_PATH", help="Labelled dataset to measure on."),
    ] = "kavachbank",
    provider: Annotated[
        str | None,
        typer.Option("--provider", metavar="ID", help="Provider to measure with (default mock)."),
    ] = None,
    level: Annotated[
        str | None,
        typer.Option("--level", metavar="Lx", help="Privacy level to measure at (default L3)."),
    ] = None,
    out: Annotated[str | None, typer.Option("--out", metavar="PATH", help=OUT_HELP)] = None,
    accept_egress: AcceptOption = False,
) -> None:
    """Measure what each pseudonymisation technique costs and buys.

    Scans the dataset with each technique on and off, and reports precision, recall, F1, how many
    verdicts flip and how much the visible text changes. With the mock provider only the pipeline
    and the disclosure figures are meaningful. Writes files only with --out.
    """
    check_dataset(dataset)
    _check_out(out)
    levels = check_levels([level] if level else [])
    if provider is not None:
        check_names([provider], option="--provider")
    _run(
        ctx,
        attribute="run_technique_report",
        feature="the technique report",
        arguments={
            "dataset": dataset,
            "provider": provider,
            "level": levels[0] if levels else None,
            "out": out,
            "controls": _controls(ctx, accept=accept_egress),
            "progress": get_output(ctx).info,
        },
        human=lambda console, data: _show_techniques(console, data, out),
    )
