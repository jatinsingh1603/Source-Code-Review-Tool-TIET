"""``codekavach findings``: print the findings of a stored scan for tools (IDE, scripts).

Owning epic: E35.

Read-only. The output is metadata plus the evidence lines the scan already holds; nothing is
read from the vault, so pseudonymised originals and secrets never appear. ``--format sarif``
prints a SARIF 2.1.0 log for code-scanning tools. ``findings show ID`` prints one finding for a
person.

``--audience assistant`` is the one option that writes: it makes the answers the MCP server relays,
withholds what a coding assistant must not read, and records each answer (``cli.assistant``).
"""

import json
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import typer

from codekavach.cli import assistant
from codekavach.cli.context import get_context, with_target
from codekavach.cli.errors import UsageError
from codekavach.cli.output import get_output
from codekavach.config.paths import project_root_for, repository_root_for

if TYPE_CHECKING:
    from codekavach.integrations.store import StoredScan

SEVERITIES = assistant.SEVERITIES
SHOW = "show"


class Audience(StrEnum):
    """Who reads the output."""

    person = "person"
    assistant = "assistant"


def _load(ctx: typer.Context, path: Path, scan: str, start: Path | None) -> "StoredScan":
    from codekavach.integrations.store import ScanNotFoundError, load_scan  # noqa: PLC0415

    settings = with_target(ctx, path).settings
    get_context(ctx)
    try:
        return load_scan(path, settings, scan, paths_from=start)
    except ScanNotFoundError as error:
        raise UsageError(str(error), code="scan_not_found") from None


def _show(ctx: typer.Context, path: Path, scan: str, finding_id: str) -> None:
    """One finding with everything the scan holds about it, for the person at the terminal."""
    from codekavach.report.model.masking import mask_text  # noqa: PLC0415

    found = dict(assistant.find(_load(ctx, path, scan, None).findings, finding_id))
    place = found["locations"][0]
    lines = ((found.get("evidence") or [{}])[0]).get("lines") or []
    engine = found["provenance"]["engines"][0]

    def human(console: Any) -> None:
        def say(text: str = "") -> None:
            console.print(text, markup=False, soft_wrap=True)

        say(f"{found['id']}  {found['severity']}  {found['status']}")
        say(mask_text(found["title"]))
        say(f"{place['path']}:{place['start_line']}")
        say(f"rule {engine['rule_id']} ({engine['engine']})")
        if found.get("cwe"):
            say(", ".join(f"CWE-{number}" for number in found["cwe"]))
        for heading, text in (
            ("Description", found.get("description")),
            ("Impact", (found.get("impact") or {}).get("narrative")),
            ("Remediation", found.get("remediation")),
        ):
            if text:
                say()
                say(f"{heading}: {mask_text(text)}")
        if lines:
            say()
            for line in lines:
                say(f"{line['number']:>6}  {mask_text(line['text'])}")

    get_output(ctx).result(found, human=human)


def findings_command(  # noqa: PLR0917 - Typer maps each parameter to one option
    ctx: typer.Context,
    target: Annotated[
        str, typer.Argument(help="Project directory, or show to print one finding.")
    ] = ".",
    finding: Annotated[
        str | None, typer.Argument(help="After show: the id of the finding to print in full.")
    ] = None,
    scan: Annotated[str, typer.Option("--scan", help="Scan id or latest.")] = "latest",
    min_severity: Annotated[
        str, typer.Option("--min-severity", help="Lowest severity to include.")
    ] = "info",
    output_format: Annotated[
        str, typer.Option("--format", help="json (use with --json) or sarif.")
    ] = "json",
    project: Annotated[
        str, typer.Option("--project", help="With show: the project directory.")
    ] = ".",
    audience: Annotated[
        Audience,
        typer.Option(
            "--audience",
            help="assistant: the recorded answer codekavach-mcp gives to a coding assistant.",
        ),
    ] = Audience.person,
    tool: Annotated[
        str,
        typer.Option(
            "--tool", help="With --audience assistant: " + ", ".join(assistant.TOOLS) + "."
        ),
    ] = "list_findings",
    finding_id: Annotated[
        str | None,
        typer.Option("--id", help="With --audience assistant: the finding of get_finding."),
    ] = None,
    status: Annotated[
        str | None,
        typer.Option("--status", help="With --audience assistant: only findings in this status."),
    ] = None,
    limit: Annotated[
        int, typer.Option("--limit", help="With --audience assistant: findings to list.")
    ] = 50,
) -> None:
    """Print the findings of a stored scan, or one of them with show ID.

    The project directory may be any directory of the scanned project; only findings in it are
    printed. Paths are relative to it, or to the top of the git repository with --format sarif.
    The JSON result also says what a change scan was compared with and who suppressed what.
    Evidence is masked in every format.
    """
    showing = finding is not None
    if showing and target != SHOW:
        raise UsageError("use: codekavach findings show ID", code="bad_arguments")
    path = Path(project if showing else target)
    if not path.is_dir():
        raise UsageError(f"project directory does not exist: {path}", code="target_not_found")
    if min_severity not in SEVERITIES:
        raise UsageError(
            "--min-severity must be one of " + ", ".join(SEVERITIES), code="bad_severity"
        )
    if audience is Audience.assistant:
        if showing or output_format != "json":
            raise UsageError(
                "--audience assistant takes neither show nor --format", code="bad_arguments"
            )
        assistant.answer(
            ctx,
            path,
            tool=tool,
            scan=scan,
            finding_id=finding_id,
            min_severity=min_severity,
            status=status,
            limit=limit,
        )
        return
    if finding is not None:
        _show(ctx, path, scan, finding)
        return
    # Code scanning resolves the paths of a SARIF log from the top of the repository.
    start = (
        (repository_root_for(path) or project_root_for(path)) if output_format == "sarif" else None
    )
    stored = _load(ctx, path, scan, start)
    floor = SEVERITIES.index(min_severity)
    items = [f for f in stored.findings if SEVERITIES.index(f["severity"]) >= floor]
    if output_format == "sarif":
        from codekavach.integrations.github.findings import normalize_all  # noqa: PLC0415
        from codekavach.integrations.github.sarif import build_sarif  # noqa: PLC0415

        typer.echo(json.dumps(build_sarif(normalize_all(items))))
        return
    if output_format != "json":
        raise UsageError("--format must be json or sarif", code="bad_format")
    get_output(ctx).result(
        {
            "scan_id": stored.scan_id,
            "scanned_directory": stored.subdirectory or ".",
            "complete": stored.complete,
            "failed_stages": list(stored.failed_stages),
            "summary": stored.summary,
            "change": stored.change,
            "suppressed_and_known": stored.suppressed_and_known,
            "findings": items,
        }
    )
