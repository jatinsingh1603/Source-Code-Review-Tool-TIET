"""``codekavach sync github``: send findings to the client's GitHub repository (E05-27).

Owning epic: E05.

The back end is ``codekavach.integrations.github.run_github_sync``. Options that are not given
are ``None`` here, so that the back end can take them from ``[integrations.github]``; with the
defaults of that section the command previews and writes nothing. The token is not an option: it
comes from the secret reference ``integrations.github.token``. A real run refuses ``--offline``,
because it needs the network.
"""

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any, Final

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from codekavach.cli.backends import load_backend
from codekavach.cli.context import get_context, with_target
from codekavach.cli.deferred import (
    check_project,
    check_repository,
    check_scan,
)
from codekavach.cli.errors import UsageError
from codekavach.cli.output import TABLE_BOX, get_output

COMMIT: Final = re.compile(r"[0-9a-f]{40}")
REF: Final = re.compile(r"refs/(heads|tags|pull)/[^\s~^:?*\[\\]+")

sync_app = typer.Typer(help="Send findings to a client system.", no_args_is_help=True)


@sync_app.command("github")
def github_command(  # noqa: PLR0917 - Typer maps each parameter to one option
    ctx: typer.Context,
    target: Annotated[str, typer.Argument(help="Project directory.")] = ".",
    scan: Annotated[
        str, typer.Option("--scan", metavar="[SCAN_ID|latest]", help="The scan to send.")
    ] = "latest",
    repo: Annotated[
        str | None,
        typer.Option(
            "--repo",
            metavar="OWNER/NAME",
            help="Repository for the issues; default: integrations.github.repository.",
        ),
    ] = None,
    project: Annotated[
        str | None,
        typer.Option("--project", metavar="NUMBER_OR_URL", help="Projects v2 board to update."),
    ] = None,
    issues: Annotated[
        bool | None,
        typer.Option(
            "--issues/--no-issues",
            help="Create or update one issue per finding; default: integrations.github.issue_sync.",
        ),
    ] = None,
    checks: Annotated[
        bool | None,
        typer.Option(
            "--checks/--no-checks",
            help="Create a check run with one annotation per finding on the scanned commit; "
            "default: integrations.github.checks.",
        ),
    ] = None,
    sarif: Annotated[
        bool | None,
        typer.Option(
            "--sarif/--no-sarif",
            help="Upload the findings to code scanning; default: integrations.github.sarif_upload.",
        ),
    ] = None,
    board: Annotated[
        bool, typer.Option("--board/--no-board", help="Place the items on the project board.")
    ] = True,
    dry_run: Annotated[
        bool | None,
        typer.Option(
            "--dry-run/--apply",
            help="Show what would change, or write it; default: integrations.github.dry_run, "
            "which is true.",
        ),
    ] = None,
    commit: Annotated[
        str | None,
        typer.Option(
            "--commit",
            metavar="SHA",
            help="Commit for --checks and --sarif; default: the scanned commit.",
        ),
    ] = None,
    ref: Annotated[
        str | None,
        typer.Option(
            "--ref",
            metavar="REF",
            help="Git reference for --sarif, such as refs/heads/main; default: the scanned branch.",
        ),
    ] = None,
    max_issues: Annotated[
        int | None,
        typer.Option("--max-issues", min=1, help="Create or update at most this many issues."),
    ] = None,
) -> None:
    """Send a scan's findings to GitHub: issues, a project board, a check run, code scanning.

    Creates or updates one issue per finding in the client's repository and places the items on
    the client's Projects v2 board. It does not modify code, open pull requests or push commits.
    Without --apply, or dry_run = false in the configuration, it only shows what it would do:
    it reads the existing issues when a token is set (GET only) and prints what would be created,
    updated or closed. A real run also needs integrations.github.enabled = true.
    The token comes from the secret reference integrations.github.token, never from an option.
    A real run needs the network and refuses --offline.
    """
    check_scan(scan)
    check_repository(repo)
    check_project(project)
    if commit is not None and COMMIT.fullmatch(commit) is None:
        raise UsageError("--commit must be a full 40-digit commit id", code="bad_commit")
    if ref is not None and REF.fullmatch(ref) is None:
        raise UsageError(
            "--ref must look like refs/heads/NAME, refs/tags/NAME or refs/pull/NUMBER/merge",
            code="bad_ref",
        )
    path = Path(target)
    if not path.is_dir():
        raise UsageError(f"project directory does not exist: {target}", code="target_not_found")
    offline = get_context(ctx).offline
    settings = with_target(ctx, path).settings
    dry = settings.integrations.github.dry_run if dry_run is None else dry_run
    if offline and not dry:
        raise UsageError(
            "sync github needs the network and cannot run with --offline",
            code="offline_network_conflict",
            hint="drop --offline, or use --dry-run, which then reads nothing from GitHub",
        )
    backend = load_backend(
        "codekavach.integrations.github", "run_github_sync", feature="GitHub sync", epic="E34"
    )
    result = backend(
        target=path,
        scan=scan,
        repo=repo or settings.integrations.github.repository,
        project=project,
        issues=issues,
        board=board,
        checks=checks,
        sarif=sarif,
        dry_run=dry,
        commit=commit,
        ref=ref,
        max_issues=max_issues,
        settings=settings,
        offline=offline,
    )
    get_output(ctx).result(result, human=lambda console: _render(console, result))


def _render(console: Console, result: Mapping[str, Any]) -> None:
    mode = "dry run: nothing was changed, --apply writes it" if result.get("dry_run") else "applied"
    if result.get("status") == "refused":
        mode = "refused: nothing was written"
    elif result.get("status") == "partial":
        mode = "partial: run the same command again to resume"
    console.print(
        f"{result.get('repo')}: {result.get('created', 0)} to create, "
        f"{result.get('updated', 0)} to update, {result.get('reopened', 0)} to reopen, "
        f"{result.get('closed', 0)} to close ({mode})",
        markup=False,
    )
    table = Table(show_header=True, header_style="bold", box=TABLE_BOX, pad_edge=False)
    for column in ("action", "severity", "issue", "title"):
        table.add_column(column, overflow="fold")
    for item in result.get("items", ()):
        number = f"#{item['number']}" if item.get("number") else "-"
        table.add_row(item["action"], item.get("severity", ""), number, item.get("title", ""))
    console.print(table)
    preview = result.get("preview") or {}
    if preview:
        console.print(
            "content-creating requests a real run would make: "
            f"{preview.get('requests_planned', 0)}",
            markup=False,
        )
        if preview.get("first_body"):
            console.print("first issue body:", markup=False)
            console.print(preview["first_body"], markup=False, highlight=False)
    check, log = result.get("checks"), result.get("sarif")
    if check:
        console.print(
            f"check run {check['status']}: {check['conclusion']}, {check['annotations']} "
            f"annotation(s) on commit {check['commit'] or 'unknown'}",
            markup=False,
        )
        if check.get("reason"):
            console.print(f"note: {check['reason']}", markup=False)
    if log:
        console.print(
            f"code scanning {log['status']}: {log['results']} result(s) on "
            f"{log['ref'] or 'an unknown branch'}, category {log['category']}",
            markup=False,
        )
    for part in filter(None, (check, log)):
        for reason, count in part["guard_refused"].items():
            console.print(f"note: {count} finding(s) left out: {reason}", markup=False)
    for note in result.get("notes", ()):
        console.print(f"note: {note}", markup=False)


@sync_app.command("pull-request")
def pull_request_command(  # noqa: PLR0917 - Typer maps each parameter to one option
    ctx: typer.Context,
    commit: Annotated[
        str,
        typer.Option(
            "--commit", metavar="SHA", help="The newest commit of the pull request's branch."
        ),
    ],
    target: Annotated[str, typer.Argument(help="Project directory.")] = ".",
    pull: Annotated[
        int | None,
        typer.Option("--pull", min=1, metavar="NUMBER", help="The pull request; not with --from."),
    ] = None,
    scan: Annotated[
        str, typer.Option("--scan", metavar="[SCAN_ID|latest]", help="The scan to report.")
    ] = "latest",
    repo: Annotated[
        str | None,
        typer.Option(
            "--repo",
            metavar="OWNER/NAME",
            help="Repository of the pull request; default: integrations.github.repository.",
        ),
    ] = None,
    checks: Annotated[
        bool | None,
        typer.Option(
            "--checks/--no-checks",
            help="Create a check run too; default: integrations.github.checks.",
        ),
    ] = None,
    dry_run: Annotated[
        bool | None,
        typer.Option(
            "--dry-run/--apply",
            help="Show what would change, or write it; default: integrations.github.dry_run, "
            "which is true.",
        ),
    ] = None,
    export: Annotated[
        Path | None,
        typer.Option(
            "--export",
            metavar="FILE",
            help="Write the report to a file for a later --from; GitHub is not contacted.",
        ),
    ] = None,
    report: Annotated[
        Path | None,
        typer.Option("--from", metavar="FILE", help="Publish the report of an earlier --export."),
    ] = None,
) -> None:
    """Report the scan of a pull request on that pull request.

    Writes a comment on each line of the diff where the change introduced or exposed a finding, and
    one summary comment. A second run updates its own comments, answers in the thread of a finding
    that is gone and resolves it. It does not modify code, suggest changes, approve or push
    commits. Without --apply, or dry_run = false in the configuration, it only shows what it would
    write. A real run also needs integrations.github.enabled = true and a token.

    A pull request from a fork has no token that may write. Its job writes the report with
    --export, and a job that runs on the base branch publishes it with --from. That file is
    treated as untrusted: --commit must come from the workflow event and not from the file.
    """
    check_scan(scan)
    check_repository(repo)
    if COMMIT.fullmatch(commit) is None:
        raise UsageError("--commit must be a full 40-digit commit id", code="bad_commit")
    if report is not None and (export is not None or pull is not None):
        raise UsageError(
            "--from takes the pull request from the file: drop --pull and --export",
            code="conflicting_options",
        )
    path = Path(target)
    if not path.is_dir():
        raise UsageError(f"project directory does not exist: {target}", code="target_not_found")
    offline = get_context(ctx).offline
    settings = with_target(ctx, path).settings
    dry = settings.integrations.github.dry_run if dry_run is None else dry_run
    if offline and not dry and export is None:
        raise UsageError(
            "sync pull-request needs the network and cannot run with --offline",
            code="offline_network_conflict",
            hint="drop --offline, or use --dry-run, which then reads nothing from GitHub",
        )
    backend = load_backend(
        "codekavach.integrations.github", "run_pull_request", feature="GitHub sync", epic="E34"
    )
    result = backend(
        settings=settings,
        target=path,
        scan=scan,
        repo=repo or settings.integrations.github.repository,
        pull=pull,
        commit=commit,
        dry_run=dry,
        checks=checks,
        export=export,
        report_file=report,
        offline=offline,
    )
    get_output(ctx).result(result, human=lambda console: _render_pull_request(console, result))


_STATUS: Final = {
    "refused": "refused: nothing was written",
    "outdated": "nothing was written",
    "partial": "partial: run the same command again to continue",
    "exported": "exported, GitHub was not contacted",
}


def _render_pull_request(console: Console, result: Mapping[str, Any]) -> None:
    mode = "dry run: nothing was changed, --apply writes it" if result.get("dry_run") else "applied"
    mode = _STATUS.get(str(result.get("status")), mode)
    pull = f"#{result['pull']}" if result.get("pull") else ""
    console.print(f"{result.get('repo')}{pull}: {mode}", markup=False)
    if "created" in result:
        console.print(
            f"{result['created']} comment(s) to create, {result['updated']} to update, "
            f"{result['settled']} to settle, {result['reopened']} to reopen; "
            f"gate: {result['gate']}",
            markup=False,
        )
    if result.get("items"):
        table = Table(show_header=True, header_style="bold", box=TABLE_BOX, pad_edge=False)
        for column in ("action", "severity", "location", "title", "reason"):
            table.add_column(column, overflow="fold")
        for item in result["items"]:
            line = f":{item['line']}" if item.get("line") else ""
            table.add_row(
                item["action"], item.get("severity", ""), Text(f"{item['path']}{line}"),
                Text(item.get("title", "")), item.get("reason", ""),
            )  # fmt: skip
        console.print(table)
    for reason, count in result.get("withheld", {}).items():
        console.print(f"note: {count} finding(s) left out: {reason}", markup=False)
    for note in result.get("notes", ()):
        console.print(f"note: {note}", markup=False)
