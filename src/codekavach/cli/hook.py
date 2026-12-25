"""``codekavach hook``: check what changed since the last commit, for people, git and assistants.

Owning epic: E35. Decision: ADR-0044.

``check`` compares the working tree with ``HEAD`` on this machine, with deterministic engines only,
and reports what the change introduced or exposed. ``recheck`` says whether one finding is still
reported. Both have a time limit; a check that did not finish says "not checked" and exits with 4.

What a coding assistant reads leaves the machine through its model, so ``--event`` and ``--audience
assistant`` give the answer of ``cli.assistant``: held to ``integrations.mcp.assistant_tier`` and
the privacy policy, and recorded before it is given. On that path every failure is reported by its
code only.

``print`` shows the configuration for another tool; it writes no file.
"""

import sys
from collections.abc import Callable, Mapping
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Final

import typer

from codekavach.cli.errors import (
    CliError,
    InternalError,
    PrivacyBlockError,
    ThresholdExceeded,
    UsageError,
)
from codekavach.cli.exit_codes import ExitCode
from codekavach.cli.hook_check import BASE, DEFAULT_TIMEOUT, MAX_TIMEOUT, NotCheckedError
from codekavach.cli.hook_events import Assistant, Target
from codekavach.cli.output import get_output
from codekavach.cli.scan import FailOn

if TYPE_CHECKING:
    from codekavach.cli.hook_check import Check, Recheck
    from codekavach.config.loader import LoadedConfig

hook_app = typer.Typer(
    help="Check what changed since the last commit, locally and without a model.",
    no_args_is_help=True,
)
INCOMPLETE: Final = "part of the check did not finish"


class Audience(StrEnum):
    """Who reads the output."""

    person = "person"
    assistant = "assistant"


ProjectOption = Annotated[Path, typer.Option("--project", help="Project directory.")]
TimeoutOption = Annotated[
    int,
    typer.Option("--timeout", min=1, max=MAX_TIMEOUT, help="Seconds until it says 'not checked'."),
]
AudienceOption = Annotated[
    Audience,
    typer.Option(
        "--audience",
        help="assistant: the recorded answer codekavach-mcp gives to a coding assistant.",
    ),
]
AdvisoryOption = Annotated[
    bool,
    typer.Option("--advisory", help="Report, and exit with 0 whatever was found or went wrong."),
]


def _project(ctx: typer.Context, project: Path) -> "tuple[LoadedConfig, Path]":
    """The configuration and the root of the project; what decides the gate is that of HEAD."""
    from codekavach.cli.context import with_target  # noqa: PLC0415
    from codekavach.config.errors import ConfigError  # noqa: PLC0415
    from codekavach.config.paths import project_root_for  # noqa: PLC0415

    if not project.is_dir():
        raise UsageError("the project directory does not exist", code="target_not_found")
    try:
        loaded = with_target(ctx, project, BASE).loaded
    except ConfigError as error:
        raise UsageError(str(error), code="config_invalid") from None
    return loaded, project_root_for(project)


def _exceeds(findings: tuple[Mapping[str, Any], ...], fail_on: str) -> int:
    """How many findings fail the check: by a gate rule, else at or above ``fail_on``."""
    from codekavach.cli.assistant import SEVERITIES  # noqa: PLC0415

    floor = SEVERITIES.index(fail_on) if fail_on in SEVERITIES else len(SEVERITIES)
    return sum(
        gate["mode"] == "block"
        if (gate := finding.get("gate"))
        else SEVERITIES.index(finding["severity"]) >= floor
        for finding in findings
    )


def _outcome(check: "Check", fail_on: str) -> CliError | None:
    """The error that gives a finished check its exit code, or ``None`` for 0.

    Findings come second to a gap: with one, the list may be too short.
    """
    if check.scan.failed_stages:
        return InternalError(
            f"{INCOMPLETE}: {', '.join(check.scan.failed_stages)}", code="check_incomplete"
        )
    if counted := _exceeds(check.reported, fail_on):
        if any(finding.get("gate") for finding in check.reported):
            verb = "finding fails" if counted == 1 else "findings fail"
            return ThresholdExceeded(f"{counted} new {verb} the gate")
        verb = "finding is" if counted == 1 else "findings are"
        return ThresholdExceeded(f"{counted} new {verb} at or above {fail_on}")
    return None


def _line(finding: Mapping[str, Any]) -> str:
    """One finding for a person; a second line says what a gate rule or a decision makes of it."""
    from codekavach.report.model.masking import mask_text  # noqa: PLC0415

    place = finding["locations"][0]
    cwe = f" (CWE-{finding['cwe'][0]})" if finding.get("cwe") else ""
    change = finding.get("change") or "unknown"
    line = (
        f"{place['path']}:{place['start_line']}: {finding['severity']}, {change}: "
        f"{mask_text(finding['title'])}{cwe} [{finding['id']}]"
    )
    if not finding.get("gate"):
        return line
    # Otherwise a critical finding beside exit code 0 would look like a mistake.
    return f"{line}\n  {mask_text(finding['gate']['reason'])}"


def _summary(check: "Check", root: Path) -> list[str]:
    """What a person reads below the findings."""
    lines = [
        f"{len(check.reported)} new since the last commit, {check.older} older, "
        f"checked in {check.seconds} s"
    ]
    if check.elsewhere:
        lines.append(f"{check.elsewhere} new in files that were not asked for")
    if not check.compared:
        lines.append("there is no commit to compare with, so every finding counts as new")
    lines += [f"not analysed: {name}" for name in check.not_read(root)]
    if check.scan.failed_stages:
        lines.append(f"{INCOMPLETE}: {', '.join(check.scan.failed_stages)}")
    return lines


def _data(check: "Check", root: Path) -> dict[str, Any]:
    by_severity: dict[str, int] = {}
    for finding in check.reported:
        by_severity[finding["severity"]] = by_severity.get(finding["severity"], 0) + 1
    return {
        "checked": True,
        "scan_id": check.scan.scan_id,
        "project": str(root),
        "base": BASE if check.compared else None,
        "seconds": check.seconds,
        "summary": {"findings_total": len(check.reported), "by_severity": by_severity},
        "new_in_other_files": check.elsewhere,
        "older_findings": check.older,
        "files_not_analysed": list(check.not_read(root)),
        "failed_stages": list(check.scan.failed_stages),
        "findings": list(check.reported),
    }


def _advised(ctx: typer.Context, advisory: bool, run: Callable[[], CliError | None]) -> None:
    """Run ``run`` and raise what it gives or raises, or with ``advisory`` only say it."""
    try:
        error = run()
    except CliError as raised:
        if not advisory:
            raise
        get_output(ctx).result(
            {"checked": False, "reason": raised.code}, human=lambda _console: None
        )
        error = raised
    if error is None:
        return
    if not advisory:
        raise error
    get_output(ctx).warn(error.code, error.message)


def _guarded(run: Callable[[], None]) -> None:
    """``run`` for an assistant: a failure is named by its code, which quotes nothing."""
    from codekavach.integrations.mcp.server import failure_text  # noqa: PLC0415

    try:
        run()
    except CliError as error:
        kinds = {ExitCode.USAGE: UsageError, ExitCode.PRIVACY_BLOCK: PrivacyBlockError}
        kind = kinds.get(error.exit_code, InternalError)
        raise kind(failure_text(error.code), code=error.code) from None


def _for_reply(root: Path, check: "Check") -> "Callable[[Any], tuple[dict[str, Any], Any]]":
    """The answer with as many findings as fit into the reply of a hook."""
    import json  # noqa: PLC0415

    from codekavach.cli.hook_events import MAX_REPLY_BYTES  # noqa: PLC0415

    def make(answerer: Any) -> tuple[dict[str, Any], Any]:
        body, ids = answerer.check(check, root, 10)
        for limit in (5, 3, 1, 0):
            if len(json.dumps(body, indent=1).encode("utf-8")) <= MAX_REPLY_BYTES:
                break
            body, ids = answerer.check(check, root, limit)
        return body, ids

    return make


def _is_source(name: str) -> bool:
    from codekavach.core.models import Language  # noqa: PLC0415
    from codekavach.ingest.langdetect import detect_language  # noqa: PLC0415

    return detect_language(name, b"") is not Language.UNKNOWN


def _answer_event(
    ctx: typer.Context,
    event: Assistant,
    project: Path,
    *,
    timeout: int,
    fail_on: FailOn | None,
    advisory: bool,
) -> None:
    """Read one event, check its files and print the reply the assistant reads.

    Nothing is printed when nothing new was found in a complete check: silence tells the model
    nothing, so nothing is recorded either.
    """
    from codekavach.cli import assistant  # noqa: PLC0415
    from codekavach.cli.hook_check import files_of, run_check  # noqa: PLC0415
    from codekavach.cli.hook_events import read_event, reply  # noqa: PLC0415

    loaded, root = _project(ctx, project)
    assistant.require_enabled(loaded.settings)
    files = files_of(root, read_event(sys.stdin.buffer, event), root)
    try:
        check = run_check(ctx, loaded, root, files, timeout)
    except NotCheckedError as error:
        text, _ = assistant.answer_not_checked(loaded, root, error.public_reason, tool="hook_check")
        typer.echo(reply(event, text, block=False))
        return
    unread = any(_is_source(name) for name in check.not_read(root))
    if not (check.reported or check.scan.failed_stages or unread):
        return
    text, _ = assistant.answer_about(
        loaded, root, check.scan, _for_reply(root, check), tool="hook_check"
    )
    exceeded = _exceeds(check.reported, _threshold(loaded, fail_on)) > 0
    typer.echo(reply(event, text, block=exceeded and not advisory))


def _threshold(loaded: "LoadedConfig", fail_on: FailOn | None) -> str:
    return (fail_on or FailOn(str(loaded.settings.scan.fail_on))).value


@hook_app.command("check")
def check_command(  # noqa: PLR0917 - Typer maps each parameter to one option
    ctx: typer.Context,
    files: Annotated[
        list[str] | None,
        typer.Argument(help="Report on these files, and on what the change exposed elsewhere."),
    ] = None,
    project: ProjectOption = Path(),
    event: Annotated[
        Assistant | None,
        typer.Option(
            "--event",
            help="Read a hook event of this assistant on standard input and print its reply.",
        ),
    ] = None,
    audience: AudienceOption = Audience.person,
    fail_on: Annotated[
        FailOn | None,
        typer.Option(
            "--fail-on",
            case_sensitive=False,
            help="Severity of a new finding that fails the check. Default: scan.fail_on.",
        ),
    ] = None,
    timeout: TimeoutOption = DEFAULT_TIMEOUT,
    advisory: AdvisoryOption = False,
) -> None:
    """Report the findings a change introduced or exposed since the last commit.

    The whole project is analysed on this machine by deterministic engines and compared with HEAD;
    uncommitted and new files count. No model is asked, whatever the configuration says. Exit code
    1: a new finding at or above the threshold. Exit code 4: not checked, or not all of it.
    """
    from codekavach.cli import assistant  # noqa: PLC0415
    from codekavach.cli.hook_check import files_of, run_check  # noqa: PLC0415

    if event is not None:
        if files or get_output(ctx).json_mode or audience is not Audience.person:
            raise UsageError(
                "--event takes no files, no --audience and no --json", code="bad_arguments"
            )
        _guarded(
            lambda: _answer_event(
                ctx, event, project, timeout=timeout, fail_on=fail_on, advisory=advisory
            )
        )
        return

    def for_person() -> CliError | None:
        loaded, root = _project(ctx, project)
        check = run_check(ctx, loaded, root, files_of(root, files or (), Path.cwd()), timeout)

        def human(console: Any) -> None:
            for line in (*map(_line, check.reported), *_summary(check, root)):
                console.print(line, markup=False, soft_wrap=True, highlight=False)

        get_output(ctx).result(_data(check, root), human=human)
        return _outcome(check, _threshold(loaded, fail_on))

    def for_assistant() -> CliError | None:
        loaded, root = _project(ctx, project)
        assistant.require_enabled(loaded.settings)
        wanted = files_of(root, files or (), root)
        error: CliError | None
        try:
            check = run_check(ctx, loaded, root, wanted, timeout)
        except NotCheckedError as failed:
            error = failed
            text, entry = assistant.answer_not_checked(
                loaded, root, failed.public_reason, tool="scan_changes"
            )
        else:
            error = _outcome(check, _threshold(loaded, fail_on))
            text, entry = assistant.answer_about(
                loaded, root, check.scan, lambda a: a.check(check, root), tool="scan_changes"
            )
        _give(ctx, text, entry)
        return error

    _advised(ctx, advisory, for_assistant if audience is Audience.assistant else for_person)


def _give(ctx: typer.Context, text: str, entry: int) -> None:
    get_output(ctx).result(
        {"answer": text, "entry": entry}, human=lambda c: c.print(text, markup=False)
    )


def _recheck_error(outcome: "Recheck") -> CliError | None:
    if outcome.result == "not_reported":
        return None
    if outcome.result == "not_checked":
        return InternalError(f"not checked: {outcome.reason}", code="not_checked")
    return ThresholdExceeded(outcome.reason)


@hook_app.command("recheck")
def recheck_command(  # noqa: PLR0917 - Typer maps each parameter to one option
    ctx: typer.Context,
    finding: Annotated[
        str, typer.Argument(help="Id or fingerprint of a finding of a check or the last scan.")
    ],
    project: ProjectOption = Path(),
    audience: AudienceOption = Audience.person,
    timeout: TimeoutOption = DEFAULT_TIMEOUT,
    advisory: AdvisoryOption = False,
) -> None:
    """Say whether one finding is still reported after an edit.

    Exit code 0: no analyser reports it any more. Exit code 1: it is still reported, or its
    statement changed and the same weakness is reported at its place. Exit code 4: not checked,
    which is also the answer for a finding only a model made.
    """
    from codekavach.cli import assistant  # noqa: PLC0415
    from codekavach.cli.hook_check import compare, known_finding, run_check  # noqa: PLC0415

    def run() -> CliError | None:
        loaded, root = _project(ctx, project)
        told = audience is Audience.assistant
        if told:
            assistant.require_enabled(loaded.settings)
        before = known_finding(loaded, root, finding)
        try:
            check = run_check(ctx, loaded, root, (), timeout)
        except NotCheckedError as failed:
            if not told:
                raise
            text, entry = assistant.answer_not_checked(
                loaded, root, failed.public_reason, tool="recheck_finding"
            )
            _give(ctx, text, entry)
            return failed
        outcome = compare(before, check, root)
        if told:
            _give(
                ctx,
                *assistant.answer_about(
                    loaded,
                    root,
                    check.scan,
                    lambda a: a.recheck(str(before["id"]), outcome),
                    tool="recheck_finding",
                ),
            )
        else:
            data = {
                "id": before["id"],
                "result": outcome.result,
                "reason": outcome.reason,
                "seconds": check.seconds,
                "now": list(outcome.now),
            }

            def human(console: Any) -> None:
                said = f"{outcome.result.replace('_', ' ')}: {outcome.reason}"
                for line in (*map(_line, outcome.now), said):
                    console.print(line, markup=False, soft_wrap=True, highlight=False)

            get_output(ctx).result(data, human=human)
        return _recheck_error(outcome)

    _advised(ctx, advisory, run)


@hook_app.command("print")
def print_command(
    ctx: typer.Context,
    target: Annotated[
        Target, typer.Option("--for", help="The tool whose configuration is printed.")
    ],
) -> None:
    """Print the hook configuration for a coding assistant or git, and where to put it.

    Nothing is written: another tool's settings are yours to change.
    """
    from codekavach.cli.hook_events import configuration  # noqa: PLC0415

    given = configuration(target)

    def human(console: Any) -> None:
        for line in (f"Put this into {given.file}:", "", *given.content.splitlines(), ""):
            console.print(line, markup=False, soft_wrap=True, highlight=False)
        for note in (*given.notes, f"Format: {given.documentation}"):
            console.print(note, markup=False, soft_wrap=True, highlight=False)

    get_output(ctx).result(
        {
            "for": target.value,
            "file": given.file,
            "content": given.content,
            "notes": list(given.notes),
            "documentation": given.documentation,
        },
        human=human,
    )


@hook_app.command("worker", hidden=True)
def worker_command(
    ctx: typer.Context,
    root: Annotated[Path, typer.Argument(help="Project root.")],
    scan_id: Annotated[str, typer.Option("--scan-id", help="Id of the comparison.")],
    state: Annotated[Path, typer.Option("--state", help="State directory of the check.")],
) -> None:
    """The child process of check and recheck, which stop it at their time limit."""
    from codekavach.cli.hook_check import run_worker  # noqa: PLC0415

    get_output(ctx).result(run_worker(ctx, root, scan_id, state))
