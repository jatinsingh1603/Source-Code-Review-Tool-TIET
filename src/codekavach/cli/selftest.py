"""``codekavach selftest``: check an installation offline, end to end (E05-27).

Owning epic: E05.

The grammar is fixed here; the runner is ``codekavach.cli.selftest_runner.run_selftest``. The
self-test uses the mock provider, so no consent is involved; its runner refuses a remote one.
"""

from pathlib import Path
from typing import Annotated

import typer

from codekavach.cli.deferred import check_dataset, run_backend

DEFAULT_FIXTURE = "kavachbank"
DEFAULT_OUT = "codekavach-selftest/"


def selftest_command(
    ctx: typer.Context,
    fixture: Annotated[
        str,
        typer.Option("--fixture", metavar="NAME_OR_PATH", help="The sample project to scan."),
    ] = DEFAULT_FIXTURE,
    out: Annotated[
        str, typer.Option("--out", metavar="PATH", help="Directory for the results.")
    ] = DEFAULT_OUT,
    keep_state: Annotated[
        bool, typer.Option("--keep-state", help="Keep the state directory after the run.")
    ] = False,
) -> None:
    """Check this installation offline: scan the sample project, verify the ledger, write a report.

    Runs, in order, on the mock provider: a scan of the sample project, the inspection page, the
    ledger verification with the zero-leak check and the report, and writes the results below --out.
    Nothing leaves the machine. Fails when a listed term occurs in a ledger payload.
    """
    check_dataset(fixture, option="--fixture")
    run_backend(
        ctx,
        module="codekavach.cli.selftest_runner",
        attribute="run_selftest",
        feature="the self-test",
        epic="E13",
        arguments={"fixture": fixture, "out": Path(out), "keep_state": keep_state},
    )
