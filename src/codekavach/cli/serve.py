"""``codekavach serve``: run the REST API server and the web dashboard (E32).

Owning epic: E32.

The command builds a ``ServerConfig`` from its options, creates the FastAPI application and runs it
with Uvicorn. On first start it creates the ``admin`` account and prints the address; the
"KavachBank (sample)" project is added only when asked for. The password of ``admin`` comes from
``CODEKAVACH_ADMIN_PASSWORD`` or the file that ``CODEKAVACH_ADMIN_PASSWORD_FILE`` names; such a
password never reaches stdout, stderr or container logs. Without either the server generates one,
prints it once in the start-up banner and keeps it in ``<data dir>/initial-admin-password`` (mode
0600) until ``admin`` has chosen another. Either way the first sign-in must choose a new password.
``codekavach admin reset-password`` recovers a lost one. The server is imported only when the
command runs, so ``codekavach --help`` does not load FastAPI.
"""

import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Final

import typer

from codekavach.cli.errors import UsageError

if TYPE_CHECKING:
    from codekavach.server.config import ServerConfig
    from codekavach.server.state import ServerState

# Seconds Ctrl+C waits for open connections (a dashboard's live scan log) before closing them;
# the running scans are then cancelled and marked failed on the next start.
GRACEFUL_SHUTDOWN_SECONDS: Final = 5


serve_app = typer.Typer(
    help="Run the REST API server and the web dashboard.\n\n"
    "`codekavach serve init-admin` creates the first administrator of an organisation.",
    invoke_without_command=True,
    no_args_is_help=False,
)


def serve_command(  # noqa: PLR0917 - Typer maps each parameter to one option
    ctx: typer.Context = None,  # type: ignore[assignment]  # None when called directly
    host: Annotated[str, typer.Option("--host", help="Address to listen on.")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", min=1, max=65535, help="Port.")] = 8080,
    data_dir: Annotated[
        Path | None,
        typer.Option("--data-dir", help="Server data directory (database, scans, uploads)."),
    ] = None,
    ui_dir: Annotated[
        Path | None,
        typer.Option(
            "--ui-dir", help="Built dashboard to serve at / (default: the shipped one, or ui/dist)."
        ),
    ] = None,
    workers: Annotated[
        int, typer.Option("--workers", min=1, max=32, help="Scans that may run at once.")
    ] = 2,
    sample: Annotated[
        bool | None,
        typer.Option(
            "--sample/--no-sample",
            help="Add the bundled KavachBank sample project. It is added once; deleted, it stays "
            "deleted. Default: CODEKAVACH_SERVER_SAMPLE_PROJECT, else no.",
            show_default=False,
        ),
    ] = None,
    print_openapi: Annotated[
        bool, typer.Option("--print-openapi", help="Print the OpenAPI document and exit.")
    ] = False,
    worker: Annotated[
        bool,
        typer.Option(
            "--worker",
            help="Run queued scans only, no API (for CODEKAVACH_SERVER_JOB_MODE=queue).",
        ),
    ] = False,
) -> None:
    """Run the REST API server and the web dashboard."""
    if getattr(ctx, "invoked_subcommand", None) is not None:
        return  # a sub-command such as init-admin runs instead
    try:
        import uvicorn  # noqa: PLC0415

        from codekavach.server.app import create_app  # noqa: PLC0415
        from codekavach.server.config import ServerConfig  # noqa: PLC0415
    except ImportError as error:
        raise UsageError(
            f"the server needs the 'server' extra ({error.name} is missing); install it with "
            "uv sync --extra server or pip install 'codekavach[server]'",
            code="server_extra_missing",
        ) from None

    try:
        config = ServerConfig(workers=workers)
        if data_dir is not None:
            config = ServerConfig(data_dir=data_dir, workers=workers)
    except ValueError as error:  # each names the variable that is wrong
        raise UsageError(str(error), code="server_setting_invalid") from None
    if ui_dir is not None:
        config.ui_dir = ui_dir
    if sample is not None:
        config.seed = sample
    if print_openapi:
        import json  # noqa: PLC0415
        import tempfile  # noqa: PLC0415

        with tempfile.TemporaryDirectory() as scratch, _refusals_in_words():
            # Starting a server changes its database: it ends interrupted scans and applies the
            # retention. This one is nobody's, whatever the environment names.
            app = create_app(
                ServerConfig(
                    data_dir=Path(scratch), seed=False, workers=1, database_url=None,
                    row_level_security=False, require_external_keys=False,
                )
            )  # fmt: skip
            typer.echo(json.dumps(app.openapi(), indent=2, sort_keys=True))
        return
    _check_data_files()
    if worker:
        _run_worker(config)
        return
    with _refusals_in_words():
        app = create_app(config)
    shown = "localhost" if host in {"127.0.0.1", "0.0.0.0"} else host  # noqa: S104 - display only
    ui = config.ui_dir if config.ui_dir is not None else "not built (API only)"
    typer.echo(
        "\n".join(
            [
                "CodeKavach server",
                f"  dashboard:   http://{shown}:{port}/",
                f"  API docs:    http://{shown}:{port}/api/docs",
                f"  data dir:    {config.data_dir}",
                f"  dashboard files: {ui}",
                *_admin_lines(app.state.server),
                *_sign_in_lines(config),
                *_key_lines(config),
            ]
        ),
        err=True,
    )
    # An open dashboard keeps a live-log stream open for as long as a scan runs; without a
    # limit, Ctrl+C waited for the scan to finish (minutes) before stopping the server.
    uvicorn.run(
        app,
        host=host,
        port=port,
        log_level="info",
        # Anybody can send X-Forwarded-For, so it counts only from the proxies the operator names.
        proxy_headers=bool(config.trusted_proxies),
        forwarded_allow_ips=list(config.trusted_proxies),
        timeout_graceful_shutdown=GRACEFUL_SHUTDOWN_SECONDS,
    )


def _check_data_files() -> None:
    """Refuse to start without the tables and terms that every scan, page and report reads."""
    from codekavach.config.release_data import missing_files, missing_message  # noqa: PLC0415

    if missing := missing_files():
        message, hint = missing_message(missing)
        raise UsageError(message, code="data_files_missing", hint=hint)


@contextmanager
def _refusals_in_words() -> Iterator[None]:
    """Say which setting keeps the server, or a worker, from starting; no value is repeated."""
    from sqlalchemy.exc import DBAPIError, InterfaceError, OperationalError  # noqa: PLC0415

    from codekavach.server.config import AdminPasswordError  # noqa: PLC0415
    from codekavach.server.db.engine import DatabaseSettingError, sqlstate  # noqa: PLC0415
    from codekavach.server.db.tenancy import RowLevelSecurityError  # noqa: PLC0415
    from codekavach.server.key_custody import KeyCustodyError  # noqa: PLC0415

    try:
        yield
    except AdminPasswordError as error:
        raise UsageError(
            str(error),
            code="admin_password_unusable",
            hint="set another CODEKAVACH_ADMIN_PASSWORD, or leave it out to have one generated",
        ) from None
    except RowLevelSecurityError as error:
        raise UsageError(
            str(error),
            code="row_level_security_unavailable",
            hint="or leave CODEKAVACH_SERVER_ROW_LEVEL_SECURITY out: organisations are kept apart "
            "by the application either way",
        ) from None
    except KeyCustodyError as error:
        raise UsageError(str(error), code="server_key_custody") from None
    except DatabaseSettingError as error:
        raise UsageError(str(error), code="database_setting_invalid") from None
    except DBAPIError as error:
        # 08: no connection; 28: who connects; 3D: no such database; 42501: no right to it.
        state = sqlstate(error) or ""
        unreachable = not state and isinstance(error, InterfaceError | OperationalError)
        if not unreachable and not state.startswith(("08", "28", "3D", "42501")):
            raise
        raise UsageError(
            "the server cannot use its database: "
            + (f"PostgreSQL answered {state}" if state else "nobody answers there"),
            code="database_unavailable",
            hint="check the address, the role, its password and its rights in "
            "CODEKAVACH_SERVER_DATABASE_URL",
        ) from None


def _admin_lines(server: "ServerState") -> list[str]:
    """What the banner says about ``admin``; a password only when this start generated it."""
    path = server.config.initial_password_path
    generated = server.take_generated_admin_password()
    if generated is not None:
        what = (
            "  First start: the administrator account was created with a generated password."
            if server.admin_account == "created"
            else "  The account admin still had the published password of earlier releases.\n"
            "  It now has a generated one; its sessions and API tokens were revoked."
        )
        return [
            "",
            what,
            "    user name: admin",
            f"    password:  {generated}",
            "  It is shown this once. You choose a new one at the first sign-in; until then it is",
            f"  also in {path} (readable by the server's user only).",
            "",
        ]
    if server.admin_account is not None:
        return [
            "  admin login: admin / (the password you configured); the first sign-in must choose "
            "a new one"
        ]
    if path.is_file():
        return [f"  admin login: admin / (the generated password in {path}, until another is set)"]
    return ["  lost the admin password? run: codekavach admin reset-password"]


def _sign_in_lines(config: "ServerConfig") -> list[str]:
    """Who may sign in with each single sign-on, or why a configured one stays off."""
    from codekavach.server.auth import google, oidc  # noqa: PLC0415

    states = (
        ("Google sign-in", config.google.describe() if config.google else google.off_reason()),
        ("OpenID Connect sign-in", config.oidc.describe() if config.oidc else oidc.off_reason()),
    )
    return [f"  {name}: {state}" for name, state in states if state]


def _key_lines(config: "ServerConfig") -> list[str]:
    """A warning while a copy of the data directory carries the keys to it."""
    from codekavach.server.key_custody import beside_data, remedy  # noqa: PLC0415

    places = beside_data(config)
    if not places:
        return []
    names = " and the ".join(place.label for place in places)
    return [f"  keys:        WARNING the {names} lie in the data directory they protect;",
            f"               {remedy(places)}"]  # fmt: skip


def _run_worker(config: "ServerConfig") -> None:
    """Lease and run queued scans from the shared data directory until Ctrl+C."""
    from codekavach.server.jobs.worker import run_worker  # noqa: PLC0415
    from codekavach.server.state import ServerState  # noqa: PLC0415

    with _refusals_in_words():
        state = ServerState(config)
    typer.echo(f"CodeKavach scan worker\n  data dir:    {config.data_dir}", err=True)
    try:
        ran = run_worker(state)
    except KeyboardInterrupt:
        ran = None
    finally:
        state.close()
    if ran is not None:
        typer.echo(f"  scans run:   {ran}", err=True)


serve_app.callback(invoke_without_command=True)(serve_command)

MIN_PASSWORD: Final = 10


@serve_app.command("init-admin")
def init_admin_command(
    email: Annotated[str, typer.Option("--email", help="The administrator's e-mail (user name).")],
    password_stdin: Annotated[
        bool, typer.Option("--password-stdin", help="Read the password from standard input.")
    ] = False,
    tenant: Annotated[
        str, typer.Option("--tenant", help="Short name of the organisation (created if missing).")
    ] = "default",
    data_dir: Annotated[
        Path | None,
        typer.Option("--data-dir", help="Server data directory (database, scans, uploads)."),
    ] = None,
    force: Annotated[
        bool, typer.Option("--force", help="Replace the organisation's administrator password.")
    ] = False,
) -> None:
    """Create the first administrator of an organisation; the password is read from stdin only."""
    if not password_stdin:
        raise UsageError(
            "the password is read from standard input only: pass --password-stdin and pipe it in",
            code="password_stdin_required",
        )
    password = sys.stdin.readline().rstrip("\r\n")
    if len(password) < MIN_PASSWORD:
        raise UsageError(f"the password needs at least {MIN_PASSWORD} characters", code="usage")
    try:
        from codekavach.server.admin_init import init_admin  # noqa: PLC0415
        from codekavach.server.config import ServerConfig  # noqa: PLC0415
    except ImportError as error:
        raise UsageError(
            f"the server needs the 'server' extra ({error.name} is missing)",
            code="server_extra_missing",
        ) from None
    try:
        config = (
            ServerConfig(seed=False)
            if data_dir is None
            else ServerConfig(data_dir=data_dir, seed=False)
        )
    except ValueError as error:
        raise UsageError(str(error), code="server_setting_invalid") from None
    try:
        result = init_admin(config, email=email, password=password, tenant_slug=tenant, force=force)
    except ValueError as error:
        raise UsageError(str(error), code="admin_exists") from None
    typer.echo(f"{result} administrator {email} of organisation {tenant}", err=True)
