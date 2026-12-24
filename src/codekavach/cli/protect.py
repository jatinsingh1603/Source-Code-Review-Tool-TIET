"""``codekavach privacy protect``: register code and values whose copies must not leave either.

Owning epic: E25.

``never_send`` names paths. This command names content: a function that was registered is
recognised when it is copied, renamed or reformatted somewhere else in the project, and a value
that was registered is recognised in any request. Only keyed hashes, a label and counts are stored
(``codekavach.privacy.protect.store``); no output of this command shows a registered value.
"""

import sys
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import typer
from rich.console import Console

from codekavach.cli.backends import load_backend
from codekavach.cli.context import with_target
from codekavach.cli.errors import PrivacyBlockError, UsageError
from codekavach.cli.output import get_output, simple_table
from codekavach.cli.prompts import require_confirmation

if TYPE_CHECKING:
    from codekavach.config.loader import LoadedConfig
    from codekavach.core.pipeline.salt import ScanSalt
    from codekavach.parsing.models import ParsedFile
    from codekavach.privacy.protect.match import Protection
    from codekavach.privacy.protect.register import Registered
    from codekavach.privacy.protect.store import ProtectStore

UNREADABLE = "protected_content_unreadable"
REPAIR = (
    "no scan sends anything until it is repaired: restore the file and the vault it was written "
    "with, or remove it with `codekavach privacy protect remove --all` and register again"
)
MAX_SHOWN = 20

protect_app = typer.Typer(
    help="Register code and values whose copies must not be sent either.", no_args_is_help=True
)
ProjectOption = Annotated[Path, typer.Option("--project", help="Project directory.")]
LabelOption = Annotated[
    str, typer.Option("--label", help="A name for your own use; it stays on this machine.")
]


def _loaded(ctx: typer.Context, project: Path) -> "LoadedConfig":
    if not project.is_dir():
        raise UsageError(f"project directory does not exist: {project}", code="target_not_found")
    return with_target(ctx, project).loaded


def _state_dir(loaded: "LoadedConfig") -> Path:
    from codekavach.config.paths import resolve_state_dir  # noqa: PLC0415

    return resolve_state_dir(loaded.project_root, loaded.settings.project.state_dir)


def _salt(loaded: "LoadedConfig", state_dir: Path) -> "ScanSalt":
    from codekavach.core.store.layout import StateLayout  # noqa: PLC0415

    StateLayout(state_dir).ensure()
    get_or_create = load_backend(
        "codekavach.privacy.vault.salt",
        "get_or_create_salt",
        feature="the mapping vault",
        epic="E10",
    )
    vault_error = load_backend(
        "codekavach.privacy.vault.errors", "VaultError", feature="the mapping vault", epic="E10"
    )
    try:
        salt: ScanSalt = get_or_create(state_dir, loaded.settings, scan_id="")
    except vault_error as error:
        raise PrivacyBlockError(
            f"the key of the protected content is in the vault, which does not open: {error}",
            code="vault_locked",
        ) from None
    return salt


def opened(loaded: "LoadedConfig") -> "Protection | None":
    """The project's registrations, or ``None`` when it has none; nothing is created.

    Raises:
        PrivacyBlockError: there is a store and it cannot be trusted.
    """
    from codekavach.privacy.protect.match import store_path  # noqa: PLC0415
    from codekavach.privacy.protect.store import present  # noqa: PLC0415

    state_dir = _state_dir(loaded)
    if present(store_path(state_dir)):
        return _open(loaded, state_dir)
    for other in loaded.other_state_dirs():
        if present(store_path(other)):
            raise PrivacyBlockError(
                f"this project uses the state directory {state_dir}, but content was registered in "
                f"{other}; until that is settled no code is sent",
                code="protected_content_left_behind",
                hint="set project.state_dir back, or move protected.json and the vault along",
            )
    return None


def _open(loaded: "LoadedConfig", state_dir: Path) -> "Protection":
    from codekavach.privacy.protect.errors import ProtectError  # noqa: PLC0415
    from codekavach.privacy.protect.match import Protection, store_path  # noqa: PLC0415

    try:
        return Protection.open(store_path(state_dir), _salt(loaded, state_dir))
    except ProtectError as error:
        raise PrivacyBlockError(str(error), code=UNREADABLE, hint=REPAIR) from None


def _save(loaded: "LoadedConfig", protection: "Protection", store: "ProtectStore") -> Path:
    from codekavach.privacy.protect.match import store_path  # noqa: PLC0415

    path = store_path(_state_dir(loaded))
    store.save(path, protection.key)
    return path


def _counted(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def _tell(ctx: typer.Context, made: "Registered", path: Path) -> None:
    summary = made.entry.summary()
    data = {
        **summary,
        "common": made.common,
        "not_compared": list(made.not_compared),
        "store": str(path),
    }

    def render(console: Console) -> None:
        entry = made.entry
        if entry.kind == "values":
            console.print(
                f"registered {_counted(len(entry.values), 'value')} as {entry.id} "
                f"({entry.label}); a request that holds one is blocked",
                markup=False,
            )
            return
        action = "are never sent" if entry.action.value == "block" else "are held to level L4"
        console.print(
            f"registered {_counted(len(entry.code), 'function')} of "
            f"{_counted(len(entry.paths), 'file')} as {entry.id} ({entry.label}); these files and "
            f"files with a copy {action}",
            markup=False,
        )
        if entry.too_small or made.common:
            console.print(
                f"{_counted(entry.too_small + made.common, 'function')} too short or too common "
                "to be recognised in another place; in the registered files they are protected",
                markup=False,
            )
        if made.not_compared:
            console.print(
                f"copies of {_counted(len(made.not_compared), 'file')} are not recognised, because "
                "the language is not parsed or the file has no code; the files themselves are "
                "protected",
                markup=False,
            )

    get_output(ctx).result(data, human=render)


@protect_app.command("add")
def add_command(
    ctx: typer.Context,
    path: Annotated[Path, typer.Argument(help="A file or directory of the project.")],
    *,
    treat_as: Annotated[
        str,
        typer.Option("--as", help="block: never send. l4: abstract facts only."),
    ] = "block",
    label: LabelOption = "protected code",
    project: ProjectOption = Path(),
) -> None:
    """Protect the code at PATH, and every copy of its functions elsewhere in the project.

    A copy is recognised when its names, constants, comments and layout were changed, and when it
    was edited up to a point: at least 60 percent of the fingerprints of the shorter function must
    be the same. Nothing of the code is stored, only keyed fingerprints.
    """
    from codekavach.privacy.protect.errors import RegistrationError  # noqa: PLC0415
    from codekavach.privacy.protect.register import register_code  # noqa: PLC0415
    from codekavach.privacy.protect.store import ProtectAction  # noqa: PLC0415

    if treat_as not in {"block", "l4"}:
        raise UsageError("--as is block or l4", code="bad_option")
    loaded = _loaded(ctx, project)
    state_dir = _state_dir(loaded)
    protection = opened(loaded) or _open(loaded, state_dir)
    root = loaded.project_root
    try:
        made = register_code(
            root,
            path if path.is_absolute() or (root / path).exists() else Path.cwd() / path,
            settings=loaded.settings,
            key=protection.key,
            label=label,
            action=ProtectAction(treat_as),
            own_output=(state_dir,),
        )
    except RegistrationError as error:
        raise UsageError(str(error), code="not_registered") from None
    _tell(ctx, made, _save(loaded, protection, protection.store.adding(made.entry)))


@protect_app.command("add-values")
def add_values_command(
    ctx: typer.Context,
    file: Annotated[Path, typer.Argument(help="One value per line, or - for standard input.")],
    *,
    label: LabelOption = "protected values",
    project: ProjectOption = Path(),
) -> None:
    """Block every request that holds one of the values in FILE.

    For what has no recognisable shape: customer numbers, project names, credentials of your own
    format. Case and separators do not matter. A value needs six letters or digits; when one is
    shorter, nothing is registered. Values are stored as keyed hashes. Someone who has both the
    vault key and the store can still test guesses, so a value that is easy to guess is not hidden
    from them. Delete FILE afterwards, or keep it outside the project.
    """
    from codekavach.privacy.protect.errors import RegistrationError  # noqa: PLC0415
    from codekavach.privacy.protect.register import register_values, value_lines  # noqa: PLC0415

    try:
        raw = sys.stdin.buffer.read() if str(file) == "-" else file.read_bytes()
        text = raw.decode("utf-8")
    except OSError:
        raise UsageError(
            f"the values file cannot be read: {file}", code="file_unreadable"
        ) from None
    except UnicodeDecodeError:
        raise UsageError(f"the values file is not UTF-8: {file}", code="file_unreadable") from None
    loaded = _loaded(ctx, project)
    protection = _open(loaded, _state_dir(loaded))
    try:
        made = register_values(value_lines(text), key=protection.key, label=label)
    except RegistrationError as error:
        raise UsageError(str(error), code="not_registered") from None
    _tell(ctx, made, _save(loaded, protection, protection.store.adding(made.entry)))


@protect_app.command("list")
def list_command(ctx: typer.Context, project: ProjectOption = Path()) -> None:
    """List what is registered: labels, actions and counts."""
    protection = opened(_loaded(ctx, project))
    rows = [] if protection is None else [entry.summary() for entry in protection.store.entries]

    def render(console: Console) -> None:
        if not rows:
            console.print("Nothing is registered.")
            return
        table = simple_table(
            ["Id", "Label", "Treated as", "Files", "Functions", "Values", "Since"],
            [
                [
                    row["id"],
                    row["label"],
                    row["action"],
                    str(row["files"]),
                    str(row["functions"]),
                    str(row["values"]),
                    row["created"],
                ]
                for row in rows
            ],
        )
        table.columns[0].no_wrap = True  # it is copied into the remove command
        console.print(table)

    get_output(ctx).result({"entries": rows}, human=render)


@protect_app.command("remove")
def remove_command(
    ctx: typer.Context,
    entry: Annotated[str | None, typer.Argument(help="The id that list shows.")] = None,
    *,
    everything: Annotated[
        bool,
        typer.Option("--all", help="Remove the store, also one that can no longer be read."),
    ] = False,
    yes: Annotated[bool, typer.Option("--yes", help="Do not ask before --all.")] = False,
    project: ProjectOption = Path(),
) -> None:
    """Stop protecting one entry, or everything with --all. The next scan may send that code."""
    from codekavach.privacy.protect.match import store_path  # noqa: PLC0415

    if (entry is None) == (not everything):
        raise UsageError("give the id of an entry, or --all", code="usage")
    loaded = _loaded(ctx, project)
    out = get_output(ctx)
    if entry is None:
        name = loaded.settings.project.name or loaded.project_root.name
        require_confirmation(
            ctx,
            "Everything that is registered as protected may be sent again.",
            refusal=UsageError(
                "nothing was removed", code="not_confirmed", hint="give --yes to skip the question"
            ),
            typed=name,
            assume_yes=yes,
        )
        store_path(_state_dir(loaded)).unlink(missing_ok=True)
        out.result({"removed": "all"}, human=lambda c: c.print("removed every registration"))
        return
    protection = opened(loaded)
    try:
        if protection is None:
            raise KeyError(entry)
        store = protection.store.without(entry)
    except KeyError:
        raise UsageError(f"no entry {entry}", code="entry_not_found") from None
    _save(loaded, protection, store)
    out.result(
        {"removed": entry}, human=lambda console: console.print(f"removed {entry}", markup=False)
    )


def parsed_files(loaded: "LoadedConfig") -> "Mapping[str, ParsedFile]":
    """The project's files as a scan reads them, parsed when they are asked for."""
    from codekavach.ingest.discovery import discover  # noqa: PLC0415
    from codekavach.parsing.stage import LazyAst  # noqa: PLC0415

    root = loaded.project_root
    files = discover(root, loaded.settings, own_output=(_state_dir(loaded),))
    return LazyAst(root, {file.path: file for file in files}, loaded.settings.parsing)


@protect_app.command("check")
def check_command(ctx: typer.Context, project: ProjectOption = Path()) -> None:
    """Show which files the next scan keeps back, and check that the store can be read.

    Names every file that holds registered code, the function that matched and how much of it is
    the same. Values are searched in each request and not in files, so they are only counted.
    """
    loaded = _loaded(ctx, project)
    protection = opened(loaded)
    rows: list[dict[str, Any]] = []
    values = 0
    if protection is not None:
        values = len(protection.store.values)
        rows = protection.matches(parsed_files(loaded))
    data = {"registered": 0 if protection is None else len(protection.store.entries),
            "values": values, "matches": rows}  # fmt: skip

    def render(console: Console) -> None:
        if protection is None:
            console.print("Nothing is registered.")
            return
        console.print(
            f"{_counted(len({row['path'] for row in rows}), 'file')} with registered code; "
            f"{_counted(values, 'registered value')} searched for in every request",
            markup=False,
        )
        for row in rows[:MAX_SHOWN]:
            console.print(f"  {_why(row)}", markup=False)
        if len(rows) > MAX_SHOWN:
            console.print(f"  ... and {len(rows) - MAX_SHOWN} more (--json lists all)")

    get_output(ctx).result(data, human=render)


def _why(row: Mapping[str, Any]) -> str:
    treated = "never sent" if row["action"] == "block" else "held to L4"
    if row["reason"] == "registered":
        why = f"registered as {row['label']}"
    elif row["reason"] == "copy":
        what = f"{row['function']} (line {row['line']})" if row["function"] else "its code"
        why = f"{what} is {row['same_pct']}% the same as {row['label']}"
    else:
        why = "it could not be compared"
    return f"{row['path']}: {treated}, {why}"
