"""``codekavach vault``: metadata of the local mapping vault, never its contents.

Owning epic: E05.

The vault links pseudonyms to the client's real identifiers, literals and secrets; its disclosure
would undo pseudonymisation for every payload ever sent. Invariant I3 says its contents are never
logged, exported or serialised outside the vault module. ``vault status`` therefore shows
metadata only, built field by field from what ``codekavach.privacy.vault_admin`` reports: existence,
location, format, cipher, key backend, timestamps and size. It unlocks nothing unless
``--unlock`` is given, and then shows two counts under fixed names and nothing derived from an
entry's text, not even a length or a hash.

There is deliberately no ``export``, ``dump``, ``get`` or ``--show-mapping``. A mapping file that
travelled with a report would defeat the privacy layer; such a need goes through an ADR.

The key backend is shown by an allow-list: the keyring service name but not the account, the KMS
provider but not the key identifier or ARN (they describe the client's infrastructure), and for a
passphrase the KDF with its cost parameters.

``vault rotate`` re-encrypts the vault under a new key, moves the key of the egress ledger with it,
and says which setting has to change for the next scan to find the new key. ``vault destroy``
deletes the vault (E05-25). Neither takes a secret on the command line (``--new-passphrase`` takes
a reference to one) or prints vault content. Destruction is irreversible: afterwards pseudonyms of
past scans cannot be mapped back, so it needs the project name typed on a terminal, or ``--yes``.
Its message does not claim that the file is erased from the storage medium; what makes destruction
effective is removing the key. Both commands are refused while a scan is running on the same state
directory: a scan counts as running when its checkpoint says so and was updated within
``scan.timeout_seconds``, and while it has the vault open.
"""

import os
import stat
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Final, Protocol

import typer
from rich.console import Console

from codekavach.cli.backends import load_backend
from codekavach.cli.console import get_err_console
from codekavach.cli.context import CliContext, with_target
from codekavach.cli.errors import CliError, InternalError, PrivacyBlockError, UsageError
from codekavach.cli.output import Output, get_output, kv_table
from codekavach.cli.prompts import confirm_typed, is_interactive
from codekavach.cli.report import human_size

if TYPE_CHECKING:
    from codekavach.config import Settings

ENTRY_KINDS: Final = ("identifiers", "terms")
NO_VAULT: Final = "no vault for this project (created on the first scan that pseudonymises code)"
PASSPHRASE: Final = "passphrase"  # noqa: S105 - the name of a key backend
MIN_PASSPHRASE: Final = 12
_OTHERS: Final = stat.S_IRWXG | stat.S_IRWXO

vault_app = typer.Typer(
    help="Manage the local mapping vault. Its contents never appear in any output.",
    no_args_is_help=True,
)


class VaultInfo(Protocol):
    """Metadata of a vault, as the vault back end reports it without unlocking."""

    @property
    def exists(self) -> bool:
        """Whether the project has a vault."""

    @property
    def path(self) -> Path | None:
        """Where the vault file is."""

    @property
    def format_version(self) -> int | None:
        """The version of the file format."""

    @property
    def cipher(self) -> str | None:
        """The cipher, for example ``AES-256-GCM``."""

    @property
    def key_backend(self) -> str | None:
        """``keyring``, ``passphrase`` or ``kms``."""

    @property
    def created_at(self) -> datetime | None:
        """When the vault was created."""

    @property
    def rotated_at(self) -> datetime | None:
        """When its key was last rotated."""

    @property
    def size_bytes(self) -> int | None:
        """The size of the vault file."""

    @property
    def entries(self) -> int | None:
        """How many entries it holds; their number is not encrypted."""


class VaultAdmin(Protocol):
    """The administrative interface of the vault (E10)."""

    def info(self, state_dir: Path) -> VaultInfo:
        """Metadata; needs no key."""

    def needs_passphrase(self, state_dir: Path) -> bool:
        """Whether opening the vault takes a passphrase that the settings do not name."""

    def counts(self, state_dir: Path) -> Mapping[str, int]:
        """Entries per kind; unlocks the vault and raises when that is not possible."""

    def rotate(
        self,
        state_dir: Path,
        *,
        new_backend: str | None,
        new_passphrase: Callable[[], str] | None,
    ) -> "RotationResult":
        """Re-encrypt under a new key, or leave the old one in use and raise (``_rotate_error``)."""

    def destroy(self, state_dir: Path) -> "DestroyResult":
        """Delete the vault file and its key; needs no unlocking."""


class RotationResult(Protocol):
    """What a rotation reports."""

    @property
    def entries(self) -> int:
        """How many entries were re-encrypted."""

    @property
    def key_backend(self) -> str:
        """The key backend after the rotation."""

    @property
    def previous_backend(self) -> str:
        """The key backend before it."""

    @property
    def ledger_moved(self) -> bool:
        """Whether the egress ledger got the same new key."""

    @property
    def rotated_at(self) -> datetime:
        """When the rotation happened."""

    @property
    def previous_rotated_at(self) -> datetime | None:
        """The rotation before this one."""


class DestroyResult(Protocol):
    """What a destruction reports."""

    @property
    def path(self) -> Path:
        """The deleted vault file."""

    @property
    def keyring_entry_removed(self) -> bool:
        """Whether the key was removed from the keyring."""

    @property
    def caveats(self) -> Sequence[str]:
        """What the destruction cannot promise, in words to print as they are."""


class KeyBackend(StrEnum):
    """Accepted values of ``rotate --key-backend``."""

    keyring = "keyring"
    passphrase = "passphrase"  # noqa: S105 - the name of a key backend
    kms = "kms"


def _current_passphrase() -> str:
    return str(typer.prompt("Current vault passphrase", hide_input=True, err=True))


def _admin(cli_ctx: CliContext) -> VaultAdmin:
    factory = load_backend("codekavach.privacy.vault_admin", "VaultAdmin", feature="mapping vault")
    admin: VaultAdmin = factory(cli_ctx.loaded.settings, passphrase=_current_passphrase)
    return admin


def _info(admin: VaultAdmin, state_dir: Path) -> VaultInfo:
    """The metadata, or an error that says what to do about a file that is not a vault."""
    try:
        return admin.info(state_dir)
    except Exception as error:
        if (refusal := _unfinished(error)) is not None:
            raise refusal from None
        if not _named(error, "VaultError"):
            raise
        raise InternalError(
            "the vault of this project cannot be read",
            code="vault_unreadable",
            hint=f"restore {state_dir / 'vault'} from a backup, or move it away to start a new one",
        ) from None


def _timestamp(value: datetime | None) -> str | None:
    if value is None:
        return None
    moment = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def key_backend_text(info: VaultInfo) -> str | None:
    """The key backend with the details that are safe to show (see the module docstring)."""
    backend = info.key_backend
    if backend is None:
        return None
    detail: str | None = None
    if backend == "keyring":
        service = getattr(info, "key_service", None)
        detail = f"service {service}" if isinstance(service, str) else None
    elif backend == "kms":
        provider = getattr(info, "kms_provider", None)
        detail = provider if isinstance(provider, str) else None
    elif backend == PASSPHRASE:
        kdf = getattr(info, "kdf", None)
        params = getattr(info, "kdf_params", None)
        costs = (
            [f"{name}={value}" for name, value in sorted(params.items()) if isinstance(value, int)]
            if isinstance(params, Mapping)
            else []
        )
        detail = ", ".join([kdf, *costs]) if isinstance(kdf, str) else None
    return f"{backend} ({detail})" if detail else backend


def entry_counts(counts: Mapping[str, int]) -> dict[str, int]:
    """The three counts under their fixed names; anything else the back end returned is dropped."""
    return {kind: int(counts.get(kind, 0)) for kind in ENTRY_KINDS}


def status_data(info: VaultInfo, entries: Mapping[str, int] | None) -> dict[str, Any]:
    """The JSON ``data`` of ``vault status``, built field by field."""
    exists = bool(info.exists)
    return {
        "exists": exists,
        "path": str(info.path) if exists and info.path is not None else None,
        "format_version": info.format_version if exists else None,
        "cipher": info.cipher if exists else None,
        "key_backend": key_backend_text(info) if exists else None,
        "created_at": _timestamp(info.created_at) if exists else None,
        "rotated_at": _timestamp(info.rotated_at) if exists else None,
        "size_bytes": info.size_bytes if exists else None,
        "entries": dict(entries) if exists and entries is not None else None,
    }


def _locked() -> PrivacyBlockError:
    return PrivacyBlockError(
        "the vault could not be unlocked",
        code="vault_locked",
        hint="check the keyring entry, the passphrase or the KMS permission",
    )


def _named(error: BaseException, *names: str) -> bool:
    """Whether ``error`` is one of ``names``; the CLI may not import the vault's error types."""
    return any(cls.__name__ in names for cls in type(error).__mro__)


def _unfinished(error: Exception) -> CliError | None:
    """The error of a vault that is in use or halfway through a change; ``None`` for others."""
    if _named(error, "ChangePendingError"):
        return _pending()
    return _busy() if _named(error, "VaultBusyError") else None


def _busy() -> UsageError:
    return UsageError(
        "the vault is in use",
        code="vault_in_use",
        hint="wait for the scan or server that has it open, or stop it",
    )


def _pending() -> InternalError:
    return InternalError(
        "a change of the vault was started and is not finished",
        code="vault_change_pending",
        hint="make the state directory writable and run codekavach vault status; it finishes "
        "the change",
    )


def unlock_counts(ctx: typer.Context, admin: VaultAdmin, state_dir: Path) -> dict[str, int]:
    """Entry counts of an unlocked vault.

    Raises:
        PrivacyBlockError: ``vault_locked`` when the vault cannot be unlocked, and, without a
            prompt, when it needs a passphrase that the settings do not name.
    """
    if admin.needs_passphrase(state_dir) and not is_interactive(ctx):
        raise _locked()
    try:
        return entry_counts(admin.counts(state_dir))
    except Exception:  # noqa: BLE001 - the reason is not shown; it may describe the key
        raise _locked() from None


def warn_permissions(out: Output, info: VaultInfo, state_dir: Path) -> None:
    """Warn when the vault file or the state directory is open to group or others (POSIX)."""
    if os.name == "nt":
        return
    for path in (info.path, state_dir):
        try:
            mode = path.stat().st_mode if path is not None else 0
        except OSError:
            continue
        if mode & _OTHERS:
            out.warn(
                "vault_permissions",
                f"{path} is accessible by group or others",
                hint="chmod go-rwx on the vault file and the state directory",
            )


def _render(data: Mapping[str, Any]) -> Any:
    def render(console: Console) -> None:
        if not data["exists"]:
            console.print(NO_VAULT, markup=False)
            return
        rows = [
            (key, "-" if data[key] is None else str(data[key])) for key in data if key != "entries"
        ]
        entries = data["entries"]
        if entries is not None:
            rows.append(("entries", ", ".join(f"{kind} {entries[kind]}" for kind in ENTRY_KINDS)))
        console.print(kv_table(None, rows))

    return render


@vault_app.command("status")
def status_command(
    ctx: typer.Context,
    target: Annotated[str, typer.Argument(help="Project directory.")] = ".",
    unlock: Annotated[
        bool, typer.Option("--unlock", help="Unlock the vault to count its entries.")
    ] = False,
) -> None:
    """Show metadata of the project's vault; nothing is unlocked without --unlock."""
    from codekavach.config.paths import resolve_state_dir  # noqa: PLC0415

    project = Path(target)
    if not project.is_dir():
        raise UsageError(f"project directory does not exist: {target}", code="target_not_found")
    cli_ctx = with_target(ctx, project)
    loaded = cli_ctx.loaded
    out = get_output(ctx)
    state_dir = resolve_state_dir(loaded.project_root, loaded.settings.project.state_dir)
    admin = _admin(cli_ctx)
    info = _info(admin, state_dir)
    entries = unlock_counts(ctx, admin, state_dir) if unlock and info.exists else None
    if info.exists:
        warn_permissions(out, info, state_dir)
        wanted = loaded.settings.privacy.vault.key_source
        if info.key_backend != wanted:
            out.warn(
                "vault_key_source_differs",
                f"the vault is under the key source {info.key_backend} and the configuration says "
                f"{wanted}, so a scan cannot open it",
                hint=f"set privacy.vault.key_source to {info.key_backend}, or move the key with "
                f"codekavach vault rotate --key-backend {wanted}",
            )
    data = status_data(info, entries)
    out.result(data, human=_render(data))


# vault rotate and vault destroy (E05-25)

LOCKED_ERRORS: Final = ("VaultLockedError", "VaultKeyError", "KeySourceUnavailable")
DESTROYED_LINE: Final = (
    "vault destroyed; results of past scans can no longer be mapped back to original names"
)
NOTHING_TO_DESTROY: Final = "nothing to destroy"


def running_scans(state_dir: Path, *, now: datetime, timeout_seconds: int) -> list[str]:
    """Scans of ``state_dir`` whose checkpoint says ``running`` and is younger than the timeout.

    An older ``running`` checkpoint was left by a process that died and does not block.
    """
    from codekavach.core.pipeline.resume import load_checkpoint  # noqa: PLC0415
    from codekavach.core.store.artefacts import list_scan_ids  # noqa: PLC0415
    from codekavach.core.store.layout import StateLayout  # noqa: PLC0415

    layout = StateLayout(state_dir)
    limit = now - timedelta(seconds=timeout_seconds)
    found = []
    for scan_id in list_scan_ids(layout):
        checkpoint = load_checkpoint(layout, scan_id)
        if (
            checkpoint is not None
            and checkpoint.status == "running"
            and checkpoint.updated_at >= limit
        ):
            found.append(scan_id)
    return found


def stored_scan_count(state_dir: Path) -> int:
    """How many scans have records below ``state_dir``."""
    from codekavach.core.store.artefacts import list_scan_ids  # noqa: PLC0415
    from codekavach.core.store.layout import StateLayout  # noqa: PLC0415

    return len(list_scan_ids(StateLayout(state_dir)))


def _refuse_during_scan(cli_ctx: CliContext, state_dir: Path) -> None:
    running = running_scans(
        state_dir,
        now=datetime.now(UTC),
        timeout_seconds=cli_ctx.settings.scan.timeout_seconds,
    )
    if running:
        raise UsageError(
            "a scan is running on this state directory",
            code="scan_in_progress",
            hint="wait for the scan to finish or cancel it",
        )


def _print_lines(console: Console, lines: Sequence[str]) -> None:
    for line in lines:
        console.print(line, markup=False, highlight=False, soft_wrap=True)


def _grouped(number: int) -> str:
    return f"{number:,}".replace(",", " ")


def consequence_lines(
    *,
    project: str,
    path: Path,
    size_bytes: int | None,
    entries: int | None,
    scans: int,
    protected: bool = False,
) -> list[str]:
    """What ``vault destroy`` says before it asks."""
    size = human_size(size_bytes) if size_bytes is not None else "unknown size"
    count = "unknown number of entries" if entries is None else f"{_grouped(entries)} entries"
    lines = [
        f"This deletes the mapping vault of project '{project}':",
        f"  {path.as_posix()} ({size}, {count}, referenced by {scans} stored scans)",
        "Without it, pseudonyms in stored LLM responses and ledger payloads cannot be mapped "
        "back to",
        "the original names. Reports that were already generated are not affected. "
        "This cannot be undone.",
    ]
    if protected:
        lines += [
            "Registered protected content is keyed by this vault: scans will send nothing until",
            "protected.json is deleted and the content is registered again.",
        ]
    return lines


def _open(ctx: typer.Context, target: str) -> tuple[CliContext, Path]:
    from codekavach.config.paths import resolve_state_dir  # noqa: PLC0415

    project = Path(target)
    if not project.is_dir():
        raise UsageError(f"project directory does not exist: {target}", code="target_not_found")
    cli_ctx = with_target(ctx, project)
    loaded = cli_ctx.loaded
    return cli_ctx, resolve_state_dir(loaded.project_root, loaded.settings.project.state_dir)


def _passphrase_from(reference: str) -> Callable[[], str]:
    """The passphrase behind a secret reference, read at once so a mistake is found first."""
    from codekavach.config.errors import ConfigError  # noqa: PLC0415
    from codekavach.config.keys import resolve_secret  # noqa: PLC0415

    try:
        value = resolve_secret(reference).get_secret_value()
    except ConfigError:  # the text is not repeated: it may be the passphrase itself
        raise UsageError(
            "--new-passphrase must be a secret reference that is set: env:NAME, file:PATH or "
            "keyring:NAME",
            code="new_passphrase_unavailable",
        ) from None
    if len(value) < MIN_PASSPHRASE:
        raise _weak()
    return lambda: value


def _weak() -> UsageError:
    return UsageError(
        f"a vault passphrase needs at least {MIN_PASSPHRASE} characters",
        code="passphrase_too_short",
    )


def _typed_passphrase() -> str:
    value = str(
        typer.prompt("New vault passphrase", hide_input=True, confirmation_prompt=True, err=True)
    )
    if len(value) < MIN_PASSPHRASE:
        raise _weak()
    return value


def next_steps(
    settings: "Settings", *, backend: str, new_passphrase: bool, reference: str | None
) -> list[str]:
    """What has to change in the configuration so that the next scan finds the new key."""
    current = settings.privacy.vault
    named = reference or "a secret reference to the new passphrase (env:, file: or keyring:)"
    steps = []
    if current.key_source != backend:
        steps.append(f"set privacy.vault.key_source to {backend}")
        if backend == PASSPHRASE:
            steps.append(f"set privacy.vault.passphrase to {named}")
    elif new_passphrase:
        steps.append(
            f"put the new passphrase where privacy.vault.passphrase looks for it "
            f"({current.passphrase}), or set privacy.vault.passphrase to {named}"
        )
    return steps


def _rotate_error(error: Exception, wanted: str) -> CliError:
    """What a failed rotation is called; the text of an unknown error is not shown."""
    if (refusal := _unfinished(error)) is not None:
        return refusal
    if _named(error, "SamePassphraseError"):
        return UsageError(
            "the new passphrase is the one in use; nothing was changed", code="passphrase_unchanged"
        )
    if _named(error, "LedgerLockedError"):
        return PrivacyBlockError(
            "the egress ledger beside the vault does not open with the key in use, so its key "
            "cannot be moved; nothing was changed",
            code="ledger_locked",
            hint="run codekavach privacy ledger verify; a ledger whose key is lost can be moved "
            "away, and the next scan starts a new one",
        )
    if _named(error, "NewKeyUnavailableError"):
        return PrivacyBlockError(
            f"the key source {wanted} supplies no key here; nothing was changed",
            code="new_key_unavailable",
            hint={
                "keyring": "run codekavach doctor --category secrets",
                "kms": "check privacy.vault.kms: endpoint, key_id, token and host_allowlist",
            }.get(wanted, "check the reference given with --new-passphrase"),
        )
    if _named(error, *LOCKED_ERRORS):
        return _locked()
    return InternalError(
        "the vault could not be re-encrypted; the previous vault is unchanged",
        code="vault_rotate_failed",
    )


@vault_app.command("rotate")
def rotate_command(
    ctx: typer.Context,
    target: Annotated[str, typer.Argument(help="Project directory.")] = ".",
    key_backend: Annotated[
        KeyBackend | None,
        typer.Option(
            "--key-backend", case_sensitive=False, help="Move the key to another backend."
        ),
    ] = None,
    new_passphrase: Annotated[
        str | None,
        typer.Option(
            "--new-passphrase",
            metavar="REFERENCE",
            help="Where the new passphrase is: env:NAME, file:PATH or keyring:NAME. Without it "
            "the passphrase is typed on the terminal.",
        ),
    ] = None,
) -> None:
    """Re-encrypt the vault under a new key. Refused while a scan is running."""
    cli_ctx, state_dir = _open(ctx, target)
    out = get_output(ctx)
    admin = _admin(cli_ctx)
    info = _info(admin, state_dir)
    if not info.exists:
        raise UsageError(
            "this project has no vault", code="vault_not_found", hint="a scan creates it"
        )
    _refuse_during_scan(cli_ctx, state_dir)
    wanted = key_backend.value if key_backend is not None else str(info.key_backend)
    if new_passphrase is not None and wanted != PASSPHRASE:
        raise UsageError(
            f"--new-passphrase does not go with the key source {wanted}",
            code="new_passphrase_unused",
            hint="add --key-backend passphrase",
        )
    typed = admin.needs_passphrase(state_dir) or (wanted == PASSPHRASE and new_passphrase is None)
    if typed and not is_interactive(ctx):
        raise UsageError(
            "a passphrase has to be typed on a terminal",
            code="passphrase_needs_terminal",
            hint="run the command on a terminal, or name the passphrases: privacy.vault.passphrase "
            "for the one in use, --new-passphrase for the new one",
        )
    ask = None
    if wanted == PASSPHRASE:
        ask = _passphrase_from(new_passphrase) if new_passphrase else _typed_passphrase
    try:
        result = admin.rotate(state_dir, new_backend=wanted, new_passphrase=ask)
    except (CliError, typer.Abort):
        raise
    except Exception as error:  # noqa: BLE001 - the text may describe the key; it is not shown
        raise _rotate_error(error, wanted) from None
    steps = next_steps(
        cli_ctx.loaded.settings,
        backend=str(result.key_backend),
        new_passphrase=ask is not None,
        reference=new_passphrase,
    )
    data = {
        "entries": int(result.entries),
        "key_backend": str(result.key_backend),
        "previous_key_backend": str(result.previous_backend),
        "ledger_key_moved": bool(result.ledger_moved),
        "rotated_at": _timestamp(result.rotated_at),
        "previous_rotated_at": _timestamp(result.previous_rotated_at),
        "next_steps": steps,
    }
    lines = [
        f"vault re-encrypted: {data['entries']} entries, key backend {data['key_backend']}, "
        f"rotated at {data['rotated_at']}"
    ]
    if data["ledger_key_moved"]:
        lines.append("the egress ledger opens with the same new key")
    lines += [f"before the next scan: {step}" for step in steps]
    out.result(data, human=lambda console: _print_lines(console, lines))


def _protected(state_dir: Path) -> bool:
    from codekavach.privacy.protect.match import store_path  # noqa: PLC0415
    from codekavach.privacy.protect.store import present  # noqa: PLC0415

    return present(store_path(state_dir))


@vault_app.command("destroy")
def destroy_command(
    ctx: typer.Context,
    target: Annotated[str, typer.Argument(help="Project directory.")] = ".",
    yes: Annotated[
        bool, typer.Option("--yes", help="Delete without asking for the project name.")
    ] = False,
) -> None:
    """Delete the vault; past scans can then no longer be mapped back. Refused during a scan."""
    cli_ctx, state_dir = _open(ctx, target)
    out = get_output(ctx)
    admin = _admin(cli_ctx)
    info = _info(admin, state_dir)
    if not info.exists:
        out.result(
            {"destroyed": False, "path": None, "keyring_entry_removed": False, "caveats": []},
            human=lambda console: console.print(NOTHING_TO_DESTROY, markup=False),
        )
        return
    _refuse_during_scan(cli_ctx, state_dir)
    loaded = cli_ctx.loaded
    project = loaded.settings.project.name or loaded.project_root.name
    lines = consequence_lines(
        project=project,
        path=info.path or state_dir,
        size_bytes=info.size_bytes,
        entries=info.entries,
        scans=stored_scan_count(state_dir),
        protected=_protected(state_dir),
    )
    _print_lines(get_err_console(), lines)
    if not confirm_typed(
        ctx, "Deleting the vault needs confirmation.", expected=project, assume_yes=yes
    ):
        raise UsageError(
            "vault destroy was not confirmed", code="not_confirmed", hint="re-run with --yes"
        )
    try:
        result = admin.destroy(state_dir)
    except Exception as error:  # noqa: BLE001 - the text is not shown
        if (refusal := _unfinished(error)) is not None:
            raise refusal from None
        raise InternalError("the vault could not be deleted", code="vault_destroy_failed") from None
    removed = bool(result.keyring_entry_removed)
    caveats = [str(line) for line in result.caveats]
    messages = [DESTROYED_LINE]
    if info.key_backend == "keyring":
        messages.append(f"keyring entry removed: {'yes' if removed else 'no'}")
    messages += caveats
    out.result(
        {
            "destroyed": True,
            "path": str(result.path),
            "keyring_entry_removed": removed,
            "caveats": caveats,
        },
        human=lambda shown: _print_lines(shown, messages),
    )
