"""Check what changed since the last commit, with a time limit (E35, ADR-0044).

Owning epic: E35.

``run_check`` starts a child process that runs the deterministic stages over the project and
compares the result with ``HEAD`` (ADR-0030). The child is ``codekavach hook worker``: it switches
the review by a model off whatever the configuration says, stops when a provider is still selected,
and keeps its state in ``<state_dir>/hook``, so the last full scan stays the last scan of the
project. No vault is opened and nothing is prepared for a model.

Only a finished comparison is a result. A check that ran out of time, failed or left a stage out
raises :class:`NotCheckedError` or carries its gaps; no caller can read either as "clean".
"""

import contextlib
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

from codekavach.cli.errors import InternalError, UsageError
from codekavach.integrations.store import StoredScan

if TYPE_CHECKING:
    import typer

    from codekavach.config.loader import LoadedConfig

BASE: Final = "HEAD"
HOOK_DIR: Final = "hook"
KNOWN_FILE: Final = "known.json"
MAX_KNOWN: Final = 2000
MAX_CACHE_BYTES: Final = 256 * 1024 * 1024
MAX_FILES: Final = 1000
MAX_PATH: Final = 4096
STOP_GRACE_SECONDS: Final = 5.0
DEFAULT_TIMEOUT: Final = 60
MAX_TIMEOUT: Final = 3600
NEW: Final = frozenset({"introduced", "exposed", "unknown"})
OPEN: Final = frozenset({"open", "confirmed"})
_WORDS: Final = {
    "time_limit": "the time limit was reached",
    "worker_failed": "the check failed",
}


class NotCheckedError(InternalError):
    """The change was not checked, so nothing is known about it (exit 4)."""

    default_code = "not_checked"

    def __init__(self, reason: str) -> None:
        super().__init__(
            f"not checked: {_WORDS.get(reason, reason)}",
            code="not_checked",
            hint="run codekavach hook check with a longer --timeout, or codekavach scan . "
            "--no-llm to see what is wrong"
            if reason in _WORDS
            else None,
        )
        # What another program may be told: a text of this module, never a message with a path.
        self.public_reason = _WORDS.get(reason, _WORDS["worker_failed"])


@dataclass(frozen=True)
class Check:
    """A finished comparison of the working tree with the last commit."""

    scan: StoredScan
    read: frozenset[str]
    files: tuple[str, ...]
    seconds: float

    @property
    def new(self) -> tuple[Mapping[str, Any], ...]:
        """Open findings the change introduced or exposed, the most severe first."""
        from codekavach.cli.assistant import SEVERITIES  # noqa: PLC0415

        found = [f for f in self.scan.findings if f.get("change") in NEW and f["status"] in OPEN]
        return tuple(sorted(found, key=lambda f: -SEVERITIES.index(f["severity"])))

    @property
    def reported(self) -> tuple[Mapping[str, Any], ...]:
        """Those of :attr:`new` in the files asked for, and those exposed anywhere."""
        if not self.files:
            return self.new
        return tuple(
            f for f in self.new if f["change"] == "exposed" or not places(f).isdisjoint(self.files)
        )

    @property
    def elsewhere(self) -> int:
        """New findings in files that were not asked for."""
        return len(self.new) - len(self.reported)

    @property
    def older(self) -> int:
        """Open findings the last commit has too."""
        return sum(
            f.get("change") == "existing" and f["status"] in OPEN for f in self.scan.findings
        )

    @property
    def compared(self) -> bool:
        """Whether there was a commit to compare with."""
        return all(f.get("change") != "unknown" for f in self.scan.findings)

    def not_read(self, root: Path) -> tuple[str, ...]:
        """Files asked for that exist and that no analyser looked at."""
        return tuple(f for f in self.files if f not in self.read and (root / f).exists())


def places(finding: Mapping[str, Any]) -> frozenset[str]:
    """Every file a finding names: where it is and where its data comes from."""
    from codekavach.privacy.assistant_view import paths_of  # noqa: PLC0415

    return frozenset(paths_of(finding))


def _refused(code: str, message: str) -> UsageError:
    return UsageError(message, code=code, hint="nothing was checked")


def inside(root: Path, name: str, start: Path) -> str:
    """``name`` relative to the project ``root``; relative names start at ``start``.

    The name may come from another program, so it is refused unless it is a plain file of the
    project, or the place of one that is gone: outside the project, through a symbolic link, a
    directory, too long.

    Raises:
        UsageError: the name is refused; the message does not repeat it.
    """
    if not name or len(name) > MAX_PATH or any(ord(char) < 32 for char in name):
        raise _refused("path_invalid", "a file name is empty, too long or has control characters")
    try:
        given = Path(os.path.normpath(start / name))
        real = root.resolve()
        above = [parent for parent in (given, *given.parents) if parent.resolve() == real]
        if not above:
            raise _refused("path_outside_project", "a file lies outside the project")
        relative = given.relative_to(above[-1])
        current = above[-1]
        for part in relative.parts:
            current /= part
            if current.is_symlink():
                raise _refused("path_is_a_link", "a file is, or lies behind, a symbolic link")
        if current.exists() and not current.is_file():
            raise _refused("path_not_a_file", "a path is not a file")
        if not current.resolve().is_relative_to(real):
            raise _refused("path_outside_project", "a file lies outside the project")
    except (OSError, ValueError, RuntimeError):
        raise _refused("path_invalid", "a file name cannot be read") from None
    return relative.as_posix()


def files_of(root: Path, names: Iterable[str], start: Path) -> tuple[str, ...]:
    """The project's files with these names, each once.

    Raises:
        UsageError: one of them is refused, or there are too many.
    """
    wanted = list(names)
    if len(wanted) > MAX_FILES:
        raise _refused("too_many_files", f"more than {MAX_FILES} files were given")
    return tuple(dict.fromkeys(inside(root, name, start) for name in wanted))


def _global_options(ctx: "typer.Context") -> list[str]:
    """The options that chose the configuration, for the child; the others do not reach it."""
    from codekavach.cli.options import globals_of  # noqa: PLC0415

    given = globals_of(ctx)
    options: list[str] = []
    if given.get("config"):
        options += ["--config", str(Path(given["config"]).absolute())]
    if given.get("profile"):
        options += ["--profile", str(given["profile"])]
    for value in given.get("set_values") or ():
        options += ["--set", str(value)]
    if given.get("no_user_config"):
        options.append("--no-user-config")
    if given.get("trust_project_config"):
        options.append("--trust-project-config")
    return options


def _stop(process: "subprocess.Popen[bytes]") -> None:
    """End the child: its input closes, which cancels its scan, and after a grace it is killed."""
    if process.stdin is not None:
        with contextlib.suppress(OSError):
            process.stdin.close()
    try:
        process.wait(timeout=STOP_GRACE_SECONDS)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def _run_child(command: Sequence[str], cwd: Path, output: Path, seconds: float) -> None:
    """Run ``command`` until it ends or its time is up; it writes its result to ``output``."""
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as sink:
        process = subprocess.Popen(
            command, cwd=cwd, stdin=subprocess.PIPE, stdout=sink, stderr=subprocess.DEVNULL
        )
        try:
            process.wait(timeout=max(seconds, 0.0))
        except subprocess.TimeoutExpired:
            raise NotCheckedError("time_limit") from None
        finally:
            _stop(process)


def _read_result(output: Path) -> dict[str, Any]:
    try:
        envelope = json.loads(output.read_bytes())
    except (OSError, ValueError):
        raise NotCheckedError("worker_failed") from None
    data = envelope.get("data") if isinstance(envelope, dict) else None
    if isinstance(data, dict) and data.get("finished") is True:
        return data
    errors = (envelope.get("errors") if isinstance(envelope, dict) else None) or [{}]
    said = errors[0].get("message")
    raise NotCheckedError(str(said) if said else "worker_failed")


def _stored(data: Mapping[str, Any]) -> StoredScan:
    values = {field.name: data[field.name] for field in fields(StoredScan)}
    values["state_dir"] = Path(values["state_dir"])
    values["failed_stages"] = tuple(values["failed_stages"])
    return StoredScan(**values)


def _sweep(directory: Path) -> None:
    """Remove what a check left behind that was killed with its parent; the caller has the lock."""
    for file in directory.glob("scan_*.json"):
        file.unlink(missing_ok=True)
    for left in (directory / "scans").glob("scan_*"):
        shutil.rmtree(left, ignore_errors=True)


def run_check(
    ctx: "typer.Context", loaded: "LoadedConfig", root: Path, files: tuple[str, ...], timeout: float
) -> Check:
    """Compare the working tree of ``root`` with its last commit.

    Raises:
        NotCheckedError: the time limit was reached, the wait for another check included, or the
            comparison failed.
    """
    from codekavach.config.paths import resolve_state_dir  # noqa: PLC0415
    from codekavach.core.models.ids import new_scan_id  # noqa: PLC0415
    from codekavach.core.store.admin import CacheAdmin  # noqa: PLC0415
    from codekavach.core.store.layout import StateLayout  # noqa: PLC0415
    from codekavach.privacy.egress.ledger import FileLock, LedgerError  # noqa: PLC0415

    started = time.monotonic()
    main = StateLayout(resolve_state_dir(root, loaded.settings.project.state_dir)).ensure()
    layout = StateLayout(main.root / HOOK_DIR).ensure()
    scan_id = new_scan_id()
    output = layout.root / f"{scan_id}.json"
    command = [
        *(sys.executable, "-P", "-m", "codekavach", "--json", *_global_options(ctx)),
        *("hook", "worker", str(root), "--scan-id", scan_id, "--state", str(layout.root)),
    ]
    try:
        with FileLock(layout.root / "check.lock", timeout=timeout):
            _sweep(layout.root)
            try:
                left = timeout - (time.monotonic() - started)
                _run_child(command, root, output, left)
                data = _read_result(output)
            finally:
                output.unlink(missing_ok=True)
                shutil.rmtree(layout.root / "scans" / scan_id, ignore_errors=True)
            with contextlib.suppress(OSError):
                CacheAdmin(layout).prune(MAX_CACHE_BYTES, 1)
    except LedgerError:  # another check holds the lock
        raise NotCheckedError("time_limit") from None
    check = Check(
        scan=_stored(data["scan"]),
        read=frozenset(data["files"]),
        files=files,
        seconds=round(time.monotonic() - started, 1),
    )
    remember(layout.root, check.new)
    return check


# --- the findings earlier checks named, so that recheck finds them again ------------------------


def _known(directory: Path) -> dict[str, dict[str, Any]]:
    try:
        held = json.loads((directory / KNOWN_FILE).read_bytes())
    except (OSError, ValueError):
        return {}
    return held if isinstance(held, dict) else {}


def remember(directory: Path, findings: Sequence[Mapping[str, Any]]) -> None:
    """Keep what tells these findings apart; the ids of a check are gone with its records."""
    from codekavach.core.store.layout import atomic_write_bytes  # noqa: PLC0415

    if not findings:
        return
    held = _known(directory)
    held |= {str(f["id"]): _identity(f) for f in findings}
    newest = dict(list(held.items())[-MAX_KNOWN:])
    atomic_write_bytes(directory / KNOWN_FILE, json.dumps(newest).encode("utf-8"))


def _identity(finding: Mapping[str, Any]) -> dict[str, Any]:
    names = ("id", "severity", "fingerprint", "earlier_fingerprints", "cwe", "locations", "kind")
    kept = {name: finding.get(name) for name in names}
    return {**kept, "origin": (finding.get("provenance") or {}).get("origin")}


def known_finding(loaded: "LoadedConfig", root: Path, wanted: str) -> Mapping[str, Any]:
    """The finding ``wanted`` of an earlier check or of the last scan.

    Raises:
        UsageError: neither names it.
    """
    from codekavach.cli.assistant import find  # noqa: PLC0415
    from codekavach.config.paths import resolve_state_dir  # noqa: PLC0415
    from codekavach.integrations.store import ScanNotFoundError, load_scan  # noqa: PLC0415

    state_dir = resolve_state_dir(root, loaded.settings.project.state_dir)
    held = _known(state_dir / HOOK_DIR)
    for item in reversed(held.values()):
        if wanted in {item.get("id"), item.get("fingerprint")}:
            return item
    try:
        stored = load_scan(root, loaded.settings)
    except ScanNotFoundError:
        raise UsageError(
            "no check and no stored scan has a finding with this id", code="finding_not_found"
        ) from None
    return _identity(find(stored.findings, wanted))


@dataclass(frozen=True)
class Recheck:
    """What became of one finding after an edit."""

    result: str  # still_reported, changed, not_reported or not_checked
    reason: str
    now: tuple[Mapping[str, Any], ...] = ()


def _same_place(before: Mapping[str, Any], after: Mapping[str, Any]) -> bool:
    old, new = before["locations"][0], after["locations"][0]
    symbols = {old.get("symbol"), new.get("symbol")}
    return (
        old["path"] == new["path"]
        and (len(symbols) == 1 or None in symbols)
        and not set(before.get("cwe") or ()).isdisjoint(after.get("cwe") or ())
    )


def compare(before: Mapping[str, Any], check: Check, root: Path) -> Recheck:
    """Whether ``check`` still reports the finding ``before``.

    "Not reported" needs a check that would have found it: a finding of a model, a stage that did
    not finish and a file no analyser reads any more all give "not checked".
    """
    prints = {before["fingerprint"], *(before.get("earlier_fingerprints") or ())}
    path = before["locations"][0]["path"]
    same = tuple(
        f
        for f in check.scan.findings
        if f["fingerprint"] in prints and f["locations"][0]["path"] == path
    )
    if same:
        return Recheck("still_reported", "the same statement is still reported", same[:1])
    changed = tuple(f for f in check.new if _same_place(before, f))
    if changed:
        return Recheck(
            "changed",
            "the statement changed and the same weakness is reported at its place",
            changed,
        )
    if before.get("origin") != "deterministic":
        return Recheck("not_checked", "a model found it, and this check asks no model")
    if check.scan.failed_stages:
        return Recheck("not_checked", "part of the check did not finish")
    if path not in check.read and (root / path).exists():
        return Recheck("not_checked", "its file is no longer read by the analysers")
    return Recheck("not_reported", "no analyser reports it any more")


# --- the child -----------------------------------------------------------------------------------


def _cancel_when_the_parent_is_gone(finished: threading.Event) -> None:
    """Cancel the scan when standard input ends: the parent stopped waiting, or died."""

    def watch() -> None:
        with contextlib.suppress(OSError, ValueError):
            sys.stdin.buffer.read()
        if not finished.is_set():
            signal.raise_signal(signal.SIGTERM)

    threading.Thread(target=watch, name="codekavach-hook-parent", daemon=True).start()


def run_worker(ctx: "typer.Context", root: Path, scan_id: str, state: Path) -> dict[str, Any]:
    """Run the deterministic stages and return the findings with the files that were read."""
    from codekavach.cli.context import with_overrides, with_target  # noqa: PLC0415
    from codekavach.cli.scan import resolve_provider, to_cli_result  # noqa: PLC0415
    from codekavach.config.errors import ConfigError  # noqa: PLC0415
    from codekavach.config.overrides import (  # noqa: PLC0415
        combine,
        overrides_from_flags,
        parse_set_options,
    )
    from codekavach.core.pipeline.keys import FILES  # noqa: PLC0415
    from codekavach.core.pipeline.runner import run_scan  # noqa: PLC0415
    from codekavach.core.pipeline.salt import ScanSalt  # noqa: PLC0415
    from codekavach.core.store.artefacts import OnDiskArtefactStore  # noqa: PLC0415
    from codekavach.core.store.layout import StateLayout  # noqa: PLC0415
    from codekavach.ingest.models import SourceFile  # noqa: PLC0415
    from codekavach.integrations.store import stored_scan  # noqa: PLC0415

    finished = threading.Event()
    with_target(ctx, root, BASE)
    cli_ctx = with_overrides(
        ctx,
        combine(
            overrides_from_flags(no_llm=True, offline=True),
            parse_set_options([f"project.state_dir={json.dumps(str(state))}"]),
        ),
    )
    try:
        provider = resolve_provider(cli_ctx)
    except ConfigError as error:
        raise UsageError(str(error), code="config_invalid") from None
    if provider.id is not None:
        raise InternalError("a model provider is still selected", code="provider_not_off")
    _cancel_when_the_parent_is_gone(finished)
    try:
        outcome = run_scan(
            cli_ctx.loaded,
            str(root),
            salt=ScanSalt.generate(),
            persist=False,
            skip=("report",),
            scan_id=scan_id,
            handle_sigint=True,
            ingest_options={"diff_since": BASE},
        )
    finally:
        finished.set()
    result = to_cli_result(outcome)
    if result.status not in {"completed", "completed_with_errors"}:
        raise InternalError(f"the check ended as {result.status}", code="scan_failed")
    store = OnDiskArtefactStore.open_existing(StateLayout(outcome.state_dir), scan_id)
    read = [file.path for file in store.get_list(FILES, SourceFile)] if store.has(FILES) else []
    scan = stored_scan(
        outcome.scan,
        result.findings,
        Path(outcome.state_dir),
        root,
        directory=None,
        paths_from=root,
    )
    return {"finished": True, "scan": {**asdict(scan), "state_dir": str(state)}, "files": read}


__all__ = [
    "Check",
    "NotCheckedError",
    "Recheck",
    "compare",
    "files_of",
    "known_finding",
    "run_check",
    "run_worker",
]
