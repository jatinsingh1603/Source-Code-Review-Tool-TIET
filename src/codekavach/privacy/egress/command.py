"""``CommandRunner``: the second way a guarded prompt leaves, through a program (ADR-0019).

Owning epic: E12 (used by the ``cli-bridge`` provider of E22).

Where ``Transport`` opens a connection, this module starts the operator's command and writes the
prompt to its standard input. It is reached through ``EgressSession`` only, so the guard has
scanned the bytes, a ticket was issued for them and the ledger holds a ``sent`` entry before the
program starts, and a follow-up entry once it has ended.

**What reaches the program.** The request body on standard input: the guarded prompt around a
``SanitisedPayload``. The command line, the variables and the configuration files are made from
the operator's settings by ``codekavach.config.command_clients`` before the body is looked at. No
part of the request is ever put into an argument, a variable or a file, because other users of the
machine can read command lines.

**How the program runs.**

* only while ``llm.allow_command_providers`` is on, checked here again;
* started from an argument list, without a shell, and found on ``PATH`` as an absolute path outside
  the project under review;
* in a new, empty, private directory that is deleted afterwards, with a private home, temporary
  and configuration directory, so that neither the project nor the operator's own files are where
  the program looks first;
* with a closed set of variables: ``PATH``, the locale, the time zone, the private directories, the
  proxy of ``privacy.egress.proxy_url``, what a vendor client needs, and the names in
  ``command_allow_env``. CodeKavach's own variables, and any that holds a secret of its vault or
  its integrations, are never among them;
* in a process group of its own, which is ended when ``llm.timeout_seconds`` have passed or the
  output is larger than ``MAX_RESPONSE_BYTES``, in every case after the answer, and when the user
  interrupts a scan a second time. A process that leaves the group is not reached, and none is when
  CodeKavach itself is killed.

**What it cannot do.** The program runs with the rights of the user. It can read what that user can
read and send whatever it likes to any host, and none of that passes the guard or shows in the
ledger. That is why the switch is off by default, why the provider is in the ``public`` tier
unless the operator writes another, and why the attestation says so.

Nothing the program prints is logged, and no exception carries it.
"""

import contextlib
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any, Final

from codekavach.config import Settings
from codekavach.config.command_clients import (
    MODEL_NAME,
    MODEL_PLACEHOLDER,
    ClientRun,
    variable_problem,
)
from codekavach.config.endpoints import endpoint_problem
from codekavach.config.models.llm import ProviderKind, ProviderSettings
from codekavach.config.validate import secret_variables
from codekavach.core.log import get_logger
from codekavach.core.models import TrustTier
from codekavach.core.pipeline.signals import before_hard_exit
from codekavach.privacy.egress.guard import EgressGuard
from codekavach.privacy.egress.models import EgressTicket
from codekavach.privacy.egress.transport import (
    MAX_RESPONSE_BYTES,
    OutboundRequest,
    OutboundResponse,
    Refusal,
    TransportError,
    TransportRefused,
    hash_in_body,
)

_log = get_logger(__name__)

SCHEME: Final = "cli"
# The status of a run that ended with an exit code other than 0. It is in no HTTP registry and is
# not transient: the same command with the same prompt would fail again.
COMMAND_FAILED_STATUS: Final = 599
EXIT_CODE_HEADER: Final = "x-codekavach-exit-code"
_PASSED: Final = ("LANG", "LC_ALL", "LC_CTYPE", "LANGUAGE", "TZ")
_PASSED_WINDOWS: Final = ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT")
_KILL_GRACE_SECONDS: Final = 2.0
_JOIN_SECONDS: Final = 5.0
_POLL_SECONDS: Final = 0.05
_SETTLE_SECONDS: Final = 1.0  # what is still in the pipe when the program ends is read in this time
_READ_BYTES: Final = 65_536


class CommandRefusal:
    """Why a command was not started; joins the reasons of ``transport.Refusal``."""

    SWITCHED_OFF: Final = "command_providers_not_allowed"
    NOT_FOUND: Final = "command_not_found"
    WORKSPACE: Final = "command_workspace_not_private"


def provider_url(provider: ProviderSettings) -> str:
    """``cli://<program>``: the name the ledger's request, the cache and the log know it by."""
    program = (provider.command or ["?"])[0]
    return f"{SCHEME}://{Path(program).name}"


@dataclass(frozen=True, slots=True, repr=False)
class _Start:
    """Everything a run needs, made from the settings alone."""

    arguments: tuple[str, ...]
    environment: Mapping[str, str]


def _inside(path: Path, roots: Sequence[Path]) -> bool:
    resolved = path.resolve(strict=False)
    return any(resolved.is_relative_to(root.resolve(strict=False)) for root in roots)


def _search_path(roots: Sequence[Path]) -> str:
    """``PATH`` without empty and relative entries and without any inside the project."""
    entries = os.environ.get("PATH", os.defpath).split(os.pathsep)
    absolute = [entry for entry in entries if entry and Path(entry).is_absolute()]
    return os.pathsep.join(entry for entry in absolute if not _inside(Path(entry), roots))


def find_program(program: str, roots: Sequence[Path] = ()) -> str | None:
    """The absolute path of ``program``, or ``None``; one inside the project does not count."""
    found = shutil.which(program, path=_search_path(roots) or os.devnull)
    if found is None or not Path(found).is_absolute() or _inside(Path(found), roots):
        return None
    return found


@contextmanager
def _workspace(roots: Sequence[Path]) -> Iterator[Path]:
    """A private directory (mode 0700) outside the project, deleted afterwards."""
    root = Path(tempfile.mkdtemp(prefix="codekavach-command-"))
    try:
        if _inside(root, roots):
            raise TransportRefused(CommandRefusal.WORKSPACE)
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


class CommandRunner:
    """Runs the command of a ``cli-bridge`` provider for one ticketed request."""

    def __init__(
        self,
        guard: EgressGuard,
        settings: Settings,
        *,
        lock: "threading.Lock | None" = None,
        project_root: Path | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._guard = guard
        self._settings = settings
        self._lock = lock if lock is not None else threading.Lock()
        self._roots = () if project_root is None else (project_root,)
        self._clock = clock

    # ------------------------------------------------------------------ checks

    def _provider(self, request: OutboundRequest, ticket: EgressTicket) -> ProviderSettings:
        provider = self._settings.llm.providers.get(ticket.provider)
        if provider is None or not provider.enabled or provider.kind is not ProviderKind.CLI_BRIDGE:
            raise TransportRefused(Refusal.PROVIDER)
        if not self._settings.llm.permits_command(provider):
            raise TransportRefused(CommandRefusal.SWITCHED_OFF)
        allowlist = self._settings.privacy.egress.provider_host_allowlist
        problem = endpoint_problem(provider, allowlist)
        if problem is not None:
            raise TransportRefused(problem.value)
        if request.method.upper() != "POST":
            raise TransportRefused(Refusal.METHOD)
        if request.url != provider_url(provider):
            raise TransportRefused(Refusal.URL)
        permitted = {"authorization"} if provider.command_client is not None else set()
        if {name.lower() for name in request.headers} - permitted:
            raise TransportRefused(Refusal.HEADER)
        return provider

    def _checked(
        self, request: OutboundRequest, ticket: EgressTicket, payload_text: str | None, model: str
    ) -> tuple[ProviderSettings, str]:
        """Every check that does not consume the ticket; the provider and the program's path."""
        provider = self._provider(request, ticket)
        if not MODEL_NAME.fullmatch(model):
            raise TransportRefused(Refusal.PROVIDER)
        if not hash_in_body(request.body, ticket, payload_text):
            raise TransportRefused(Refusal.BODY_HASH)
        program = find_program((provider.command or [""])[0], self._roots)
        if program is None:
            raise TransportRefused(CommandRefusal.NOT_FOUND)
        return provider, program

    def _redeem(self, ticket: EgressTicket) -> None:
        self._guard.redeem(
            ticket,
            payload_hash=ticket.payload_hash,
            provider=ticket.provider,
            level=ticket.level,
        )

    # ------------------------------------------------------------------ running

    def check(
        self,
        request: OutboundRequest,
        ticket: EgressTicket,
        *,
        model: str,
        payload_text: str | None = None,
    ) -> None:
        """What a dry run does: every check of ``send``, and the ticket is redeemed."""
        self._checked(request, ticket, payload_text, model)
        self._redeem(ticket)

    def send(
        self,
        request: OutboundRequest,
        ticket: EgressTicket,
        *,
        model: str,
        payload_text: str | None = None,
    ) -> OutboundResponse:
        """Run the command with the body of ``request`` on its standard input.

        The answer has status 200 for exit code 0 and ``COMMAND_FAILED_STATUS`` for any other, the
        standard output as its body and the exit code in ``EXIT_CODE_HEADER``.

        Raises:
            TransportRefused: the settings do not permit the run; the ticket is kept.
            EgressBlocked: the ticket is unknown, expired, consumed or altered; nothing was run.
            TransportError: ``timeout``, ``response_too_large`` or ``connect`` (it did not start).
        """
        with self._lock:
            provider, program = self._checked(request, ticket, payload_text, model)
            self._redeem(ticket)
        started = self._clock()
        with _workspace(self._roots) as workspace:
            start = self._start(provider, program, model, workspace, request.headers)
            code, output = self._run(start, workspace / "work", request.body)
        elapsed = (self._clock() - started) * 1000.0
        _log.info(
            "egress_command",
            provider=ticket.provider,
            program=Path(program).name,
            exit_code=code,
            bytes_out=len(request.body),
            bytes_in=len(output),
            elapsed_ms=round(elapsed),
            payload_hash_prefix=ticket.payload_hash[:12],
        )
        status = 200 if code == 0 else COMMAND_FAILED_STATUS
        return OutboundResponse(status, {EXIT_CODE_HEADER: str(code)}, output, elapsed)

    def _start(
        self,
        provider: ProviderSettings,
        program: str,
        model: str,
        workspace: Path,
        headers: Mapping[str, str],
    ) -> _Start:
        directories = {name: workspace / name for name in ("work", "home", "tmp", "config")}
        for directory in directories.values():
            directory.mkdir(mode=0o700)
        environment = self._base_environment(provider, directories)
        written = tuple(
            part.replace(MODEL_PLACEHOLDER, model) for part in (provider.command or [])[1:]
        )
        client = provider.command_client
        if client is None:
            return _Start((program, *written), environment)
        llm, options = self._settings.llm, provider.options
        effort = options.get("reasoning_effort", llm.reasoning_effort)
        run = ClientRun(
            base_url=str(provider.base_url),
            model=model,
            config_dir=directories["config"],
            max_output_tokens=int(options.get("max_output_tokens", llm.max_output_tokens)),
            effort=None if effort is None else str(effort),
        )
        for name, text in client.files(run).items():
            (directories["config"] / name).write_text(text, encoding="utf-8")
        environment.update(client.environment(run))
        bearer = {name.lower(): value for name, value in headers.items()}.get("authorization", "")
        environment[client.key_variable] = bearer.removeprefix("Bearer ")
        return _Start((program, *written, *client.arguments(run)), environment)

    def _base_environment(
        self, provider: ProviderSettings, directories: Mapping[str, Path]
    ) -> dict[str, str]:
        passed = _PASSED + (_PASSED_WINDOWS if sys.platform == "win32" else ())
        held = secret_variables(self._settings) if provider.command_allow_env else frozenset()
        allowed = [
            name
            for name in provider.command_allow_env
            if variable_problem(name, provider.command_client) is None and name.upper() not in held
        ]
        environment = {name: os.environ[name] for name in (*passed, *allowed) if name in os.environ}
        home, tmp = str(directories["home"]), str(directories["tmp"])
        environment |= {
            "PATH": _search_path(self._roots),
            "HOME": home,
            "TMPDIR": tmp,
            "TMP": tmp,
            "TEMP": tmp,
            "XDG_CONFIG_HOME": str(directories["config"]),
            "XDG_CACHE_HOME": tmp,
            "XDG_DATA_HOME": home,
            "XDG_STATE_HOME": home,
        }
        if sys.platform == "win32":
            environment["USERPROFILE"] = home
        proxy = self._settings.privacy.egress.proxy_url
        if proxy is not None and provider.effective_trust_tier is not TrustTier.LOCAL:
            environment |= {"HTTPS_PROXY": str(proxy), "HTTP_PROXY": str(proxy)}
        return environment

    def _run(self, start: _Start, cwd: Path, prompt: bytes) -> tuple[int, bytes]:
        """The exit code and the standard output of the program."""
        options: dict[str, Any] = (
            {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}
            if sys.platform == "win32"
            else {"start_new_session": True}
        )
        try:
            process = subprocess.Popen(
                list(start.arguments),
                cwd=str(cwd),
                env=dict(start.environment),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                shell=False,
                **options,
            )
        except OSError:
            raise TransportError("connect") from None
        with before_hard_exit(lambda: _abandon(process, cwd.parent)):
            return self._converse(process, prompt)

    def _converse(self, process: "subprocess.Popen[bytes]", prompt: bytes) -> tuple[int, bytes]:
        """Hand over the prompt and collect the output, within the time and output limits."""
        assert process.stdin is not None and process.stdout is not None  # noqa: S101 - pipes
        writer = threading.Thread(target=_write, args=(process.stdin, prompt), daemon=True)
        reader = _Reader(process.stdout)
        writer.start()
        reader.start()
        limit = float(self._settings.llm.timeout_seconds)
        deadline = time.monotonic() + limit
        try:
            finished = _wait(process, reader, deadline)
            if reader.too_large:
                raise TransportError("response_too_large")
            if not finished:
                raise TransportError("timeout")
            try:
                code = process.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                raise TransportError("timeout") from None
        finally:
            _end_group(process)
            for thread in (writer, reader):
                thread.join(timeout=_JOIN_SECONDS)
            with contextlib.suppress(OSError):
                process.stdout.close()
        return code, reader.output


def _wait(process: "subprocess.Popen[bytes]", reader: "_Reader", deadline: float) -> bool:
    """Whether the output ended in time.

    A helper that outlives the program can hold its output open; the program's own exit is what
    counts, so the group is then ended and what was printed is the answer.
    """
    while not reader.done.wait(timeout=_POLL_SECONDS):
        if process.poll() is not None and not reader.done.wait(timeout=_SETTLE_SECONDS):
            _end_group(process)
            return reader.done.wait(timeout=_JOIN_SECONDS)
        if time.monotonic() >= deadline:
            return reader.done.is_set()
    return True


def _write(stream: IO[bytes], prompt: bytes) -> None:
    with contextlib.suppress(OSError, ValueError):  # the program may end without reading it all
        try:
            stream.write(prompt)
        finally:
            stream.close()


class _Reader(threading.Thread):
    """Collects standard output up to the cap; ``done`` is set at its end or at the cap."""

    def __init__(self, stream: IO[bytes]) -> None:
        super().__init__(daemon=True)
        self._stream = stream
        self._chunks: list[bytes] = []
        self.done = threading.Event()
        self.too_large = False

    def run(self) -> None:
        size = 0
        try:
            while chunk := os.read(self._stream.fileno(), _READ_BYTES):
                size += len(chunk)
                if size > MAX_RESPONSE_BYTES:
                    self.too_large = True
                    return
                self._chunks.append(chunk)
        except (OSError, ValueError):
            return  # the pipe was closed under the reader after a timeout
        finally:
            self.done.set()

    @property
    def output(self) -> bytes:
        return b"".join(self._chunks)


def _end_group(process: "subprocess.Popen[bytes]") -> None:
    """End the program and everything it started; a helper it left behind must not live on."""
    if sys.platform == "win32":
        if process.poll() is None:
            process.kill()
    else:
        if process.poll() is None:
            _signal_group(process.pid, signal.SIGTERM)
            with contextlib.suppress(subprocess.TimeoutExpired):
                process.wait(timeout=_KILL_GRACE_SECONDS)
        _signal_group(process.pid, signal.SIGKILL)
    with contextlib.suppress(subprocess.TimeoutExpired):
        process.wait(timeout=_JOIN_SECONDS)


def _abandon(process: "subprocess.Popen[bytes]", workspace: Path) -> None:
    """End the group at once and delete its directory: CodeKavach itself is about to exit."""
    if sys.platform == "win32":
        process.kill()
    else:
        _signal_group(process.pid, signal.SIGKILL)
    shutil.rmtree(workspace, ignore_errors=True)


def _signal_group(pid: int, number: int) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pid, number)
