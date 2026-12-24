"""A local MCP server over stdio (newline-delimited JSON-RPC 2.0).

Owning epic: E35. Decisions: ADR-0034, ADR-0044.

Tools: ``scan``, ``scan_changes``, ``recheck_finding``, ``list_findings``, ``get_finding`` and
``privacy_summary``. The server talks to a coding assistant that may send what it reads to a model
of its own, so an answer is a disclosure. The server makes none itself: it relays, byte for byte,
what ``codekavach findings`` and ``codekavach hook`` print with ``--audience assistant``. These
commands apply ``integrations.mcp.assistant_tier`` and the privacy policy and record each answer
beside the egress ledger before they print it; when they fail, the assistant gets an error code and
no data.

The server speaks the protocol versions with the ``initialize`` handshake and the one after them,
where every request names its version. A request with that name is served by the new rules, any
other by the old ones, both in one process. Tool calls run one after the other beside the reader,
so a client can cancel one that runs.

``scan`` runs the local CLI as a child process. The assistant may ask for a stricter privacy level
than the configured one and for the configured provider, never for a weaker level or another
provider; the usual consent gate of the CLI applies. The server starts, and answers, only when
``integrations.mcp.enabled`` is true. Run it with ``codekavach-mcp``; ``python -m`` would import
from the project the assistant works in.
"""

import json
import os
import queue
import signal
import sys
import threading
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, TextIO

from codekavach import __version__
from codekavach.core.notices import L1_SENDS_TERMS
from codekavach.integrations.github.findings import SEVERITIES
from codekavach.integrations.mcp.calls import Call, CallCancelledError, run_child, running

if TYPE_CHECKING:
    from codekavach.config import Settings

# Versions with the initialize handshake, newest first, and those that name the version per request.
LEGACY_VERSIONS: Final = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
MODERN_VERSIONS: Final = ("2026-07-28",)
SUPPORTED_VERSIONS: Final = (*MODERN_VERSIONS, *LEGACY_VERSIONS)
META_VERSION: Final = "io.modelcontextprotocol/protocolVersion"
META_CAPABILITIES: Final = "io.modelcontextprotocol/clientCapabilities"
META_SERVER: Final = "io.modelcontextprotocol/serverInfo"
UNSUPPORTED_VERSION: Final = -32022
LIST_TTL_MS: Final = 3_600_000
CHILD_TIMEOUT_SECONDS: Final = 900
MAX_LISTED_FILES: Final = 200
SERVER_INFO: Final = {"name": "codekavach", "version": __version__}
OLD_CODE_ENV: Final = "CODEKAVACH_MCP_INCLUDE_CODE"  # no longer read
ENABLED_ENV: Final = "CODEKAVACH_INTEGRATIONS__MCP__ENABLED"
WITHHELD: Final = (
    "What you read here may be sent to your model's provider, so details are withheld on purpose; "
    "ask the person to run the command given under 'open' to see them, and do not guess them."
)
_PATH: Final = {"type": "string", "description": "Project directory (default: current directory)."}


def _hints(title: str, *, writes: bool) -> dict[str, Any]:
    """The annotations of a tool. ``writes``: it adds results to the state directory, no more."""
    return {
        "title": title,
        "readOnlyHint": not writes,
        "destructiveHint": False,
        "idempotentHint": not writes,
        "openWorldHint": False,
    }


TOOLS: Final[list[dict[str, Any]]] = [
    {
        "name": "scan",
        # With a provider named in the call it asks a hosted model.
        "annotations": {**_hints("Scan the project", writes=True), "openWorldHint": True},
        "description": (
            "Scan a project with CodeKavach and return the number of findings by severity."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": _PATH,
                "privacy_level": {
                    "type": "string",
                    "enum": ["L0", "L1", "L2", "L3", "L4"],
                    "description": L1_SENDS_TERMS,
                },
                "provider": {
                    "type": "string",
                    "description": (
                        "Id of the provider this installation is configured to use; any other is "
                        "refused. Omit it for deterministic analysis only."
                    ),
                },
            },
        },
    },
    {
        "name": "scan_changes",
        "annotations": _hints("Check what changed since the last commit", writes=True),
        "description": (
            "Check the uncommitted changes for new weaknesses, locally and without a model: call "
            "it after an edit. Returns only findings the change introduced or exposed. 'checked' "
            f"false means that nothing is known, not that the change is safe. {WITHHELD}"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": _PATH,
                "files": {
                    "type": "array",
                    "items": {"type": "string"},
                    "maxItems": MAX_LISTED_FILES,
                    "description": (
                        "Files that were edited, relative to the project; findings in other files "
                        "are counted only, unless the change exposed them. Default: all."
                    ),
                },
            },
        },
    },
    {
        "name": "recheck_finding",
        "annotations": _hints("Check one finding again", writes=True),
        "description": (
            "Say whether a finding is still reported after an edit, locally and without a model. "
            "'not_reported' means that no analyser reports it any more, 'not_checked' that "
            f"nothing is known. {WITHHELD}"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"path": _PATH, "id": {"type": "string"}},
            "required": ["id"],
        },
    },
    {
        "name": "list_findings",
        "annotations": _hints("List the findings", writes=False),
        "description": (
            "List the findings of the latest scan. File names, titles and names from the code are "
            f"left out unless the operator chose otherwise. {WITHHELD}"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": _PATH,
                "min_severity": {"type": "string", "enum": list(SEVERITIES)},
                "status": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200},
            },
        },
    },
    {
        "name": "get_finding",
        "annotations": _hints("Show one finding", writes=False),
        "description": (
            "One finding: weakness class, rule, lines and general advice. The description and the "
            "advice written about this code are left out unless the operator chose otherwise. "
            f"{WITHHELD}"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"path": _PATH, "id": {"type": "string"}},
            "required": ["id"],
        },
    },
    {
        "name": "privacy_summary",
        "annotations": _hints("What was sent to model providers", writes=False),
        "description": "What was sent to LLM providers: counts and ledger integrity, no content.",
        "inputSchema": {"type": "object", "properties": {"path": _PATH}},
    },
]


class ToolError(Exception):
    """A tool failed in a way the model should see."""


def _cli(args: list[str], cwd: str) -> dict[str, Any]:
    """The envelope of one CLI call; an error reaches the assistant as its code only.

    A message may name a file or quote the configuration, so none is passed on.
    """
    # -P: "python -m" would import from the working directory first, and that is the project under
    # review, so a file json.py in it would run here with the operator's rights.
    command = [sys.executable, "-P", "-m", "codekavach", "--json", *args]
    try:
        envelope: dict[str, Any] = json.loads(run_child(command, cwd, CHILD_TIMEOUT_SECONDS))
    except TimeoutError:
        raise ToolError(failure_text("time_limit")) from None
    except ValueError:
        raise ToolError(failure_text("no_result")) from None
    if envelope.get("errors") and not envelope.get("data"):
        raise ToolError(failure_text(str(envelope["errors"][0].get("code"))))
    return envelope


ERRORS: Final = {
    "scan_not_found": "no stored scan: run the scan tool first",
    "finding_not_found": "no finding with this id is known",
    "mcp_disabled": "coding assistants are told nothing: integrations.mcp.enabled is false",
    "config_invalid": "the configuration is invalid; the person can run codekavach config validate "
    "to see why",
    "time_limit": "it ran too long and was stopped; nothing is known",
    "path_outside_project": "a file lies outside the project; nothing was checked",
    "path_is_a_link": "a file is, or lies behind, a symbolic link; nothing was checked",
    "path_not_a_file": "a path is not a file; nothing was checked",
    "path_invalid": "a file name cannot be read; nothing was checked",
    "too_many_files": "too many files were given; nothing was checked",
    "event_too_large": "the hook event is too large; nothing was checked",
    "event_invalid": "the hook event cannot be read; nothing was checked",
    "event_unknown": "this hook event is not the one after an edit; nothing was checked",
    "answer_not_recorded": "the answer could not be recorded beside the egress ledger, so it is "
    "not given; the person can run codekavach privacy ledger verify to see what is wrong",
    "policy_unreadable": "the privacy policy cannot be read, so nothing is told",
    "protected_content_unreadable": "the register of protected code cannot be read, so nothing is "
    "told; the person can run codekavach privacy protect check to see what is wrong",
}


def failure_text(code: str) -> str:
    """What an assistant is told about a failure: its code, never the message."""
    return ERRORS.get(code) or (
        f"codekavach could not do this ({code}); the person can run it in a terminal to see why"
    )


def _settings(project: Path) -> "Settings":
    """The settings of ``project``; refuses when the operator did not switch the server on."""
    from codekavach.config import ConfigError, load_settings  # noqa: PLC0415

    try:
        settings = load_settings(target=project).settings
    except ConfigError:
        raise ToolError(
            "the configuration is invalid; the person can run codekavach config validate to see why"
        ) from None
    if not settings.integrations.mcp.enabled:
        raise ToolError(
            "the CodeKavach MCP server is switched off; the operator turns it on with "
            "integrations.mcp.enabled = true in the user configuration, or with "
            f"{ENABLED_ENV}=true in the server's environment"
        )
    return settings


def _project(arguments: dict[str, Any]) -> tuple[str, "Settings"]:
    path = Path(str(arguments.get("path") or ".")).resolve()
    if not path.is_dir():
        raise ToolError("path is not a directory")
    return str(path), _settings(path)


def _answer(project: str, tool: str, *options: str) -> str:
    """The recorded answer of ``tool`` about a stored scan, exactly as the CLI made it."""
    args = ["findings", project, "--audience", "assistant", "--tool", tool, *options]
    return _relayed(args, project)


def _relayed(args: list[str], project: str) -> str:
    data = _cli(args, project).get("data")
    text = data.get("answer") if isinstance(data, dict) else None
    if not isinstance(text, str) or not data or not data.get("entry"):
        raise ToolError(failure_text("answer_not_recorded"))
    return text


def _scan_options(arguments: dict[str, Any], settings: "Settings") -> list[str]:
    """The options of a scan, which may tighten what is configured and never loosen it."""
    from codekavach.core.models.enums import PrivacyLevel  # noqa: PLC0415

    options: list[str] = []
    if wanted := arguments.get("privacy_level"):
        floor = PrivacyLevel.strictest(settings.privacy.level, settings.privacy.min_level)
        try:
            level = PrivacyLevel(str(wanted))
        except ValueError:
            raise ToolError("privacy_level must be one of L0, L1, L2, L3, L4") from None
        if not level.at_least(floor):
            raise ToolError(
                f"privacy level {level.value} is weaker than the configured {floor.value}; only "
                "the operator can lower it"
            )
        options += ["--privacy-level", level.value]
    if not (provider := arguments.get("provider")):
        return [*options, "--no-llm"]
    try:
        configured = settings.llm.selected_provider()[0]
    except Exception:  # noqa: BLE001 - none is configured, or the review is off
        configured = None
    if str(provider) != configured:
        raise ToolError("only the provider this installation is configured to use may be asked for")
    return [*options, "--provider", str(provider)]


def tool_scan(arguments: dict[str, Any]) -> str:
    """Run a scan and return counts."""
    project, settings = _project(arguments)
    options = _scan_options(arguments, settings)
    data = _cli(["scan", project, "--fail-on", "critical", *options], project).get("data") or {}
    return _answer(project, "scan", "--scan", str(data.get("scan_id") or "latest"))


def tool_scan_changes(arguments: dict[str, Any]) -> str:
    """Check the uncommitted changes with the deterministic engines."""
    project, _ = _project(arguments)
    files = arguments.get("files") or []
    if not isinstance(files, list) or not all(isinstance(name, str) for name in files):
        raise ToolError("files must be a list of file names")
    if len(files) > MAX_LISTED_FILES:
        raise ToolError(f"files must name at most {MAX_LISTED_FILES} files")
    options = ["hook", "check", "--audience", "assistant", "--project", project]
    return _relayed([*options, "--", *files], project)


def tool_recheck_finding(arguments: dict[str, Any]) -> str:
    """Whether one finding is still reported."""
    project, _ = _project(arguments)
    wanted = str(arguments.get("id") or "")
    if not wanted:
        raise ToolError("id is missing")
    options = ["hook", "recheck", "--audience", "assistant", "--project", project]
    return _relayed([*options, "--", wanted], project)


def tool_list_findings(arguments: dict[str, Any]) -> str:
    """List findings, most severe first."""
    project, _ = _project(arguments)
    options = ["--min-severity", str(arguments.get("min_severity") or "info")]
    if status := arguments.get("status"):
        options += ["--status", str(status)]
    try:
        limit = int(arguments.get("limit") or 50)
    except (TypeError, ValueError):
        raise ToolError("limit must be a number from 1 to 200") from None
    return _answer(project, "list_findings", *options, "--limit", str(limit))


def tool_get_finding(arguments: dict[str, Any]) -> str:
    """One finding, in the detail the operator allows."""
    project, _ = _project(arguments)
    return _answer(project, "get_finding", "--id", str(arguments.get("id") or ""))


def tool_privacy_summary(arguments: dict[str, Any]) -> str:
    """Ledger counts and integrity; never payload text."""
    project, _ = _project(arguments)
    return _answer(project, "privacy_summary")


HANDLERS: Final[dict[str, Callable[[dict[str, Any]], str]]] = {
    "scan": tool_scan,
    "scan_changes": tool_scan_changes,
    "recheck_finding": tool_recheck_finding,
    "list_findings": tool_list_findings,
    "get_finding": tool_get_finding,
    "privacy_summary": tool_privacy_summary,
}


class _RequestError(Exception):
    """A request is answered with a JSON-RPC error."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.body = {"code": code, "message": message, **({} if data is None else {"data": data})}


def _params(message: Mapping[str, Any]) -> dict[str, Any]:
    params = message.get("params")
    if params is None:
        return {}
    if not isinstance(params, dict):
        raise _RequestError(-32602, "params must be an object")
    return params


def _is_modern(message: Mapping[str, Any]) -> bool:
    """Whether the request names its protocol version, or can only come from such a client.

    Raises:
        _RequestError: it does and the version is not served, or something it must say is missing.
    """
    meta = _params(message).get("_meta")
    named = meta.get(META_VERSION) if isinstance(meta, dict) else None
    if named is None or not isinstance(meta, dict):
        if message.get("method") == "server/discover":
            raise _RequestError(-32602, f"_meta must name {META_VERSION}")
        return False
    if named not in MODERN_VERSIONS:
        raise _RequestError(
            UNSUPPORTED_VERSION,
            "Unsupported protocol version",
            {"supported": list(SUPPORTED_VERSIONS), "requested": str(named)[:64]},
        )
    if not isinstance(meta.get(META_CAPABILITIES), dict):
        raise _RequestError(-32602, f"_meta must hold {META_CAPABILITIES}")
    return True


def _initialized(params: Mapping[str, Any]) -> dict[str, Any]:
    """The handshake: the version the client asked for, or the newest one that has a handshake."""
    wanted = params.get("protocolVersion")
    return {
        "protocolVersion": wanted if wanted in LEGACY_VERSIONS else LEGACY_VERSIONS[0],
        "capabilities": {"tools": {}},
        "serverInfo": SERVER_INFO,
    }


def _call_tool(params: Mapping[str, Any]) -> dict[str, Any]:
    name, arguments = params.get("name"), params.get("arguments")
    handler = HANDLERS.get(str(name))
    if handler is None:
        raise _RequestError(-32602, f"unknown tool {str(name)[:64]}")
    if arguments is not None and not isinstance(arguments, dict):
        raise _RequestError(-32602, "arguments must be an object")
    try:
        text, is_error = handler(arguments or {}), False
    except ToolError as error:
        text, is_error = str(error), True
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def _result(message: Mapping[str, Any]) -> dict[str, Any]:
    method = message.get("method")
    modern = _is_modern(message)
    if modern and method == "server/discover":
        result: dict[str, Any] = {
            "supportedVersions": list(SUPPORTED_VERSIONS),
            "capabilities": {"tools": {}},
            "_meta": {META_SERVER: SERVER_INFO},
        }
    elif method == "initialize" and not modern:
        result = _initialized(_params(message))
    elif method == "ping" and not modern:
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        result = _call_tool(_params(message))
    else:
        raise _RequestError(-32601, f"method not found: {str(method)[:64]}")
    if modern:
        result["resultType"] = "complete"
        if method != "tools/call":
            # The list is the same for every client and changes with the installed version only.
            result |= {"ttlMs": LIST_TTL_MS, "cacheScope": "public"}
    return result


def handle(message: Any) -> dict[str, Any] | None:
    """Answer one JSON-RPC message; ``None`` for a notification."""
    if not isinstance(message, dict):
        return _error(None, {"code": -32600, "message": "the message is not an object"})
    ident = message.get("id")
    if ident is None:
        return None  # notifications/initialized and friends need no answer
    try:
        return {"jsonrpc": "2.0", "id": ident, "result": _result(message)}
    except _RequestError as error:
        return _error(ident, error.body)


def _error(ident: Any, body: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": ident, "error": body}


class _Server:
    """Reads messages on the caller's thread and runs tool calls, in order, on another."""

    def __init__(self, stdout: TextIO) -> None:
        self._stdout = stdout
        self._write_lock = threading.Lock()
        self._lock = threading.Lock()
        self._open: dict[tuple[type, Any], Call] = {}
        self._waiting: queue.SimpleQueue[tuple[Any, Call] | None] = queue.SimpleQueue()
        self._worker = threading.Thread(target=self._work, name="codekavach-mcp", daemon=True)

    def run(self, stdin: TextIO) -> None:
        """Serve until the input ends and every call is answered."""
        self._worker.start()
        for line in stdin:
            if not line.strip():
                continue
            try:
                message = json.loads(line)
            except (ValueError, RecursionError):
                self._write(_error(None, {"code": -32700, "message": "parse error"}))
                continue
            self._take(message)
        self._waiting.put(None)
        self._worker.join()

    def cancel_all(self) -> None:
        """Stop what runs and what waits."""
        with self._lock:
            calls = list(self._open.values())
        for call in calls:
            call.cancel()

    def _take(self, message: Any) -> None:
        if isinstance(message, list) and message:  # a batch, which version 2025-03-26 has
            if any(isinstance(item, dict) and _is_call(item) for item in message):
                self._waiting.put((message, Call()))
            else:
                self._write_batch(message)
        elif isinstance(message, dict) and message.get("method") == "notifications/cancelled":
            self._cancel(message)
        elif isinstance(message, dict) and _is_call(message):
            call = Call()
            with self._lock:
                self._open[_key(message["id"])] = call
            self._waiting.put((message, call))
        else:
            self._write(handle(message))

    def _cancel(self, message: Mapping[str, Any]) -> None:
        params = message.get("params")
        wanted = params.get("requestId") if isinstance(params, dict) else None
        with self._lock:
            call = self._open.get(_key(wanted))
        if call is not None:  # else it is answered already, which the protocol allows for
            threading.Thread(target=call.cancel, name="codekavach-mcp-cancel", daemon=True).start()

    def _work(self) -> None:
        while (item := self._waiting.get()) is not None:
            message, call = item
            try:
                with running(call):
                    if isinstance(message, list):
                        self._write_batch(message)
                        continue
                    if call.cancelled:
                        continue
                    reply = self._guarded(message)
                if not call.cancelled:
                    self._write(reply)
            except CallCancelledError:
                continue
            finally:
                if isinstance(message, dict):
                    with self._lock:
                        self._open.pop(_key(message["id"]), None)

    @staticmethod
    def _guarded(message: Any) -> dict[str, Any] | None:
        """The answer to ``message``; a defect is answered without its text and stops nothing."""
        try:
            return handle(message)
        except CallCancelledError:
            raise
        except Exception:  # noqa: BLE001 - the text of an error may quote the project
            ident = message.get("id") if isinstance(message, dict) else None
            return _error(ident, {"code": -32603, "message": "internal error"})

    def _write_batch(self, messages: list[Any]) -> None:
        replies = [reply for item in messages if (reply := self._guarded(item)) is not None]
        if replies:
            self._write(replies)

    def _write(self, reply: Any) -> None:
        if reply is None:
            return
        with self._write_lock:
            self._stdout.write(json.dumps(reply) + "\n")
            self._stdout.flush()


def _is_call(message: Mapping[str, Any]) -> bool:
    return message.get("method") == "tools/call" and message.get("id") is not None


def _key(ident: Any) -> tuple[type, Any]:
    """An id as a key: 1 and "1" are two ids, and no other type is one."""
    return (type(ident), ident) if isinstance(ident, str | int | float) else (type(None), None)


def serve(stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
    """Read one JSON message per line until end of input and until every call is answered."""
    server = _Server(stdout)

    def stop(_number: int, _frame: object) -> None:
        server.cancel_all()
        raise SystemExit(0)

    if threading.current_thread() is threading.main_thread():
        before = signal.signal(signal.SIGTERM, stop)
        try:
            server.run(stdin)
        finally:
            signal.signal(signal.SIGTERM, before)
    else:
        server.run(stdin)


USAGE: Final = """\
Usage: codekavach-mcp

Local MCP server for coding assistants (newline-delimited JSON-RPC 2.0 on stdin and stdout).
Start it from the assistant's MCP configuration, not by hand, for example:

  {"mcpServers": {"codekavach": {"command": "codekavach-mcp",
    "env": {"CODEKAVACH_INTEGRATIONS__MCP__ENABLED": "true"}}}}

It starts only when integrations.mcp.enabled is true, as set above or in the user configuration,
because the assistant may send what it reads to a model.

Tools: scan, scan_changes, recheck_finding, list_findings, get_finding, privacy_summary. No source
file is changed; a scan writes to the state directory. No vault data (I3).

By default an answer holds no file name, no text about your code and no code. What more it may hold
is set in the user configuration: integrations.mcp.assistant_tier (public, private or local),
integrations.mcp.share_paths and integrations.mcp.share_code. Every answer is recorded beside the
egress ledger: codekavach privacy ledger show.
"""


def main(argv: list[str] | None = None) -> None:
    """Entry point ``codekavach-mcp``."""
    args = sys.argv[1:] if argv is None else argv
    if any(arg in {"-h", "--help"} for arg in args):
        sys.stdout.write(USAGE)
        return
    if any(arg in {"-V", "--version"} for arg in args):
        sys.stdout.write(f"codekavach-mcp {SERVER_INFO['version']}\n")
        return
    if args:
        sys.stderr.write(f"codekavach-mcp takes no arguments (got {args[0]!r}); see --help\n")
        raise SystemExit(2)
    try:
        _settings(Path.cwd())
    except ToolError as error:
        sys.stderr.write(f"codekavach-mcp: {error}\n")
        raise SystemExit(2) from None
    if os.environ.get(OLD_CODE_ENV):
        sys.stderr.write(
            f"codekavach-mcp: {OLD_CODE_ENV} is no longer read; set integrations.mcp.share_code "
            "with assistant_tier private or local\n"
        )
    if sys.stdin.isatty():
        # Typed in a terminal, the server would sit silently waiting for JSON-RPC.
        sys.stderr.write(
            "codekavach-mcp is waiting for an MCP client on stdin (Ctrl+D to stop); "
            "see codekavach-mcp --help\n"
        )
    serve()


if __name__ == "__main__":
    main()
