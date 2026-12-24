"""A local MCP server over stdio (newline-delimited JSON-RPC 2.0).

Owning epic: E35. Decision: ADR-0034.

Tools: ``scan``, ``list_findings``, ``get_finding`` and ``privacy_summary``. The server talks to a
coding assistant that may send what it reads to a model of its own, so an answer is a disclosure.
The server makes none itself: it relays, byte for byte, what ``codekavach findings --audience
assistant`` prints. That command applies ``integrations.mcp.assistant_tier`` and the privacy policy
and records each answer beside the egress ledger before it prints it; when it fails, the assistant
gets an error code and no data.

``scan`` runs the local CLI as a child process. The assistant may ask for a stricter privacy level
than the configured one and for the configured provider, never for a weaker level or another
provider; the usual consent gate of the CLI applies. The server starts, and answers, only when
``integrations.mcp.enabled`` is true. Run it with ``codekavach-mcp``; ``python -m`` would import
from the project the assistant works in.
"""

import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, TextIO

from codekavach import __version__
from codekavach.core.notices import L1_SENDS_TERMS
from codekavach.integrations.github.findings import SEVERITIES

if TYPE_CHECKING:
    from codekavach.config import Settings

PROTOCOL_VERSION: Final = "2024-11-05"
SERVER_INFO: Final = {"name": "codekavach", "version": __version__}
OLD_CODE_ENV: Final = "CODEKAVACH_MCP_INCLUDE_CODE"  # no longer read
ENABLED_ENV: Final = "CODEKAVACH_INTEGRATIONS__MCP__ENABLED"
WITHHELD: Final = (
    "What you read here may be sent to your model's provider, so details are withheld on purpose; "
    "ask the person to run the command given under 'open' to see them, and do not guess them."
)
_PATH: Final = {"type": "string", "description": "Project directory (default: current directory)."}

TOOLS: Final[list[dict[str, Any]]] = [
    {
        "name": "scan",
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
        "name": "list_findings",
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
    done = subprocess.run(
        [sys.executable, "-P", "-m", "codekavach", "--json", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=900,
        check=False,
    )
    try:
        envelope: dict[str, Any] = json.loads(done.stdout)
    except ValueError:
        raise ToolError(_failure("no_result")) from None
    if envelope.get("errors") and not envelope.get("data"):
        raise ToolError(_failure(str(envelope["errors"][0].get("code"))))
    return envelope


ERRORS: Final = {
    "scan_not_found": "no stored scan: run the scan tool first",
    "finding_not_found": "the latest scan has no finding with this id",
    "mcp_disabled": "the CodeKavach MCP server is switched off",
    "answer_not_recorded": "the answer could not be recorded beside the egress ledger, so it is "
    "not given; the person can run codekavach privacy ledger verify to see what is wrong",
    "policy_unreadable": "the privacy policy cannot be read, so nothing is told",
    "protected_content_unreadable": "the register of protected code cannot be read, so nothing is "
    "told; the person can run codekavach privacy protect check to see what is wrong",
}


def _failure(code: str) -> str:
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
    """The recorded answer of ``tool``, exactly as the CLI made it."""
    args = ["findings", project, "--audience", "assistant", "--tool", tool, *options]
    data = _cli(args, project).get("data")
    text = data.get("answer") if isinstance(data, dict) else None
    if not isinstance(text, str) or not data or not data.get("entry"):
        raise ToolError(_failure("answer_not_recorded"))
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
    "list_findings": tool_list_findings,
    "get_finding": tool_get_finding,
    "privacy_summary": tool_privacy_summary,
}


def handle(message: dict[str, Any]) -> dict[str, Any] | None:  # noqa: PLR0911 - one branch per method
    """Answer one JSON-RPC message; ``None`` for a notification."""
    method = message.get("method")
    ident = message.get("id")
    if ident is None:
        return None  # notifications/initialized and friends need no answer

    def ok(result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": ident, "result": result}

    def fail(code: int, text: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": ident, "error": {"code": code, "message": text}}

    if method == "initialize":
        return ok(
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            }
        )
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": TOOLS})
    if method == "tools/call":
        params = message.get("params") or {}
        handler = HANDLERS.get(str(params.get("name")))
        if handler is None:
            return fail(-32602, f"unknown tool {params.get('name')}")
        try:
            text, is_error = handler(params.get("arguments") or {}), False
        except ToolError as error:
            text, is_error = str(error), True
        return ok({"content": [{"type": "text", "text": text}], "isError": is_error})
    return fail(-32601, f"method not found: {method}")


def serve(stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
    """Read one JSON message per line until end of input."""
    for line in stdin:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
            reply = handle(message)
        except ValueError:
            reply = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "parse error"},
            }
        if reply is not None:
            stdout.write(json.dumps(reply) + "\n")
            stdout.flush()


USAGE: Final = """\
Usage: codekavach-mcp

Local MCP server for coding assistants (newline-delimited JSON-RPC 2.0 on stdin and stdout).
Start it from the assistant's MCP configuration, not by hand, for example:

  {"mcpServers": {"codekavach": {"command": "codekavach-mcp",
    "env": {"CODEKAVACH_INTEGRATIONS__MCP__ENABLED": "true"}}}}

It starts only when integrations.mcp.enabled is true, as set above or in the user configuration,
because the assistant may send what it reads to a model.

Tools: scan, list_findings, get_finding, privacy_summary. No source file is changed; a scan writes
to the state directory. No vault data (I3).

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
