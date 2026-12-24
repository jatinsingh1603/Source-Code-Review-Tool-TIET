"""The vendor command lines the ``cli-bridge`` provider can run, as data (E22-02, ADR-0019).

Owning epic: E22 (used by E03 to check a provider entry and by E12 to run it).

A bridge entry with ``options.client`` names one of ``CLIENTS``: a separately installed vendor
client that CodeKavach starts with a fixed set of switches, so that it does one thing, sending the
prompt on its standard input to ``base_url`` and printing the answer. A profile holds the
arguments, the variables and the configuration files of such a run. All of it is made from the
operator's settings; nothing here has access to a payload, so no code of the client can end up on a
command line.

What the switches do, for both clients: every tool, project file, plugin, hook, memory and session
file is off, and telemetry and update checks are off. They were checked against ``--help`` and
against the requests the clients really sent to a server on this machine: Claude Code 2.1.357 and
Codex 0.180.0. A client may still add text of its own to the request (Claude Code states its
working directory, which is an empty private one, the operating system and the date).

Every other bridge entry runs the operator's ``command`` as written, with ``{model}`` replaced.
"""

import json
import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from pathlib import PurePath
from types import MappingProxyType
from typing import Final

CLIENT_OPTION: Final = "client"  # ``options.client`` of a cli-bridge provider
MODEL_PLACEHOLDER: Final = "{model}"
CLAUDE_CODE: Final = "claude-code"
CODEX: Final = "codex"

# Fixed text for the client's instruction slot. The task itself is in the guarded prompt.
CLIENT_INSTRUCTIONS: Final = (
    "You are an application security reviewer without any tools. Follow the instructions in the "
    "message exactly and answer only with the JSON object they describe."
)

_ENV_NAME: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
# A model name is an argument of the child: no blank, no control character, no leading dash.
MODEL_NAME: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+\[\]-]{0,199}")
# Variables a bridge never receives, whoever asks: CodeKavach's own (provider keys, the vault
# passphrase, the server's secrets) and the tokens of the code host.
_FORBIDDEN_PREFIXES: Final = ("CODEKAVACH_", "BITBUCKET_", "ACTIONS_", "LD_", "DYLD_")
_FORBIDDEN_NAMES: Final = frozenset(
    {"GITHUB_TOKEN", "GH_TOKEN", "GH_ENTERPRISE_TOKEN", "GITHUB_ENTERPRISE_TOKEN"}
    | {"GITLAB_TOKEN", "CI_JOB_TOKEN", "CI_JOB_JWT", "CI_REGISTRY_PASSWORD"}
)
# Set by the runner for every child, so passing the operator's own would undo the isolation.
RUNNER_VARIABLES: Final = frozenset(
    {"PATH", "HOME", "TMPDIR", "TMP", "TEMP", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"}
    | {"XDG_DATA_HOME", "XDG_STATE_HOME", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY"}
)


@dataclass(frozen=True, slots=True)
class ClientRun:
    """What one run of a client needs besides the prompt; ``config_dir`` is private to the run."""

    base_url: str
    model: str
    config_dir: PurePath
    max_output_tokens: int
    effort: str | None = None


@dataclass(frozen=True, slots=True)
class CommandClient:
    """How a vendor client is started, and what it understands."""

    name: str
    title: str
    executable: str
    key_variable: str
    efforts: tuple[str, ...]
    limits_output: bool  # whether it takes an output limit
    arguments: Callable[[ClientRun], tuple[str, ...]] = dataclass_field(repr=False)
    environment: Callable[[ClientRun], Mapping[str, str]] = dataclass_field(repr=False)
    files: Callable[[ClientRun], Mapping[str, str]] = dataclass_field(repr=False)
    variables: frozenset[str] = frozenset()  # what ``environment`` sets


def _claude_arguments(run: ClientRun) -> tuple[str, ...]:
    effort = () if run.effort is None else ("--effort", run.effort)
    return (
        "-p",
        "--model", run.model,
        *effort,
        "--output-format", "json",
        "--tools", "",
        "--restricted",
        "--safe-mode",
        "--strict-mcp-config",
        "--setting-sources", "",
        "--disable-slash-commands",
        "--no-chrome",
        "--no-session-persistence",
        "--permission-prompts", "none",
        "--system-prompt", CLIENT_INSTRUCTIONS,
    )  # fmt: skip


def _claude_environment(run: ClientRun) -> Mapping[str, str]:
    return {
        "CLAUDE_CONFIG_DIR": str(run.config_dir),
        "ANTHROPIC_BASE_URL": run.base_url.rstrip("/"),
        "ANTHROPIC_MODEL": run.model,
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "CLAUDE_CODE_MAX_OUTPUT_TOKENS": str(run.max_output_tokens),
        # CodeKavach repeats a request itself: each one is guarded, ledgered and budgeted.
        "CLAUDE_CODE_MAX_RETRIES": "0",
    }


def _codex_arguments(run: ClientRun) -> tuple[str, ...]:
    del run  # the model and the endpoint are in the configuration file
    return (
        "exec",
        "--json",
        "--ephemeral",
        "--skip-git-repo-check",
        "--ignore-rules",
        "--color", "never",
        "-",
    )  # fmt: skip


def _codex_environment(run: ClientRun) -> Mapping[str, str]:
    return {"CODEX_HOME": str(run.config_dir)}


_CODEX_FEATURES_OFF: Final = (
    "shell_tool", "unified_exec", "view_image", "image_generation", "apps", "plugins", "hooks",
    "goals", "shell_snapshot", "send_message_to_user_async", "send_async_message", "fast_mode",
    "tool_suggest", "browser_use", "computer_use", "memories",
)  # fmt: skip


def _codex_files(run: ClientRun) -> Mapping[str, str]:
    text = json.dumps  # a JSON string is a TOML basic string
    effort = () if run.effort is None else (f"model_reasoning_effort = {text(run.effort)}",)
    lines = (
        f"model = {text(run.model)}",
        *effort,
        'model_provider = "codekavach"',
        f"instructions = {text(CLIENT_INSTRUCTIONS)}",
        'web_search = "disabled"',
        'sandbox_mode = "read-only"',
        'approval_policy = "never"',
        "project_doc_max_bytes = 0",
        "check_for_update_on_startup = false",
        "include_permissions_instructions = false",
        "include_apps_instructions = false",
        "include_environment_context = false",
        "include_collaboration_mode_instructions = false",
        "[analytics]",
        "enabled = false",
        "[feedback]",
        "enabled = false",
        "[history]",
        'persistence = "none"',
        "[features]",
        *(f"{name} = false" for name in _CODEX_FEATURES_OFF),
        "[model_providers.codekavach]",
        'name = "codekavach"',
        f"base_url = {text(run.base_url.rstrip('/'))}",
        'env_key = "CODEX_GATEWAY_API_KEY"',
        'wire_api = "responses"',
        "request_max_retries = 0",
        "stream_max_retries = 0",
        "[agents]",
        "enabled = false",
        "[skills]",
        "include_instructions = false",
        "[skills.bundled]",
        "enabled = false",
        "[tools]",
        "experimental_request_user_input = { enabled = false }",
        "update_plan = { enabled = false }",
    )
    return {"config.toml": "\n".join(lines) + "\n"}


CLIENTS: Final[Mapping[str, CommandClient]] = MappingProxyType(
    {
        CLAUDE_CODE: CommandClient(
            name=CLAUDE_CODE,
            title="Claude Code",
            executable="claude",
            key_variable="ANTHROPIC_AUTH_TOKEN",
            efforts=("low", "medium", "high", "xhigh", "max"),
            limits_output=True,
            arguments=_claude_arguments,
            environment=_claude_environment,
            files=lambda _run: {},
            variables=frozenset(
                {"CLAUDE_CONFIG_DIR", "ANTHROPIC_BASE_URL", "ANTHROPIC_MODEL"}
                | {"ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"}
                | {"CLAUDE_CODE_MAX_OUTPUT_TOKENS", "CLAUDE_CODE_MAX_RETRIES"}
            ),
        ),
        CODEX: CommandClient(
            name=CODEX,
            title="Codex CLI",
            executable="codex",
            key_variable="CODEX_GATEWAY_API_KEY",
            efforts=("minimal", "low", "medium", "high", "xhigh"),
            limits_output=False,
            arguments=_codex_arguments,
            environment=_codex_environment,
            files=_codex_files,
            variables=frozenset({"CODEX_HOME", "CODEX_GATEWAY_API_KEY"}),
        ),
    }
)


def variable_problem(name: str, client: CommandClient | None = None) -> str | None:
    """Why a bridge may not receive the variable ``name``, or ``None`` when it may."""
    upper = name.upper()
    if not _ENV_NAME.fullmatch(name):
        return "is not a variable name"
    if upper in _FORBIDDEN_NAMES or upper.startswith(_FORBIDDEN_PREFIXES):
        return "is never passed to a command"
    if upper in RUNNER_VARIABLES or (client is not None and upper in client.variables):
        return "is set by CodeKavach for every run"
    return None


def command_problem(command: list[str]) -> str | None:
    """Why ``command`` cannot be started safely, or ``None``: what is in it, not on the disk.

    The first element is an absolute path or a bare name for ``PATH``. A relative path would be
    looked up from wherever CodeKavach was started, which may be the code under review.
    """
    program = command[0]
    bare = os.sep not in program and "/" not in program and "\\" not in program
    if program.startswith("-") or not (bare or os.path.isabs(program)):  # noqa: PTH117 - a string
        return "must start with an absolute path or the bare name of a program on PATH"
    if any("\x00" in item for item in command):
        return "must not contain a NUL character"
    return None
