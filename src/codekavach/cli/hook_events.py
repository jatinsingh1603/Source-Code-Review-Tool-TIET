"""The hook formats of coding assistants: the event they send, the reply they read (E35).

Owning epic: E35. Decision: ADR-0044.

Each format follows the vendor's own documentation, named in :data:`FORMATS`. An event comes from
another program and is untrusted: it is read up to a size limit, only the names of the edited files
are taken from it, and those go through ``hook_check.inside``. Every other field, the working
directory included, is ignored.

``configuration`` prints what a person puts into the settings of the other tool. This program never
writes there.
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, BinaryIO, Final

from codekavach.cli.errors import UsageError

MAX_EVENT_BYTES: Final = 4 * 1024 * 1024
MAX_REPLY_BYTES: Final = 9_000  # GitHub Copilot cuts additional context at 10 KB
HOOK_TIMEOUT: Final = 90  # what the assistant waits; more than the check allows itself
PATH_KEYS: Final = ("file_path", "path", "notebook_path", "filePath")


class Assistant(StrEnum):
    """A coding assistant whose hook events are understood."""

    claude_code = "claude-code"
    cursor = "cursor"
    copilot = "copilot"


class Target(StrEnum):
    """What ``hook print`` prints a configuration for."""

    claude_code = "claude-code"
    cursor = "cursor"
    copilot = "copilot"
    git = "git"


@dataclass(frozen=True)
class Format:
    """One assistant's names for the event after an edit."""

    documentation: str
    file: str
    event: str
    tool_input: tuple[str, ...]


FORMATS: Final[Mapping[Assistant, Format]] = {
    Assistant.claude_code: Format(
        documentation="https://code.claude.com/docs/en/hooks",
        file=".claude/settings.json",
        event="PostToolUse",
        tool_input=("tool_input",),
    ),
    Assistant.cursor: Format(
        documentation="https://cursor.com/docs/hooks",
        file=".cursor/hooks.json",
        event="postToolUse",
        tool_input=("tool_input",),
    ),
    Assistant.copilot: Format(
        documentation="https://docs.github.com/en/copilot/reference/hooks-configuration",
        file=".github/hooks/codekavach.json",
        event="postToolUse",
        tool_input=("toolArgs", "tool_input"),
    ),
}


def _refused(code: str, message: str) -> UsageError:
    return UsageError(message, code=code, hint="nothing was checked")


def _mapping(text: str | bytes) -> dict[str, Any]:
    try:
        value = json.loads(text)
    except (ValueError, RecursionError):
        raise _refused("event_invalid", "the hook event is not JSON") from None
    if not isinstance(value, dict):
        raise _refused("event_invalid", "the hook event is not a JSON object")
    return value


def read_event(source: BinaryIO, assistant: Assistant) -> tuple[str, ...]:
    """The files the event says were edited; none when it names none.

    Raises:
        UsageError: the event is too large, no JSON object, or another event than the one after an
            edit. The message repeats nothing of it.
    """
    raw = source.read(MAX_EVENT_BYTES + 1)
    if len(raw) > MAX_EVENT_BYTES:
        raise _refused("event_too_large", f"the hook event is larger than {MAX_EVENT_BYTES} bytes")
    event = _mapping(raw)
    known = FORMATS[assistant]
    name = event.get("hook_event_name")
    # Copilot names the event only in one of its two forms.
    if not (name is None and assistant is Assistant.copilot) and (
        not isinstance(name, str) or name.lower() != known.event.lower()
    ):
        raise _refused("event_unknown", f"the hook event is not {known.event}")
    given = next((event[key] for key in known.tool_input if event.get(key) is not None), None)
    if isinstance(given, str):  # Copilot sends the arguments as JSON in a string
        given = _mapping(given)
    if given is None:
        return ()
    if not isinstance(given, dict):
        raise _refused("event_invalid", "the hook event has no tool input that can be read")
    named = [given[key] for key in PATH_KEYS if given.get(key) is not None]
    if any(not isinstance(item, str) for item in named):
        raise _refused("event_invalid", "the hook event names a file by something else than text")
    return tuple(dict.fromkeys(named))


def reply(assistant: Assistant, answer: str, *, block: bool) -> str:
    """What the assistant's hook reads on standard output: ``answer``, unchanged, in its form.

    ``block`` asks Claude Code to act on the answer before it goes on. The edit itself is done, so
    no format can undo it; the others take the answer as context only.
    """
    if assistant is Assistant.cursor:
        said: dict[str, Any] = {"additional_context": answer}
    elif assistant is Assistant.copilot:
        said = {"additionalContext": answer}
    elif block:
        said = {"decision": "block", "reason": answer}
    else:
        said = {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": answer}}
    return json.dumps(said)


SWITCH_NOTE: Final = (
    "The assistant is told nothing until integrations.mcp.enabled = true stands in your user "
    "configuration; integrations.mcp.assistant_tier says how much it may read."
)
SHELL_HOOK: Final = """\
#!/bin/sh
# Checks the working tree against the last commit; codekavach hook check --help
exec codekavach hook check
"""


@dataclass(frozen=True)
class Configuration:
    """The text for another tool's settings, and where it goes."""

    file: str
    content: str
    notes: tuple[str, ...]
    documentation: str


def _json(value: Mapping[str, Any]) -> str:
    return json.dumps(value, indent=2) + "\n"


def configuration(target: Target) -> Configuration:
    """What a person puts into the settings of ``target``."""
    if target is Target.git:
        return Configuration(
            file=".git/hooks/pre-commit",
            content=SHELL_HOOK,
            notes=(
                "Make the file executable: chmod +x .git/hooks/pre-commit",
                "It checks the files as they are on disk, also what is not staged.",
                "With pre-commit (https://pre-commit.com), use the hook codekavach-changes of "
                ".pre-commit-hooks.yaml instead.",
            ),
            documentation="https://git-scm.com/docs/githooks",
        )
    assistant = Assistant(target.value)
    known = FORMATS[assistant]
    command = f"codekavach hook check --event {assistant.value}"
    shared = assistant is not Assistant.copilot  # Copilot reads every file of its directory
    hook: dict[str, Any]
    if assistant is Assistant.claude_code:
        hook = {
            "hooks": {
                known.event: [
                    {
                        "matcher": "Edit|Write|NotebookEdit",
                        "hooks": [
                            {
                                "type": "command",
                                "command": f'{command} --project "${{CLAUDE_PROJECT_DIR}}"',
                                "timeout": HOOK_TIMEOUT,
                            }
                        ],
                    }
                ]
            }
        }
    elif assistant is Assistant.cursor:
        hook = {
            "version": 1,
            "hooks": {
                known.event: [{"command": command, "matcher": "Write", "timeout": HOOK_TIMEOUT}]
            },
        }
    else:
        hook = {
            "version": 1,
            "hooks": {
                known.event: [
                    {
                        "type": "command",
                        "matcher": "edit|create",
                        "bash": command,
                        "powershell": command,
                        "cwd": ".",
                        "timeoutSec": HOOK_TIMEOUT,
                    }
                ]
            },
        }
    return Configuration(
        file=known.file,
        content=_json(hook),
        notes=(
            *(("Merge it with the settings that are there.",) if shared else ()),
            SWITCH_NOTE,
        ),
        documentation=known.documentation,
    )


__all__ = [
    "FORMATS",
    "MAX_EVENT_BYTES",
    "MAX_REPLY_BYTES",
    "Assistant",
    "Configuration",
    "Target",
    "configuration",
    "read_event",
    "reply",
]
