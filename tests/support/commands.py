"""An executable that stands in for a model command line, and records how it was started.

It is written next to a log file, because a command run by CodeKavach receives neither a path nor
a variable of the test. ``read_runs`` returns one record per run: arguments, variables, working
directory, what that held, the configuration files and the standard input.
"""

import json
import stat
import sys
from pathlib import Path
from typing import Any

_RECORD = """\
import json, os, sys, time
here = os.path.dirname(os.path.abspath(__file__))
prompt = sys.stdin.buffer.read().decode("utf-8") if READS else ""
roots = [os.environ.get(n) for n in ("CLAUDE_CONFIG_DIR", "CODEX_HOME")]
files = {}
for root in filter(None, roots):
    for name in os.listdir(root):
        with open(os.path.join(root, name), encoding="utf-8") as stream:
            files[name] = stream.read()
with open(os.path.join(here, "runs.jsonl"), "a", encoding="utf-8") as log:
    log.write(json.dumps({"argv": sys.argv[1:], "env": dict(os.environ), "cwd": os.getcwd(),
        "listing": os.listdir(), "files": files, "prompt": prompt, "group": os.getpgid(0),
        "pid": os.getpid()}) + "\\n")
"""


def write_command(directory: Path, name: str, action: str, *, reads: bool = True) -> Path:
    """An executable ``name`` in ``directory`` that records its run and then does ``action``."""
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(
        f"#!{sys.executable} -I\nREADS = {reads}\n{_RECORD}{action}\n", encoding="utf-8"
    )
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def prints(answer: object) -> str:
    """The action that prints ``answer``: a string as it is, anything else as JSON."""
    text = answer if isinstance(answer, str) else json.dumps(answer)
    return f"sys.stdout.write({text!r})"


def read_runs(directory: Path) -> list[dict[str, Any]]:
    """What the executable in ``directory`` recorded, one entry per run."""
    log = directory / "runs.jsonl"
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
