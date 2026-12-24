"""A repository for the tests of ``codekavach hook``, and the command as a real process."""

import json
import os
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tests.support.hostile import make_repo

HELPER = "def clean(value):\n    return int(value)\n"
ROUTE = """import sqlite3

from flask import Flask, request

from helper import clean

app = Flask(__name__)


@app.route("/user")
def user():
    name = clean(request.args.get("id"))
    con = sqlite3.connect("x.db")
    return str(con.execute("SELECT * FROM users WHERE id = " + name).fetchall())
"""
OLD = """import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    os.system("ping " + request.args.get("host"))
    return "ok"
"""
INJECTION = """

@app.route("/find")
def wombat_lookup():
    import sqlite3

    name = request.args.get("name")
    con = sqlite3.connect("x.db")
    return str(con.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall())
"""
FIXED = INJECTION.replace(
    '"SELECT * FROM users WHERE name = \'" + name + "\'"',
    '"SELECT * FROM users WHERE name = ?", (name,)',
)
PROJECT = {"helper.py": HELPER, "route.py": ROUTE, "old.py": OLD, "README.md": "# Shop\n"}
MCP_ON = {"CODEKAVACH_INTEGRATIONS__MCP__ENABLED": "true"}
KEY = {
    "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE": "passphrase",
    "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE": "env:HOOK_TEST_PASSPHRASE",
    "HOOK_TEST_PASSPHRASE": "synthetic passphrase for tests only",
}


@dataclass
class Repository:
    """One project under git, with a user directory of its own."""

    root: Path
    env: dict[str, str] = field(default_factory=dict)

    def environment(self, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        kept = {
            name: value
            for name, value in os.environ.items()
            if not name.startswith(("CODEKAVACH_", "GIT_"))
        }
        home = str(self.root.parent / "home")
        return {**kept, "CODEKAVACH_HOME": home, **KEY, **self.env, **(extra or {})}

    def run(
        self,
        *arguments: str,
        env: Mapping[str, str] | None = None,
        stdin: bytes = b"",
        cwd: Path | None = None,
    ) -> "subprocess.CompletedProcess[bytes]":
        return subprocess.run(
            [sys.executable, "-P", "-m", "codekavach", *arguments],
            cwd=cwd or self.root,
            env=self.environment(env),
            input=stdin,
            capture_output=True,
            check=False,
            timeout=300,
        )

    def json(
        self, *arguments: str, env: Mapping[str, str] | None = None
    ) -> tuple[int, dict[str, Any]]:
        done = self.run("--json", *arguments, env=env)
        envelope: dict[str, Any] = json.loads(done.stdout)
        assert envelope["exit_code"] == done.returncode
        return done.returncode, envelope

    def write(self, name: str, text: str) -> Path:
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return path


def repository(base: Path, files: Mapping[str, str] | None = None) -> Repository:
    """A repository with one commit of ``files``."""
    return Repository(make_repo(base / "project", dict(files or PROJECT)))


def rules(findings: Sequence[Mapping[str, Any]]) -> list[tuple[str, str, int]]:
    """File, change state and first CWE of each finding."""
    return [(f["locations"][0]["path"], f["change"], f["cwe"][0]) for f in findings]
