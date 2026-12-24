"""Install the wheel of a release where nothing else is, and scan something with it (E39-01).

Usage::

    python -m tools.release.tryout DIR [--python 3.13]

A wheel can be complete in a checkout and useless elsewhere, when a file it needs lies beside the
code. So the wheel goes into a new environment with ``codekavach[all]``, its packages at the locked
versions, and runs from a temporary directory: it must print its version, find its rules and tables,
find the flaws in a small program without a model, and pass the offline self-test. The packages come
from the package index or uv's cache; CodeKavach itself makes no connection.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Final

from tools.release.build import REPO_ROOT, BuildError

PROGRAM: Final = """import os
import sqlite3


def show(name: str, db: sqlite3.Connection) -> None:
    os.system("ls " + name)
    db.execute("SELECT * FROM users WHERE name = '" + name + "'")
"""
FLAWS: Final = frozenset({6, 7})


def _run(command: Sequence[str | Path], cwd: Path, env: dict[str, str] | None = None) -> str:
    done = subprocess.run(
        [str(x) for x in command], cwd=cwd, env=env, capture_output=True, text=True, check=False
    )
    if done.returncode:
        text = (done.stderr.strip() or done.stdout.strip())[-1500:]
        raise BuildError(f"{' '.join(str(x) for x in command[:4])} failed:\n{text}")
    return done.stdout


def install(wheel: Path, work: Path, python: str, *, root: Path = REPO_ROOT) -> Path:
    """The ``codekavach`` command of a new environment that holds the wheel with every extra."""
    environment = work / "environment"
    locked = work / "locked.txt"
    _run(["uv", "venv", "--quiet", "--python", python, environment], work)
    export = ["uv", "export", "--quiet", "--frozen", "--no-dev", "--all-extras", "--no-hashes"]
    locked.write_text(_run([*export, "--no-emit-project"], root), encoding="utf-8")
    scripts = environment / ("Scripts" if os.name == "nt" else "bin")
    target = f"codekavach[all] @ {wheel.resolve().as_uri()}"
    _run(
        ["uv", "pip", "install", "--quiet", "--python", scripts / "python",
         "--constraints", locked, target],
        work,
    )  # fmt: skip
    return scripts / "codekavach"


def exercise(command: Path, work: Path, version: str) -> None:
    """Raise unless the installed command answers, scans and passes its self-test."""
    keep = ("PATH", "LANG", "TMPDIR", "SYSTEMROOT")
    env = {key: os.environ[key] for key in keep if key in os.environ}
    env |= {"HOME": str(work), "CODEKAVACH_HOME": str(work / "home")}
    printed = _run([command, "--version"], work, env).strip()
    if printed != f"codekavach {version}":
        raise BuildError(f"it prints {printed!r}, not the version {version}")
    _run([command, "doctor", "--category", "rules"], work, env)
    _run([command, "doctor", "--category", "risk"], work, env)
    project = work / "program"
    project.mkdir()
    (project / "app.py").write_text(PROGRAM, encoding="utf-8")
    _run([command, "scan", project, "--no-llm", "--fail-on", "none"], work, env)
    answer: Any = json.loads(_run([command, "--json", "findings", project], work, env))
    lines = {
        place["start_line"]
        for finding in answer["data"]["findings"]
        for place in finding["locations"]
    }
    if missed := FLAWS - lines:
        raise BuildError(f"the scan missed the flaws in line {sorted(missed)}")
    _run([command, "selftest", "--out", work / "selftest"], work, env)


def main(argv: Sequence[str] | None = None) -> int:
    """Try the wheel of a directory; 1 with the reason when it does not work."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("directory", type=Path)
    parser.add_argument("--python", default=f"{sys.version_info.major}.{sys.version_info.minor}")
    args = parser.parse_args(argv)
    wheels = list(args.directory.glob("codekavach-*.whl"))
    try:
        if len(wheels) != 1:
            raise BuildError(f"{args.directory} holds {len(wheels)} wheels, not one")
        with tempfile.TemporaryDirectory(prefix="codekavach-tryout-") as temporary:
            work = Path(temporary)
            version = wheels[0].name.split("-")[1]
            exercise(install(wheels[0], work, args.python), work, version)
    except BuildError as error:
        sys.stderr.write(f"{error}\n")
        return 1
    sys.stdout.write(f"{wheels[0].name} works on Python {args.python}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
