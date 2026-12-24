"""No organisation is built into what a client installs.

``src/`` (the package), ``ui/src`` (the dashboard) and the deployment files must not name the
institute the project started at: every installation would show it, in reports too. The README and
the documents under ``docs/`` may say where the project comes from.
"""

import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
SHIPPED = ("src", "ui/src", "ui/index.html", "deploy", "docker-compose.yml", ".env.example",
           "docs/guide", "setup.sh", "setup.ps1")  # fmt: skip

pytestmark = pytest.mark.unit


def test_nothing_that_ships_names_an_institute() -> None:
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--", *SHIPPED],  # noqa: S607 - git from PATH, fixed arguments
        cwd=ROOT, check=True, capture_output=True, text=True,
    ).stdout  # fmt: skip
    files = [name for name in listed.split("\0") if name]
    assert len(files) > 500
    naming = [
        name for name in files if b"thapar" in (ROOT / name).read_bytes().lower()
    ]  # fmt: skip
    assert naming == []
