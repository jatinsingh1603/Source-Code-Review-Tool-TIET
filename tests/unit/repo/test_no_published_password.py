"""No installation starts with a password that is public (#290).

The former default stays in one place, where the server refuses it. The hosted preview has no
server, so its sample sign-in (``ui/src/mock``, the login page's note and the pages that describe
the preview) is not an account of anything.
"""

import re
import subprocess
from pathlib import Path

import pytest

from codekavach.server.auth.passwords import FORMER_DEFAULT_PASSWORD

ROOT = Path(__file__).resolve().parents[3]
REFUSED_IN = "src/codekavach/server/auth/passwords.py"
DELIVERED = ("src", "deploy", "scripts", "tools", "docker-compose.yml", ".env.example",
             "docs/guide", "docs/reference", "docs/deployment", "docs/configuration",
             "action.yml")  # fmt: skip

pytestmark = pytest.mark.unit


def test_the_former_default_password_is_nowhere_an_installation_reads() -> None:
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--", *DELIVERED],  # noqa: S607
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout  # fmt: skip
    files = [name for name in listed.split("\0") if name]
    assert "docker-compose.yml" in files and REFUSED_IN in files
    # A longer word that ends the same way, such as the heading anchor of the ``codekavach admin``
    # command in the CLI reference, is not the password.
    password = re.compile(rb"(?<!\w)" + re.escape(FORMER_DEFAULT_PASSWORD.encode()))
    found = [
        name for name in files if name != REFUSED_IN and password.search((ROOT / name).read_bytes())
    ]
    assert not found, f"the published password is back in {', '.join(found)}"
