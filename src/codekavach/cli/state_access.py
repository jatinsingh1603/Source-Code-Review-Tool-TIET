"""The doctor's look at who else on a Windows machine may open the state directory.

Owning epic: E05.

CodeKavach creates the directory with mode 0700 and its files with 0600. Windows has no such modes:
a new file inherits the access list of the folder above it, which for a checkout outside the user's
profile often lets every user of the machine read. The check reads that list and changes nothing.

The list is read as SDDL, whose identifiers are the same in every language of Windows; the names
that ``icacls`` prints are translated.
"""

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Final

from pydantic import JsonValue

from codekavach.cli.doctor import CheckStatus, Outcome

ACL_TIMEOUT_SECONDS: Final = 20
_PATH_VARIABLE: Final = "CODEKAVACH_ACL_PATH"
_SCRIPT: Final = (
    "[Console]::Out.WriteLine([Security.Principal.WindowsIdentity]::GetCurrent().User.Value);"
    f"[Console]::Out.WriteLine((Get-Acl -LiteralPath $env:{_PATH_VARIABLE}).Sddl)"
)
# Local System, the administrators, and the two stand-ins for the owner: they can open any file.
_EXPECTED: Final = frozenset({"SY", "BA", "CO", "OW", "S-1-5-18", "S-1-5-32-544"})
_KNOWN: Final = {
    "WD": "everyone", "S-1-1-0": "everyone", "AU": "every signed-in user",
    "S-1-5-11": "every signed-in user", "IU": "every signed-in user",
    "BU": "every user of this machine", "S-1-5-32-545": "every user of this machine",
    "BG": "guests", "DU": "every user of the domain",
}  # fmt: skip
_ENTRY: Final = re.compile(r"\((\w*);(\w*);([^;()]*);[^;()]*;[^;()]*;([^;()]*)[^()]*\)")


def others_in(sddl: str, me: str) -> list[str] | None:
    """Who besides the owner, ``me`` and the administrators has access; ``None``: not readable."""
    owner = re.search(r"O:(S-[\d-]+|[A-Z]{2})", sddl)
    access = re.search(r"D:([^()]*)((?:\([^()]*\))*)", sddl)
    if access is None or "NO_ACCESS_CONTROL" in access[1]:
        return ["everyone"] if access is not None else None
    allowed = {*_EXPECTED, me, owner[1] if owner is not None else me}
    found: dict[str, None] = {}
    for kind, flags, rights, who in _ENTRY.findall(access[2]):
        # "IO": the entry is for what is made inside, where it appears again if it counts.
        applies = kind in {"A", "XA"} and rights and "IO" not in re.findall("..", flags)
        if applies and who not in allowed:
            found[_KNOWN.get(who, "another account")] = None
    return list(found)


def _windows_acl(path: Path) -> tuple[str, str] | None:
    """The SDDL of ``path`` and the identifier of the current user."""
    shell = shutil.which("powershell") or shutil.which("pwsh")
    if shell is None:
        return None
    try:
        done = subprocess.run(  # a fixed script; the path travels in the environment
            [shell, "-NoProfile", "-NonInteractive", "-Command", _SCRIPT],
            env={**os.environ, _PATH_VARIABLE: str(path)},
            capture_output=True, text=True, timeout=ACL_TIMEOUT_SECONDS, check=True,
        )  # fmt: skip
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        return None
    lines = done.stdout.split()
    return (lines[1], lines[0]) if len(lines) == 2 else None


def access_of(path: Path) -> Outcome:
    """Whether another account of this machine may open ``path``."""
    if os.name != "nt":
        return Outcome(CheckStatus.SKIP, "Windows only; storage:state-dir checks the mode", {})
    if not path.is_dir():
        return Outcome(CheckStatus.SKIP, "there is no state directory yet", {})
    details: dict[str, JsonValue] = {"path": str(path)}
    read = _windows_acl(path)
    others = others_in(*read) if read is not None else None
    if others is None:
        return Outcome(CheckStatus.WARN, "the access list could not be read", details)
    if others:
        return Outcome(CheckStatus.WARN, f"{' and '.join(others)} may open the directory", details)
    return Outcome(CheckStatus.PASS, "only your account and administrators may open it", {})
