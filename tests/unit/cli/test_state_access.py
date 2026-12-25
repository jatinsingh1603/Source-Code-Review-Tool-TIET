"""Who may open the state directory on Windows, read from an access list (``doctor``)."""

import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from codekavach.cli import state_access
from codekavach.cli.doctor import CheckStatus

ME = "S-1-5-21-1004336348-1177238915-682003330-1001"
OTHER = "S-1-5-21-1004336348-1177238915-682003330-1002"
FULL = "(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"


@pytest.mark.parametrize(
    ("sddl", "others"),
    [
        (f"O:{ME}G:{ME}D:P{FULL}(A;OICI;FA;;;{ME})", []),
        (f"O:BAG:{ME}D:AI{FULL}(A;OICIID;FA;;;{ME})(A;OICIIOID;GA;;;CO)", []),
        (f"O:{ME}G:{ME}D:AI{FULL}(A;OICIID;0x1200a9;;;BU)", ["every user of this machine"]),
        (f"O:{ME}G:{ME}D:(A;;FA;;;WD)(A;;FR;;;AU)", ["everyone", "every signed-in user"]),
        (
            f"O:SYG:SYD:PAI(A;OICIIO;0x1301ff;;;IU)(A;;0x1200af;;;IU){FULL}",
            ["every signed-in user"],
        ),  # as Windows 11 writes it for C:\\Users\\Public
        (f"O:{ME}G:{ME}D:{FULL}(A;;FR;;;{OTHER})", ["another account"]),
        (f"O:{ME}G:{ME}D:{FULL}(D;;FA;;;WD)", []),  # a refusal gives nobody access
        (f"O:{ME}G:{ME}D:{FULL}(A;OICIIO;FA;;;BU)", []),  # for what is made inside only
        (f"O:{ME}G:{ME}D:NO_ACCESS_CONTROL", ["everyone"]),
        (f"O:{ME}G:{ME}", None),
    ],
)
def test_the_access_list_names_everybody_else(sddl: str, others: list[str] | None) -> None:
    assert state_access.others_in(sddl, ME) == others


@pytest.fixture
def windows(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Windows as the module sees it, with PowerShell answering ``said["stdout"]``."""
    said: dict[str, Any] = {}

    def run(command: list[str], **options: Any) -> Any:
        said["command"], said["env"] = command, options["env"]
        if "stdout" not in said:
            raise subprocess.CalledProcessError(1, command)
        return SimpleNamespace(stdout=said["stdout"])

    fake = SimpleNamespace(name="nt", environ={"PATH": "x"})
    monkeypatch.setattr(state_access, "os", fake)
    monkeypatch.setattr(shutil, "which", lambda name: f"C:/{name}.exe")
    monkeypatch.setattr(subprocess, "run", run)
    return said


def test_doctor_warns_when_other_users_may_read(windows: dict[str, Any], tmp_path: Path) -> None:
    windows["stdout"] = f"{ME}\r\nO:{ME}G:{ME}D:AI{FULL}(A;OICIID;0x1200a9;;;BU)\r\n"
    found = state_access.access_of(tmp_path)
    assert found.status is CheckStatus.WARN
    assert found.summary == "every user of this machine may open the directory"
    # The path is data: it is never part of the script that PowerShell reads.
    assert not any(str(tmp_path) in part for part in windows["command"])
    assert str(tmp_path) in windows["env"].values()


def test_doctor_passes_a_private_directory(windows: dict[str, Any], tmp_path: Path) -> None:
    windows["stdout"] = f"{ME}\nO:{ME}G:{ME}D:P{FULL}(A;OICI;FA;;;{ME})\n"
    assert state_access.access_of(tmp_path).status is CheckStatus.PASS
    assert state_access.access_of(tmp_path / "none").status is CheckStatus.SKIP


def test_an_unreadable_list_is_not_a_pass(windows: dict[str, Any], tmp_path: Path) -> None:
    assert state_access.access_of(tmp_path).status is CheckStatus.WARN
    windows["stdout"] = "nothing useful"
    assert state_access.access_of(tmp_path).status is CheckStatus.WARN
