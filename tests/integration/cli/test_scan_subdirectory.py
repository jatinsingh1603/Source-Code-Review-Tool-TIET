"""``codekavach scan sub/dir`` inside a git checkout scans that directory (issue #326).

A real ``git init`` repository holds the KavachBank sample under ``fixtures/kavachbank``, the
layout of this project's own checkout. Scanning the sub-directory by a relative path from the
repository root, by an absolute path, and from inside it must report the same findings as
``scan . --subproject fixtures/kavachbank``, and more than none. Engines and rules are real; the
LLM is off, so the test opens no connection.
"""

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from codekavach.config import load_settings
from codekavach.integrations.store import load_scan
from tests.support.cli import run_cli
from tests.support.hostile import git, has_git

KAVACHBANK = Path(__file__).resolve().parents[3] / "fixtures" / "kavachbank"
SUBDIR = "fixtures/kavachbank"

pytestmark = pytest.mark.skipif(not has_git(), reason="git is not installed")


@pytest.fixture(scope="module")
def checkout(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A committed repository whose sample sits two levels below the root."""
    root = tmp_path_factory.mktemp("checkout") / "repo"
    sample = root / SUBDIR
    shutil.copytree(KAVACHBANK, sample, ignore=shutil.ignore_patterns("ground-truth", "cassettes"))
    (root / "README.md").write_text("# a project with a sample inside\n", encoding="utf-8")
    git(root, "init", "-q")
    git(root, "add", "-A")
    git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "init")
    return root


def scan(args: list[str], cwd: Path) -> dict[str, Any]:
    result = run_cli(
        ["scan", *args, "--no-llm", "--offline", "--fail-on", "none", "--json"],
        cwd=cwd,
        home=cwd.parent / "home",
    )
    assert result.exit_code == 0, result.stderr
    data: dict[str, Any] = result.json["data"]
    return data


@pytest.fixture(scope="module")
def by_subproject(checkout: Path) -> int:
    total: int = scan([".", "--subproject", SUBDIR], checkout)["summary"]["findings_total"]
    assert total > 0
    return total


@pytest.mark.parametrize("how", ["relative", "absolute", "from-inside"])
def test_a_subdirectory_of_a_checkout_is_scanned_like_the_subproject(
    checkout: Path, by_subproject: int, how: str
) -> None:
    target, cwd = {
        "relative": (SUBDIR, checkout),
        "absolute": (str(checkout / SUBDIR), checkout),
        "from-inside": (".", checkout / SUBDIR),
    }[how]
    data = scan([target], cwd)
    assert data["summary"]["findings_total"] == by_subproject


def findings(cwd: Path) -> dict[str, str]:
    """The fingerprint of each finding of the report in ``cwd``, with its path in the project."""
    document = json.loads((cwd / "codekavach-report" / "report.json").read_text(encoding="utf-8"))
    return {f["fingerprint"]: f["fingerprint_path"] for f in document["findings"]}


def test_a_single_file_is_scanned_where_it_lies(tmp_path: Path) -> None:
    """The findings of ``scan services/pay/app.py`` are those a scan of the project makes there."""
    root = tmp_path / "repo"
    pay = root / "services" / "pay"
    pay.mkdir(parents=True)
    code = (
        "import os\nfrom flask import request\n\n\ndef {0}():\n    os.system(request.args['h'])\n"
    )
    (pay / "app.py").write_text(code.format("ping"), encoding="utf-8")
    (pay / "other.py").write_text(code.format("other"), encoding="utf-8")
    (root / ".gitignore").write_text("app.py\n", encoding="utf-8")
    git(root, "init", "-q")
    git(root, "add", "-A", "-f")
    git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qm", "init")

    data = scan(["app.py"], pay)
    assert data["summary"]["findings_total"] > 0
    alone = findings(root)
    assert set(alone.values()) == {
        "services/pay/app.py"
    }  # and an ignore rule does not hide a named file

    (root / ".gitignore").unlink()
    scan([str(pay)], pay)
    whole = findings(root)
    assert {fp for fp, path in whole.items() if path == "services/pay/app.py"} == set(alone)
    assert "services/pay/other.py" in whole.values()


def test_the_scan_of_one_file_does_not_stand_for_its_directory(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / "lib").mkdir(parents=True)
    (root / ".git").mkdir()
    (root / "lib" / "a.py").write_text("x = 1\n", encoding="utf-8")
    scan([str(root / "lib" / "a.py")], root)
    stored = load_scan(root, load_settings(target=root).settings)
    assert (stored.subdirectory, stored.narrowed, stored.complete) == ("lib", True, False)


def test_a_target_without_text_says_that_nothing_was_analysed(tmp_path: Path) -> None:
    (tmp_path / "data.bin").write_bytes(bytes(range(256)) * 8)
    result = run_cli(
        ["scan", "data.bin", "--no-llm", "--offline"], cwd=tmp_path, home=tmp_path / "home"
    )
    assert "nothing_scanned" in result.stderr
