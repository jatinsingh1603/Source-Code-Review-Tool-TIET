"""An installed wheel finds the same things as a checkout (E39-01).

The wheel is built and installed into a directory of its own; every command here runs in a new
process whose ``codekavach`` is that copy, from a working directory outside the repository. The
third-party packages come from the running environment, so nothing is downloaded for them.
"""

import json
import os
import shutil
import subprocess
import sys
import sysconfig
import zipfile
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]
VULNERABLE = """import os
import pickle
import sqlite3


def run(name, blob, db: sqlite3.Connection):
    os.system("ls " + name)
    db.execute("SELECT * FROM users WHERE name = '" + name + "'")
    return pickle.loads(blob)
"""

pytestmark = [
    pytest.mark.skipif(shutil.which("uv") is None, reason="uv builds the wheel"),
    pytest.mark.timeout(300),
    pytest.mark.xdist_group("wheel"),
]


class Installed:
    """The unpacked wheel, and the way to run its code."""

    def __init__(self, wheel: Path, work: Path) -> None:
        self.wheel = wheel
        self.site = work / "site"
        self.work = work
        subprocess.run(
            ["uv", "pip", "install", "--quiet", "--no-deps", "--python", sys.executable,  # noqa: S607
             "--target", str(self.site), str(wheel)],
            check=True, capture_output=True,
        )  # fmt: skip

    def python(
        self, *arguments: str, site: Path | None = None
    ) -> "subprocess.CompletedProcess[str]":
        paths = [str(site or self.site), sysconfig.get_paths()["purelib"]]
        environment = {
            **{
                key: value for key, value in os.environ.items() if not key.startswith("CODEKAVACH_")
            },
            "PYTHONPATH": os.pathsep.join(paths),
            "PYTHONSAFEPATH": "1",
            "CODEKAVACH_HOME": str(self.work / "home"),
        }
        return subprocess.run(
            [sys.executable, *arguments],
            cwd=self.work, env=environment, capture_output=True, text=True, check=False,
        )  # fmt: skip

    def cli(self, *arguments: str, site: Path | None = None) -> "tuple[int, dict[str, Any]]":
        done = self.python("-m", "codekavach", "--json", *arguments, site=site)
        assert done.stdout, done.stderr
        loaded: dict[str, Any] = json.loads(done.stdout)
        return done.returncode, loaded


@pytest.fixture(scope="module")
def installed(tmp_path_factory: pytest.TempPathFactory) -> Installed:
    work = tmp_path_factory.mktemp("wheel")
    subprocess.run(
        ["uv", "build", "--wheel", "--out-dir", str(work / "dist")],  # noqa: S607
        cwd=REPO, check=True, capture_output=True,
    )  # fmt: skip
    (wheel,) = (work / "dist").glob("codekavach-*.whl")
    copy = Installed(wheel, work)
    where = copy.python("-c", "import codekavach; print(codekavach.__file__)").stdout.strip()
    assert Path(where).is_relative_to(copy.site), where
    return copy


def _located(findings: list[dict[str, Any]]) -> set[tuple[str, str, int]]:
    return {
        (item["title"], place["path"], place["start_line"])
        for item in findings
        for place in item["locations"]
    }


def test_the_wheel_lists_the_rules_of_the_checkout(installed: Installed) -> None:
    from codekavach.analysis.rules.loader import load_packs  # noqa: PLC0415
    from codekavach.config import Settings  # noqa: PLC0415

    code, listed = installed.cli("rules", "list")
    here = {rule.id for pack in load_packs(Settings()) for rule in pack.rules}
    assert code == 0
    assert {row["id"] for row in listed["data"]["rules"]} == here
    assert len(here) > 50


def test_a_scan_from_the_wheel_equals_a_scan_from_the_checkout(
    installed: Installed, tmp_path: Path
) -> None:
    found = []
    for name, site in (("wheel", None), ("checkout", REPO / "src")):
        project = tmp_path / name
        project.mkdir()
        (project / "app.py").write_text(VULNERABLE, encoding="utf-8")
        code, scan = installed.cli("scan", str(project), "--no-llm", "--fail-on", "none", site=site)
        assert (code, scan["data"]["degraded_stages"]) == (0, [])
        found.append(
            _located(installed.cli("findings", str(project), site=site)[1]["data"]["findings"])
        )
    wheel, checkout = found
    assert wheel == checkout
    assert {line for _, _, line in wheel} >= {7, 8, 9}


def test_the_wheel_carries_the_licence_and_the_notices(installed: Installed) -> None:
    with zipfile.ZipFile(installed.wheel) as wheel:
        for name in ("LICENSE", "NOTICE.md"):
            (inside,) = (x for x in wheel.namelist() if x.endswith(f".dist-info/licenses/{name}"))
            assert wheel.read(inside) == (REPO / name).read_bytes()


def test_every_entry_point_of_the_wheel_loads(installed: Installed) -> None:
    done = installed.python(
        "-c",
        "from importlib.metadata import distribution as d\n"
        "eps = [e for e in d('codekavach').entry_points]\n"
        "[e.load() for e in eps]\n"
        "print(len(eps))",
    )
    assert done.returncode == 0, done.stderr
    assert int(done.stdout) > 40


def test_the_wheel_carries_the_sample_the_policies_and_a_passing_doctor(
    installed: Installed,
) -> None:
    done = installed.python(
        "-c",
        "from codekavach.core.resources import bundled, checkout_root\n"
        "from codekavach.cli.selftest_runner import resolve_fixture\n"
        "from codekavach.risk.taxonomy.loader import default_data_dir\n"
        "assert checkout_root() is None\n"
        "assert (resolve_fixture('kavachbank') / 'ground-truth' / 'terms.txt').is_file()\n"
        "assert (bundled('policy_examples') / 'policy.minimal.toml').is_file()\n"
        "assert (default_data_dir() / 'cwe' / 'catalogue.yaml').is_file()\n",
    )
    assert done.returncode == 0, done.stderr
    code, report = installed.cli("doctor", "--category", "rules")
    assert code == 0, report


def test_an_installation_without_its_rules_refuses_to_scan(
    installed: Installed, tmp_path: Path
) -> None:
    broken = tmp_path / "site"
    shutil.copytree(installed.site, broken)
    shutil.rmtree(broken / "codekavach" / "rules")
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text(VULNERABLE, encoding="utf-8")
    code, scan = installed.cli("scan", str(project), "--no-llm", site=broken)
    assert (code, scan["ok"]) == (2, False)
    assert scan["errors"][0]["code"] == "rule_pack_not_found"
    assert installed.cli("doctor", "--category", "rules", site=broken)[0] != 0


def test_the_wheel_holds_no_working_files(installed: Installed) -> None:
    names = zipfile.ZipFile(installed.wheel).namelist()
    junk = ("__pycache__", ".codekavach/", "codekavach-report/", "/tests/", "node_modules")
    assert not [name for name in names if any(part in name for part in junk)]
