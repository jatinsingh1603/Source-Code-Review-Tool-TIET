"""A data directory of the operator that lacks files: said by name, and nothing breaks on it."""

import json
import shutil
from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.config.provider_terms import recipient_of, retention_basis
from codekavach.config.release_data import RELEASE_FILES, data_file
from tests.support.cli import CliResult, run_cli
from tests.support.context_scan import PASSPHRASE_VARIABLE, write_project

QUERY = """\
def balance(cursor, account):
    cursor.execute("SELECT x FROM t WHERE id = " + account)
"""
CONFIG = f"""\
[llm]
default_provider = "mock"
[llm.providers.primary]
kind = "anthropic"
model = "m"
[privacy.vault]
key_source = "passphrase"
passphrase = "env:{PASSPHRASE_VARIABLE}"
"""


@pytest.fixture
def project(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    (home / "config.toml").write_text(CONFIG, encoding="utf-8")
    write_project(tmp_path, {"app/view.py": QUERY})
    return tmp_path / "project"


def run(project: Path, data: Path, *arguments: str) -> CliResult:
    env = {
        "CODEKAVACH_DATA_DIR": str(data),
        PASSPHRASE_VARIABLE: "synthetic passphrase for tests only",
    }
    return run_cli([*arguments, "--no-input"], env=env, home=project.parent / "home", cwd=project)


def copy_of_the_release(target: Path, *, without: str) -> Path:
    shutil.copytree(data_file("SOURCES.yaml").parent, target)
    (target / without).unlink()
    return target


@pytest.mark.parametrize("name", RELEASE_FILES)
def test_each_missing_file_is_named_before_the_scan(
    project: Path, tmp_path: Path, name: str
) -> None:
    data = copy_of_the_release(tmp_path / "data", without=name)
    result = run(project, data, "doctor", "--json", "--check", "config:data-files")
    assert result.exit_code == 1, result.stderr
    (check,) = result.json["data"]["checks"]
    assert check["status"] == "fail" and f"lacks the data file {name}" in check["summary"]


def test_a_scan_without_the_tables_that_rate_a_finding_is_refused(
    project: Path, tmp_path: Path
) -> None:
    """It would rate a critical finding medium, so that a severity gate passes."""
    empty = tmp_path / "data"
    empty.mkdir()
    refused = run(project, empty, "scan", ".")
    assert refused.exit_code == 2
    said = " ".join(refused.stderr.split())
    assert "error[data_files_missing]" in said and "the severities need it" in said
    assert "cwe/catalogue.yaml" in said and "unset CODEKAVACH_DATA_DIR" in said
    assert not (project / ".codekavach").exists()


def test_a_scan_and_every_report_format_do_without_the_provider_terms(
    project: Path, tmp_path: Path
) -> None:
    data = copy_of_the_release(tmp_path / "data", without="llm/providers.yaml")
    result = run(project, data, "scan", ".", "--json", "--fail-on", "none")
    assert result.exit_code == 0, result.stderr
    warned = {each["code"]: each for each in result.json["warnings"]}["data_files_missing"]
    assert "CODEKAVACH_DATA_DIR" in warned["message"] and "unset" in warned["hint"]
    assert "llm/providers.yaml" in warned["message"]

    out = tmp_path / "out"
    formats = [part for name in ("html", "json", "sarif") for part in ("--format", name)]
    written = run(project, data, "report", ".", *formats, "--output-dir", str(out))
    assert written.exit_code == 0, written.stderr
    assert json.loads((out / "report.json").read_text(encoding="utf-8"))["findings"]


def test_the_server_does_not_start_without_them(project: Path, tmp_path: Path) -> None:
    data = copy_of_the_release(tmp_path / "data", without="llm/providers.yaml")
    refused = run(project, data, "serve", "--data-dir", str(tmp_path / "server"))
    assert refused.exit_code == 2
    assert "lacks the data file llm/providers.yaml" in " ".join(refused.stderr.split())
    assert not (tmp_path / "server").exists()


def test_a_remote_provider_without_its_terms_is_refused_by_name(
    project: Path, tmp_path: Path
) -> None:
    data = copy_of_the_release(tmp_path / "data", without="llm/providers.yaml")
    result = run(project, data, "providers", "list")
    assert result.exit_code == 2
    said = " ".join(result.stderr.split())
    assert "lacks the data file llm/providers.yaml" in said and "Traceback" not in said


def test_the_report_says_that_the_terms_are_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CODEKAVACH_DATA_DIR", str(tmp_path))
    said = recipient_of("anthropic", Settings())
    assert said is not None and "llm/providers.yaml" in said and "CODEKAVACH_DATA_DIR" in said
    assert retention_basis("anthropic", Settings()) == "unverified"
    assert (
        recipient_of("mock", Settings()) is None and retention_basis("mock", Settings()) == "local"
    )


def test_nothing_is_said_of_a_complete_installation(project: Path) -> None:
    data = data_file("SOURCES.yaml").parent
    result = run(project, data, "scan", ".", "--json", "--fail-on", "none")
    assert "data_files_missing" not in {each["code"] for each in result.json["warnings"]}
