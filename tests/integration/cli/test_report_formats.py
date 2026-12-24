"""The formats annex and delta in a scan, and the report command using the settings of a scan."""

import json
from pathlib import Path

import pytest

from tests.support.cli import CliResult, run_cli
from tests.support.context_scan import write_project

QUERY = """\
def balance(cursor, account):
    cursor.execute("SELECT x FROM t WHERE id = " + account)
"""
CONFIG = """\
[reporting]
formats = {formats}
theme = "{theme}"
[reporting.delta]
previous_scan = "{previous}"
"""


@pytest.fixture
def project(tmp_path: Path) -> Path:
    (tmp_path / "home").mkdir()
    write_project(tmp_path, {"app/view.py": QUERY})
    return tmp_path / "project"


def run(project: Path, *arguments: str) -> CliResult:
    return run_cli([*arguments, "--no-input"], env={}, home=project.parent / "home", cwd=project)


def configure(
    project: Path, *formats: str, previous: str = "none", theme: str = "codekavach"
) -> None:
    text = CONFIG.format(formats=json.dumps(formats), previous=previous, theme=theme)
    (project.parent / "home" / "config.toml").write_text(text, encoding="utf-8")


def scan_id(project: Path) -> str:
    result = run(project, "report", "--json", "--format", "json", "--overwrite")
    assert result.exit_code == 0, result.stderr
    return str(json.loads(result.stdout)["data"]["scan_id"])


def test_a_scan_writes_the_annex_and_the_delta_against_the_named_scan(project: Path) -> None:
    configure(project, "json")
    assert run(project, "scan", ".", "--no-llm").exit_code in {0, 1}
    first = scan_id(project)
    configure(project, "annex", "delta", previous=first)
    (project / "app" / "view.py").write_text("def balance():\n    return 1\n", encoding="utf-8")
    result = run(project, "scan", ".", "--no-llm")
    assert result.exit_code in {0, 1}, result.stderr
    folder = project / "codekavach-report"
    assert "PCI DSS" in (folder / "report.annex.html").read_text(encoding="utf-8")
    assert first in (folder / "report.delta.html").read_text(encoding="utf-8")


def test_a_delta_without_an_earlier_scan_is_reported_as_not_written(project: Path) -> None:
    configure(project, "json", "delta")
    result = run(project, "scan", ".", "--no-llm")
    assert "missing_baseline" in result.stdout + result.stderr
    assert not (project / "codekavach-report" / "report.delta.html").exists()


def test_the_report_command_uses_the_theme_of_the_settings(project: Path) -> None:
    configure(project, "html", theme="high-contrast")
    assert run(project, "scan", ".", "--no-llm").exit_code in {0, 1}
    page = project / "codekavach-report" / "report.html"
    of_the_scan = page.read_text(encoding="utf-8")
    assert run(project, "report", "--format", "html", "--overwrite").exit_code == 0
    again = page.read_text(encoding="utf-8")

    def style(text: str) -> str:
        return text[text.index("<style") : text.index("</style>")]

    assert style(again) == style(of_the_scan)
    configure(project, "html")
    assert run(project, "report", "--format", "html", "--overwrite").exit_code == 0
    assert style(page.read_text(encoding="utf-8")) != style(again)
