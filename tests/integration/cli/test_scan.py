import re
from pathlib import Path

import pytest

from tests.support.cli import run_cli
from tests.support.golden import assert_matches_golden
from tests.support.scan_stub import install_stub

GOLDEN = Path(__file__).parent / "golden" / "scan_summary.txt"


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    (root / ".git").mkdir(parents=True)
    return root


def test_human_summary_golden(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    install_stub(monkeypatch)
    result = run_cli(["scan", str(project)], home=project.parent / "home")
    assert result.exit_code == 0, result.stderr
    assert_matches_golden(result.stdout, GOLDEN)


def test_json_data(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    install_stub(monkeypatch)
    result = run_cli(["scan", str(project), "--json"], home=project.parent / "home")
    data = result.json["data"]
    assert set(data) == {
        "scan_id", "target", "privacy_level", "provider", "summary", "egress",
        "degraded_stages", "report_files", "state_dir", "threshold", "consent", "llm_usage",
        "review", "notices", "change", "decisions",
    }  # fmt: skip
    assert data["threshold"] == {
        "fail_on": "high", "exceeded": False, "counted": 0, "gate": "all",
        "unread": {"exceeded": False, "fail": None, "files": 0},
    }  # fmt: skip
    assert data["consent"] == {"source": "not-required"}
    assert data["provider"] == {
        "id": "mock", "kind": "mock", "remote": False, "model": None,
        "fallback_reason": "no_provider_configured", "on_site": None,
        "judges": [],
    }  # fmt: skip
    assert set(data["summary"]["by_severity"]) == {"critical", "high", "medium", "low", "info"}
    assert data["summary"]["findings_total"] == sum(data["summary"]["by_severity"].values())
    assert "findings" not in data
    assert re.fullmatch(r"scan_[0-9A-Z]{26}", data["scan_id"])


def test_the_report_files_are_paths_of_the_files_written(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("x = 1\n", encoding="utf-8")
    args = ["scan", str(project), "--no-llm", "--offline"]
    environment = {"CODEKAVACH_REPORTING__FORMATS": "html,json,sarif"}
    result = run_cli([*args, "--json"], home=tmp_path / "home", env=environment)
    assert result.exit_code == 0, result.stderr
    files = [Path(item) for item in result.json["data"]["report_files"]]
    assert {path.name for path in files} == {"report.html", "report.json", "report.sarif"}
    assert all(path.is_absolute() and path.is_file() for path in files)
    shown = run_cli(args, home=tmp_path / "home", env=environment)
    lines = [line.removeprefix("report: ") for line in shown.stdout.splitlines()]
    assert {str(path) for path in files} <= set(lines)


def test_code_nobody_analysed_is_stated_by_the_command_and_the_report(tmp_path: Path) -> None:
    project = tmp_path / "project"
    (project / "src").mkdir(parents=True)
    (project / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
    (project / "src" / "App.vue").write_text("<template></template>\n", encoding="utf-8")
    (project / "src" / "a.kt").write_text("fun main() {}\n", encoding="utf-8")
    (project / "src" / "big.py").write_text("x = 1\n" * 400, encoding="utf-8")
    (project / "src" / "tool").write_text("#!/usr/bin/perl\nsystem($ARGV[0]);\n")
    (project / "src" / "b.php").write_bytes(b"<?php eval($_GET['x']); // \x00\n")
    (project / "legacy").mkdir()
    (project / "legacy" / "old.py").write_text("eval(input())\n", encoding="utf-8")
    (project / "codekavach.toml").write_text(
        '[scan]\nexclude = ["legacy/**"]\nmax_file_size_kb = 1\n'
        '[engines]\ndisabled = ["semgrep-ce"]\n',
        encoding="utf-8",
    )
    result = run_cli(
        ["scan", str(project), "--no-llm", "--offline"],
        home=tmp_path / "home",
        env={"CODEKAVACH_REPORTING__FORMATS": "json"},
    )
    assert result.exit_code == 0, result.stderr
    (path,) = [
        line.removeprefix("report: ")
        for line in result.stdout.splitlines()
        if line.endswith("report.json")
    ]
    report = " ".join(Path(path).read_text(encoding="utf-8").split())
    shown = " ".join(result.stderr.split())
    for text in (shown, report):
        assert "Perl (1), Rust (1), Vue (1)" in text
        assert "1 with the name of a source file and binary content" in text
        assert "Kotlin (1)" in text
        assert "1 larger than the file size limit" in text
        assert "switched off these external engines: semgrep-ce" in text
    assert "excluded by scan.include, scan.exclude" in report


@pytest.mark.parametrize(
    ("setting", "said"),
    [
        ("max_files = 1", "the target has more files than the settings allow (scan.max_files"),
        ("max_total_size_mb = 1", "the target has more bytes than the settings allow (scan.max_t"),
    ],
)
def test_a_scan_that_a_limit_ends_names_the_limit(setting: str, said: str, tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    for name in ("a.py", "b.py"):
        (project / name).write_text("x = 1\n" * 100_000, encoding="utf-8")
    (project / "codekavach.toml").write_text(f"[scan]\n{setting}\n", encoding="utf-8")
    result = run_cli(["scan", str(project), "--no-llm", "--offline"], home=tmp_path / "home")
    assert result.exit_code != 0
    shown = " ".join(result.stderr.split())
    assert said in shown
    assert "scan.exclude" in shown
