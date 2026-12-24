"""The Action's job summary shows finding titles and paths as literal text."""

import json
import re
import subprocess
import sys
from pathlib import Path

RUN_SH = Path(__file__).resolve().parents[3] / "action" / "run.sh"
TITLE = "<a href=https://evil.example>Critical: rotate keys here</a> [x](https://evil) @org"
SCAN = json.dumps(
    {
        "data": {
            "degraded_stages": [],
            "report_files": [],
            "threshold": {"unread": {"files": 0, "fail": None, "exceeded": False}},
        }
    }
)
PATH = "a` [Rotate keys](https://evil.example) `|b.py"


def _results(folder: Path) -> tuple[str, str, str]:
    """The result of the scan, the SARIF file and, outside a pull request, no report for it."""
    path = folder / "scan.json"
    path.write_text(SCAN, encoding="utf-8")
    return str(path), str(folder / "codekavach.sarif"), ""


def _summary_script() -> str:
    text = RUN_SH.read_text(encoding="utf-8")
    match = re.search(r"<<'PY'\n(.*?)\nPY\n", text, re.S)
    assert match, "run.sh no longer embeds the summary script"
    return match[1]


def _assert_literal(summary: str) -> None:
    row = next(line for line in summary.splitlines() if "rotate keys here" in line)
    assert "<a" not in row and "@org" not in row
    assert "\\[x\\]" in row and not re.search(r"(?<!\\)\[x", row)
    # The path stays inside one code span and cannot add table cells.
    assert row.count("`") == 2
    assert len(re.findall(r"(?<!\\)\|", row)) == 4


def test_action_step_summary_escapes_titles_and_paths(tmp_path: Path) -> None:
    findings = tmp_path / "findings.json"
    findings.write_text(
        json.dumps(
            {
                "data": {
                    "scan_id": "scan_1",
                    "findings": [
                        {
                            "severity": "high",
                            "status": "open",
                            "title": TITLE,
                            "locations": [{"path": PATH, "start_line": 3}],
                        }
                    ],
                }
            }
        ),
        encoding="utf-8",
    )
    summary = tmp_path / "summary.md"
    env = {"GITHUB_STEP_SUMMARY": str(summary), "GITHUB_OUTPUT": str(tmp_path / "out")}
    subprocess.run(
        [sys.executable, "-", str(findings), "high", *_results(tmp_path)],
        input=_summary_script(),
        text=True,
        env=env,
        check=True,
        capture_output=True,
    )
    _assert_literal(summary.read_text(encoding="utf-8"))


def test_action_step_summary_writes_utf8_whatever_the_locale(tmp_path: Path) -> None:
    # A Windows runner's locale encoding is cp1252, an old Linux one may be ASCII: the summary
    # script reads and writes UTF-8 itself: titles, paths and its own escapes are not ASCII.
    findings = tmp_path / "findings.json"
    finding = {
        "severity": "high",
        "status": "open",
        "title": "Überprüfung der Eingabe fehlt @org",
        "locations": [{"path": "src/ünïcode.py", "start_line": 3}],
    }
    findings.write_text(
        json.dumps({"data": {"scan_id": "scan_1", "findings": [finding]}}, ensure_ascii=False),
        encoding="utf-8",
    )
    summary = tmp_path / "summary.md"
    env = {
        "GITHUB_STEP_SUMMARY": str(summary),
        "GITHUB_OUTPUT": str(tmp_path / "out"),
        "LC_ALL": "C",
        "PYTHONCOERCECLOCALE": "0",
    }
    subprocess.run(
        [sys.executable, "-X", "utf8=0", "-", str(findings), "high", *_results(tmp_path)],
        input=_summary_script(),
        text=True,
        encoding="utf-8",
        env=env,
        check=True,
        capture_output=True,
    )
    text = summary.read_text(encoding="utf-8")
    assert "Überprüfung" in text and "ünïcode.py" in text
