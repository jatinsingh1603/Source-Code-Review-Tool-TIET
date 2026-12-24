"""``tools/dev/audit_dependencies.py``: an audit that was not done is never a clean one."""

import datetime
import json
import subprocess
import zipfile
from pathlib import Path
from typing import Any

import pytest
from tools.dev import audit_dependencies as audit

TODAY = datetime.date(2026, 12, 24)
ADVISORY = audit.Advisory("Pillow", "13.0.0", frozenset({"GHSA-aaaa-bbbb-cccc", "CVE-2026-1"}))
EXEMPTION = audit.Exemption(
    "GHSA-aaaa-bbbb-cccc", "pillow", "not reached", datetime.date(2027, 1, 31), "#1"
)


def answers(stdout: Any, code: int = 0, stderr: str = "") -> audit.Run:
    def run(command: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        text = stdout if isinstance(stdout, str) else json.dumps(stdout)
        return subprocess.CompletedProcess(command, code, text, stderr)

    return run


def osv(*packages: dict[str, Any], files: int = 3) -> dict[str, Any]:
    results: list[dict[str, Any]] = [{"packages": []} for _ in range(files)]
    results[0]["packages"] = list(packages)
    return {"results": results}


# --- the exceptions -------------------------------------------------------------------------


def test_an_advisory_without_an_exception_fails() -> None:
    problems, accepted = audit.judge([ADVISORY], [], TODAY)
    assert len(problems) == 1 and "GHSA-aaaa-bbbb-cccc" in problems[0]
    assert accepted == []


def test_an_exception_covers_its_advisory_until_its_last_day() -> None:
    assert audit.judge([ADVISORY], [EXEMPTION], EXEMPTION.expires)[0] == []
    (problem,), accepted = audit.judge(
        [ADVISORY], [EXEMPTION], EXEMPTION.expires + datetime.timedelta(days=1)
    )
    assert "expired on 2027-01-31" in problem
    assert accepted == []


def test_an_exception_is_for_one_package_and_must_still_be_needed() -> None:
    other = audit.Advisory("urllib3", "2.8.1", ADVISORY.ids)
    problems, _ = audit.judge([other], [EXEMPTION], TODAY)
    assert len(problems) == 2  # the advisory itself, and the exception that matches nothing
    assert any("remove it" in problem for problem in problems)


@pytest.mark.parametrize("missing", ["reason", "expires", "approved_in", "package"])
def test_an_incomplete_exception_is_refused(tmp_path: Path, missing: str) -> None:
    entry = {
        "id": '"GHSA-aaaa-bbbb-cccc"',
        "package": '"pillow"',
        "reason": '"not reached"',
        "expires": "2027-01-31",
        "approved_in": '"#1"',
    }
    del entry[missing]
    path = tmp_path / "exceptions.toml"
    body = "\n".join(f"{key} = {value}" for key, value in entry.items())
    path.write_text(f"[[exception]]\n{body}\n", encoding="utf-8")
    with pytest.raises(audit.AuditError, match=missing):
        audit.read_exceptions(path)


def test_the_recorded_exceptions_are_complete_and_say_how_long() -> None:
    for exemption in audit.read_exceptions():
        assert len(exemption.reason) > 40, exemption.id


# --- the scanners ---------------------------------------------------------------------------


def test_osv_findings_carry_every_name_of_the_advisory(tmp_path: Path) -> None:
    package = {
        "package": {"name": "pillow", "version": "13.0.0"},
        "groups": [{"ids": ["GHSA-aaaa-bbbb-cccc"], "aliases": ["CVE-2026-1"]}],
        "vulnerabilities": [{"id": "GHSA-aaaa-bbbb-cccc", "summary": "crash"}],
    }
    (found,) = audit.osv_advisories(
        "osv", tmp_path / "r", tmp_path, snapshot=None, run=answers(osv(package), 1)
    )
    assert found.ids == {"GHSA-aaaa-bbbb-cccc", "CVE-2026-1"}
    assert found.summary == "crash"


def test_the_offline_run_reads_the_copy_and_nothing_else(tmp_path: Path) -> None:
    seen: list[tuple[list[str], dict[str, Any]]] = []

    def run(command: list[str], **options: Any) -> subprocess.CompletedProcess[str]:
        seen.append((command, options))
        return subprocess.CompletedProcess(command, 0, json.dumps(osv()), "")

    audit.osv_advisories("osv", tmp_path / "r", tmp_path, snapshot=tmp_path / "db", run=run)
    ((command, options),) = seen
    assert "--offline" in command
    assert options["env"][audit.DATABASE_VARIABLE] == str(tmp_path / "db")


@pytest.mark.parametrize(
    "run",
    [
        # What OSV-Scanner 2.8 answers when the copy is damaged: an error and an empty result list.
        answers({"results": []}, 127, "not a valid zip file"),
        answers({"results": []}, 0),
        answers(osv(files=2), 0),
        answers("", 0),
    ],
    ids=["damaged-copy", "no-file-read", "one-file-missing", "no-answer"],
)
def test_osv_scanner_that_did_not_read_everything_is_an_error(
    tmp_path: Path, run: audit.Run
) -> None:
    with pytest.raises(audit.AuditError):
        audit.osv_advisories("osv", tmp_path / "r", tmp_path, snapshot=None, run=run)


def test_pip_audit_findings_and_failures(tmp_path: Path) -> None:
    vulnerable = {"name": "a", "version": "1", "vulns": [{"id": "CVE-1", "aliases": ["GHSA-1"]}]}
    export = tmp_path / "r"
    (found,) = audit.pip_audit_advisories(export, run=answers({"dependencies": [vulnerable]}, 1))
    assert found.ids == {"CVE-1", "GHSA-1"}
    skipped = {"name": "b", "skip_reason": "not on PyPI"}
    for bad in (
        answers({"dependencies": []}),
        answers({"dependencies": [skipped]}),
        answers("", 1, "no route to host"),
    ):
        with pytest.raises(audit.AuditError):
            audit.pip_audit_advisories(export, run=bad)


def test_npm_findings_name_the_advisory_once(tmp_path: Path) -> None:
    lock = {"packages": {"node_modules/vite": {"version": "5.4.11"}}}
    (tmp_path / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    url = "https://github.com/advisories/GHSA-1"
    data = {
        "vulnerabilities": {
            "vite": {"via": [{"url": url, "title": "x"}], "nodes": ["node_modules/vite"]},
            "vitest": {"via": ["vite"], "nodes": []},
        },
        "metadata": {"dependencies": {"total": 2}},
    }
    (found,) = audit.npm_advisories(tmp_path, run=answers(data, 1))
    assert found == audit.Advisory("vite", "5.4.11", frozenset({"GHSA-1"}), "x")
    offline = {"message": "request to https://registry.npmjs.org failed", "error": {}}
    with pytest.raises(audit.AuditError):
        audit.npm_advisories(tmp_path, run=answers(offline, 1))


# --- the local copy -------------------------------------------------------------------------


def copy_of(root: Path, npm: str, pypi: str) -> Path:
    for ecosystem, modified in (("npm", npm), ("PyPI", pypi)):
        folder = root / "osv-scalibr" / ecosystem
        folder.mkdir(parents=True)
        with zipfile.ZipFile(folder / "all.zip", "w") as archive:
            archive.writestr("a.json", json.dumps({"modified": "2020-01-01T00:00:00Z"}))
            archive.writestr("b.json", json.dumps({"id": "b", "modified": modified}))
    return root


def test_the_copy_is_as_old_as_its_older_database(tmp_path: Path) -> None:
    snapshot = copy_of(tmp_path, "2026-12-20T01:02:03.4Z", "2026-11-02T01:02:03Z")
    assert audit.snapshot_date(snapshot) == datetime.date(2026, 11, 2)


def test_a_missing_or_old_copy_stops_the_audit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    command = ["--export", str(tmp_path / "r"), "--osv-scanner", "not-run", "--snapshot"]
    assert audit.main([*command, str(tmp_path / "none")], today=TODAY) == 1
    assert "no usable npm database" in capsys.readouterr().err
    snapshot = copy_of(tmp_path / "old", "2026-11-23T00:00:00Z", "2026-12-24T00:00:00Z")
    assert audit.main([*command, str(snapshot)], today=TODAY) == 1
    out = capsys.readouterr()
    assert "advisories as of 2026-11-23" in out.out
    assert "more than 30 days old" in out.err


def test_a_renewed_copy_replaces_the_old_one_only_when_it_is_complete(tmp_path: Path) -> None:
    snapshot = copy_of(tmp_path / "db", "2026-11-01T00:00:00Z", "2026-11-01T00:00:00Z")
    new = "2026-12-24T00:00:00Z"
    (snapshot / "notes.txt").write_text("not the scanner's", encoding="utf-8")

    def download(code: int, *, cut_short: bool = False) -> audit.Run:
        def run(command: list[str], **options: Any) -> subprocess.CompletedProcess[str]:
            made = copy_of(Path(options["env"][audit.DATABASE_VARIABLE]), new, new)
            if cut_short:
                (made / "osv-scalibr" / "PyPI" / "all.zip").write_bytes(b"PK")
            return subprocess.CompletedProcess(command, code, "{}", "")

        return run

    for broken in (download(127), download(0, cut_short=True)):
        with pytest.raises(audit.AuditError):
            audit.fetch_snapshot("osv", tmp_path / "r", tmp_path, snapshot, run=broken)
        assert audit.snapshot_date(snapshot) == datetime.date(2026, 11, 1)
    audit.fetch_snapshot("osv", tmp_path / "r", tmp_path, snapshot, run=download(1))
    assert audit.snapshot_date(snapshot) == TODAY
    assert sorted(path.name for path in snapshot.iterdir()) == ["notes.txt", "osv-scalibr"]
