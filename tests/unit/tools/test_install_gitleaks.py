"""``tools/install_gitleaks.py``: a file that is not the pinned one is never unpacked."""

import hashlib
import io
import re
import tarfile
from pathlib import Path

import pytest
from tools import install_gitleaks as tool

WORKFLOW = Path(__file__).resolve().parents[3] / ".github" / "workflows" / "nightly.yml"


def archive(path: Path, body: bytes = b"#!/bin/sh\n") -> str:
    with tarfile.open(path, "w:gz") as opened:
        info = tarfile.TarInfo("gitleaks")
        info.size = len(body)
        opened.addfile(info, io.BytesIO(body))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_the_pinned_archive_is_unpacked_as_an_executable(tmp_path: Path) -> None:
    digest = archive(tmp_path / "a.tar.gz")
    pin = tool.Pin("1", "https://example.com/a", digest, "gitleaks")
    target = tool.install(tmp_path / "a.tar.gz", tmp_path / "bin", pin)
    assert target.read_bytes() == b"#!/bin/sh\n"
    assert target.stat().st_mode & 0o111


def test_a_wrong_digest_stops_the_job_and_writes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    archive(tmp_path / "a.tar.gz")
    assert tool.main([str(tmp_path / "a.tar.gz"), str(tmp_path / "bin")]) == 1
    assert "expected sha256" in capsys.readouterr().err
    assert not (tmp_path / "bin").exists()


def test_the_pin_is_complete_and_the_address_names_its_version(
    capsys: pytest.CaptureFixture[str],
) -> None:
    pin = tool.read_pin()
    assert re.fullmatch(r"[0-9a-f]{64}", pin.sha256)
    assert f"/v{pin.version}/" in pin.url and pin.url.startswith("https://github.com/gitleaks/")
    assert tool.main(["--url"]) == 0
    assert capsys.readouterr().out.strip() == pin.url


def test_the_job_checks_the_archive_before_anything_runs_it() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    job = text[text.index("secret-engines:") :]
    check, run = job.index('tools/install_gitleaks.py "'), job.index("test_real_secret_engines")
    assert job.index("curl") < check < run
    assert "--require-hashes" in job
    assert 'CODEKAVACH_REQUIRE_SECRET_ENGINES: "1"' in job
