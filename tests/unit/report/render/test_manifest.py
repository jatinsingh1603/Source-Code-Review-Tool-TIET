"""Integrity manifest: report.manifest.json and SHA256SUMS (E31-04)."""

import hashlib
import json
import os
import stat
from pathlib import Path

import pytest

from codekavach.config import Settings
from codekavach.report.model import build_report_document
from codekavach.report.model.document import ReportDocument
from codekavach.report.render.bundle import render_bundle
from codekavach.report.render.manifest import (
    LEGACY_MANIFEST_NAME,
    MANIFEST_NAME,
    MANIFEST_SCHEMA,
    SUMS_NAME,
    build_manifest,
    document_content_hash,
    generation_time,
    verify_manifest,
    write_manifest,
)
from tests.support.factories import make_finding, make_scan
from tests.support.perf import assert_within_budget, measure

EPOCH = {"SOURCE_DATE_EPOCH": "1767225600"}  # 2026-01-01T00:00:00Z


def doc() -> ReportDocument:
    return build_report_document(
        make_scan(git_commit="a" * 40), [make_finding()], Settings(), project_name="KavachBank"
    )


def outputs(folder: Path, count: int = 2) -> list[Path]:
    files = []
    for n in range(count):
        path = folder / f"report.{n}.txt"
        path.write_text(f"output {n}\n", encoding="utf-8")
        files.append(path)
    return files


def test_manifest_records_identifiers_hashes_and_failed_formats(tmp_path: Path) -> None:
    document = doc()
    files = outputs(tmp_path)
    manifest_path, sums = write_manifest(
        files,
        tmp_path,
        doc=document,
        formats={"report.0.txt": "txt"},
        failed={"pdf": "missing_optional_extra"},
        environ=EPOCH,
    )
    assert manifest_path.name == MANIFEST_NAME and sums.name == SUMS_NAME
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert next(iter(data)) == "schema" and data["schema"] == MANIFEST_SCHEMA
    assert data["scan_id"] == str(document.scan.id)
    assert data["repository_commit"] == "a" * 40
    assert data["generated_at"] == "2026-01-01T00:00:00Z"
    assert data["generator_version"] == document.scan.codekavach_version
    assert data["privacy_level"] == document.scan.privacy_level.value
    assert data["model_identifier"] == "mock/mock-1"
    assert data["document_content_hash"] == document_content_hash(document)
    assert data["failed"] == [{"format": "pdf", "reason_code": "missing_optional_extra"}]
    assert [item["file"] for item in data["files"]] == ["report.0.txt", "report.1.txt"]
    assert data["files"][0]["format"] == "txt"
    expected = hashlib.sha256(b"output 0\n").hexdigest()
    assert data["files"][0]["sha256"] == expected


def test_sha256sums_is_sha256sum_compatible_and_covers_the_manifest(tmp_path: Path) -> None:
    _manifest_path, sums = write_manifest(outputs(tmp_path), tmp_path, doc=doc(), environ=EPOCH)
    lines = sums.read_text(encoding="utf-8").splitlines()
    assert lines[-1].endswith(f"  {MANIFEST_NAME}")
    for line in lines:
        digest, name = line.split("  ", 1)
        assert hashlib.sha256((tmp_path / name).read_bytes()).hexdigest() == digest


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_manifest_files_are_not_world_readable(tmp_path: Path) -> None:
    for path in write_manifest(outputs(tmp_path), tmp_path, doc=doc(), environ=EPOCH):
        assert stat.S_IMODE(path.stat().st_mode) == 0o640


def test_two_runs_give_identical_bytes_with_source_date_epoch(tmp_path: Path) -> None:
    document, files = doc(), outputs(tmp_path)
    first = [p.read_bytes() for p in write_manifest(files, tmp_path, doc=document, environ=EPOCH)]
    second = [p.read_bytes() for p in write_manifest(files, tmp_path, doc=document, environ=EPOCH)]
    assert first == second


def test_generation_time_ignores_a_malformed_epoch() -> None:
    assert generation_time({"SOURCE_DATE_EPOCH": "soon"}).year >= 2026
    assert generation_time(EPOCH).isoformat() == "2026-01-01T00:00:00+00:00"


def test_document_hash_ignores_only_the_generation_time() -> None:
    document = doc()
    later = document.evolve(generated_at=document.generated_at.replace(year=2030))
    assert document_content_hash(later) == document_content_hash(document)
    retitled = document.evolve(title="Another title")
    assert document_content_hash(retitled) != document_content_hash(document)


def test_verify_detects_a_changed_or_missing_file(tmp_path: Path) -> None:
    files = outputs(tmp_path)
    write_manifest(files, tmp_path, doc=doc(), environ=EPOCH)
    assert verify_manifest(tmp_path) == []
    files[0].write_text("changed\n", encoding="utf-8")
    files[1].unlink()
    assert verify_manifest(tmp_path) == ["report.0.txt", "report.1.txt"]


def test_verify_still_reads_a_v1_manifest(tmp_path: Path) -> None:
    (path,) = outputs(tmp_path, 1)
    entry = {"file": path.name, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
    (tmp_path / LEGACY_MANIFEST_NAME).write_text(json.dumps({"files": [entry]}), "utf-8")
    assert verify_manifest(tmp_path) == []


def test_bundle_records_written_and_failed_formats(tmp_path: Path) -> None:
    written, failed = render_bundle(doc(), tmp_path, formats=("json", "no-such-format"))
    data = json.loads(written["manifest"].read_text(encoding="utf-8"))
    assert [item["format"] for item in data["files"]] == ["json"]
    assert failed == {"no-such-format": "renderer_unavailable"}
    assert data["failed"] == [{"format": "no-such-format", "reason_code": "renderer_unavailable"}]


def test_manifest_budget_for_a_dozen_files(tmp_path: Path) -> None:
    document, files = doc(), outputs(tmp_path, 12)
    seconds = measure(lambda: build_manifest(files, document, environ=EPOCH))
    assert_within_budget(seconds, 0.2, label="manifest")
