"""The advisory mirror's manifest and the dependency switches (E19-01)."""

import io
import json
import zipfile
from datetime import date
from pathlib import Path
from typing import Any

import pytest

from codekavach.analysis.sca.manifests import build_graph
from codekavach.analysis.sca.mirror import load_advisories, mirror_status, update_mirror


class _Opener:
    def __init__(self, fail: str = "") -> None:
        self.fail = fail

    def open(self, request: Any, timeout: int = 0) -> io.BytesIO:
        if self.fail and self.fail in request.full_url:
            raise OSError("connection lost")
        return io.BytesIO(b"data of " + request.full_url.encode())


def _serve(monkeypatch: pytest.MonkeyPatch, opener: _Opener) -> None:
    monkeypatch.setattr("urllib.request.build_opener", lambda *a: opener)


def test_the_manifest_records_checksum_date_and_notice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _serve(monkeypatch, _Opener())
    update_mirror(tmp_path, ("PyPI",))
    rows = {row.source: row for row in mirror_status(tmp_path, 14)}
    assert set(rows) == {"osv:PyPI", "kev", "epss"}
    assert all(row.intact and not row.stale and row.notice for row in rows.values())
    assert "CC0" in rows["kev"].notice
    later = mirror_status(tmp_path, 14, today=date(2999, 1, 1))
    assert all(row.stale for row in later)


def test_a_changed_file_is_reported_as_not_intact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _serve(monkeypatch, _Opener())
    update_mirror(tmp_path, ("PyPI",), kev=False, epss=False)
    (tmp_path / "osv" / "PyPI.zip").write_bytes(b"tampered")
    (row,) = mirror_status(tmp_path, 14)
    assert not row.intact


def test_a_failed_download_keeps_the_previous_file_and_leaves_no_partial_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _serve(monkeypatch, _Opener())
    update_mirror(tmp_path, ("PyPI",), epss=False)
    before = (tmp_path / "kev.json").read_bytes()
    _serve(monkeypatch, _Opener(fail="cisa"))
    result = update_mirror(tmp_path, ("PyPI",), epss=False)
    assert result.failed == {"kev": "OSError"}
    assert (tmp_path / "kev.json").read_bytes() == before
    assert not list(tmp_path.rglob("*.part"))
    assert {row.source for row in mirror_status(tmp_path, 14)} == {"osv:PyPI", "kev"}


def test_no_mirror_means_no_rows(tmp_path: Path) -> None:
    assert mirror_status(tmp_path, 14) == []


def test_a_configured_scope_marks_a_package_internal() -> None:
    files = {"requirements.txt": "acme-billing==1.0.0\nrequests==2.32.0\n"}
    graph, _ = build_graph(files, ["acme-"])
    flags = {dep.name: dep.is_internal for dep in graph.dependencies}
    assert flags == {"acme-billing": True, "requests": False}


def test_advisories_are_looked_up_by_normalised_name(tmp_path: Path) -> None:
    (tmp_path / "osv").mkdir()
    record = {"id": "OSV-1", "affected": [{"package": {"ecosystem": "PyPI", "name": "Demo.Lib"}}]}
    with zipfile.ZipFile(tmp_path / "osv" / "PyPI.zip", "w") as archive:
        archive.writestr("OSV-1.json", json.dumps(record))
    assert [r["id"] for r in load_advisories("PyPI", "demo_lib", tmp_path)] == ["OSV-1"]
    assert load_advisories("PyPI", "other", tmp_path) == []
