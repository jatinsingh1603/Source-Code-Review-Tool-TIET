"""``sca update`` from a served fixture, then matching offline (E19-01)."""

import io
import json
import zipfile
from pathlib import Path
from typing import Any

import pytest

from tests.support.cli import run_cli

ADVISORY = {
    "id": "GHSA-test-0000-0000",
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "demo-lib"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}],
        }
    ],
}
INTERNAL = "acme-payments-core"


class _Server:
    """Answers the mirror's requests and records them."""

    def __init__(self) -> None:
        self.requests: list[str] = []

    def open(self, request: Any, timeout: int = 0) -> io.BytesIO:
        self.requests.append(f"{request.full_url} {sorted(request.header_items())}")
        buffer = io.BytesIO()
        if request.full_url.endswith("all.zip"):
            with zipfile.ZipFile(buffer, "w") as archive:
                archive.writestr("GHSA-test-0000-0000.json", json.dumps(ADVISORY))
            return io.BytesIO(buffer.getvalue())
        return io.BytesIO(b"{}")


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> _Server:
    served = _Server()
    monkeypatch.setattr("urllib.request.build_opener", lambda *args: served)
    return served


def _project(tmp_path: Path) -> Path:
    project = tmp_path / "project"
    project.mkdir()
    (project / "requirements.txt").write_text(f"demo-lib==1.0.0\n{INTERNAL}==1.0.0\n", "utf-8")
    return project


def test_update_then_offline_matching(tmp_path: Path, server: _Server) -> None:
    project = _project(tmp_path)
    env = {"CODEKAVACH_SCA_MIRROR": str(tmp_path / "mirror")}
    assert run_cli(["sca", "update", "-e", "PyPI"], env=env).exit_code == 0
    fetched = len(server.requests)
    status = run_cli(["--json", "sca", "status"], env=env)
    assert status.exit_code == 0 and "osv:PyPI" in status.stdout
    listed = run_cli(["--offline", "--json", "sca", "list", str(project)], env=env)
    assert listed.exit_code == 0, listed.stderr
    assert "GHSA-test-0000-0000" in listed.stdout
    assert len(server.requests) == fetched  # listing reads the mirror only
    assert not any(INTERNAL in request or "demo-lib" in request for request in server.requests)


def test_the_airgapped_profile_refuses_the_update(tmp_path: Path, server: _Server) -> None:
    env = {"CODEKAVACH_SCA_MIRROR": str(tmp_path / "mirror")}
    result = run_cli(["--profile", "airgapped", "sca", "update"], env=env)
    assert result.exit_code == 2, result.stdout
    assert "offline_refused" in result.stderr or "sca.offline" in result.stderr
    assert not server.requests
    assert not (tmp_path / "mirror").exists()


def test_the_bill_of_materials_command_writes_both_formats(tmp_path: Path) -> None:
    project = _project(tmp_path)
    for fmt, key in (("cyclonedx", "bomFormat"), ("spdx", "spdxVersion")):
        out = tmp_path / f"{fmt}.json"
        result = run_cli(["sca", "sbom", str(project), "--format", fmt, "--out", str(out)])
        assert result.exit_code == 0, result.stderr
        assert key in json.loads(out.read_text("utf-8"))
