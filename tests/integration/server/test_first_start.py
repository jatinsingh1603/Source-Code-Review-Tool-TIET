"""The first start: no invented organisation name and no project nobody asked for."""

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from codekavach.server.app import create_app
from codekavach.server.config import ORG_NAME_ENV, SAMPLE_PROJECT_ENV, ServerConfig
from codekavach.server.state import SAMPLE_PROJECT_ID
from tests.support.server import ADMIN, ADMIN_PASSWORD

API = "/api/v1"
FLAW = 'import subprocess\n\n\ndef run(name):\n    subprocess.call("ls " + name, shell=True)\n'


@pytest.fixture(autouse=True)
def _no_ambient_choice(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (ORG_NAME_ENV, SAMPLE_PROJECT_ENV):
        monkeypatch.delenv(name, raising=False)


@contextmanager
def _serve(data: Path, **changes: Any) -> Iterator[TestClient]:
    config = ServerConfig(data_dir=data, ui_dir=None, workers=1, admin_password=ADMIN_PASSWORD,
                          force_password_change=False, **changes)  # fmt: skip
    with TestClient(create_app(config)) as client:
        token = client.post(f"{API}/auth/login", json=ADMIN).json()["token"]
        client.headers["Authorization"] = f"Bearer {token}"
        yield client


def _org_name(client: TestClient) -> str:
    name: str = client.get(f"{API}/settings").json()["org_name"]
    return name


def test_a_server_told_nothing_has_no_name_and_no_project(tmp_path: Path) -> None:
    with _serve(tmp_path) as client:
        assert _org_name(client) == ""
        assert client.get(f"{API}/projects").json() == []


def test_the_operators_organisation_name_counts_until_one_is_saved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ORG_NAME_ENV, "  Example   Bank ")
    with _serve(tmp_path) as client:
        assert _org_name(client) == "Example Bank"
        client.put(f"{API}/settings", json={"org_name": ""})
    with _serve(tmp_path) as client:
        assert _org_name(client) == "", "an administrator cleared it"


def test_an_organisation_name_that_is_too_long_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ORG_NAME_ENV, "x" * 201)
    with pytest.raises(ValueError, match=ORG_NAME_ENV):
        ServerConfig()


def test_a_deleted_sample_project_stays_deleted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(SAMPLE_PROJECT_ENV, "1")
    with _serve(tmp_path) as client:
        assert [p["id"] for p in client.get(f"{API}/projects").json()] == [SAMPLE_PROJECT_ID]
    with _serve(tmp_path) as client:
        assert client.delete(f"{API}/projects/{SAMPLE_PROJECT_ID}").status_code in {200, 204}
    with _serve(tmp_path) as client:
        assert client.get(f"{API}/projects").json() == []


def test_the_sample_setting_is_yes_or_no(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(SAMPLE_PROJECT_ENV, "maybe")
    with pytest.raises(ValueError, match=SAMPLE_PROJECT_ENV):
        ServerConfig()


@pytest.mark.timeout(300)
def test_reports_name_only_an_organisation_somebody_gave(tmp_path: Path) -> None:
    source = tmp_path / "code"
    source.mkdir()
    (source / "tool.py").write_text(FLAW, encoding="utf-8")
    with _serve(tmp_path / "data") as client:
        body = {"name": "Tool", "source": {"type": "path", "path": str(source)}}
        project = client.post(f"{API}/projects", json=body).json()["id"]
        scan = client.post(f"{API}/projects/{project}/scans", json={"provider": "mock"}).json()
        client.app.state.server.runner.wait(scan["id"], timeout=240)  # type: ignore[attr-defined]
        reports = f"{API}/scans/{scan['id']}/reports"
        page = client.get(f"{reports}/html")
        assert page.status_code == 200, page.text
        assert "<dt>Prepared for</dt>" in page.text
        assert "<dt>Prepared by</dt>" not in page.text
        assert client.get(f"{reports}/json").json()["report"]["prepared_by"] is None
        client.put(f"{API}/settings", json={"org_name": "Example Bank"})
        assert "<dt>Prepared by</dt><dd>Example Bank</dd>" in client.get(f"{reports}/html").text
